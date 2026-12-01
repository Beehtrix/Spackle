package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/llm"
)

const authEnv = "SPACKLE_TEST_APP_GRANT"

// echoingApp reflects the operator's header in its home page, as a debug
// page would, and has a reflected XSS so the model gets a finding.
func echoingApp(t *testing.T) (*httptest.Server, *atomic.Int32, *atomic.Value) {
	t.Helper()
	var hits atomic.Int32
	var seen atomic.Value
	seen.Store("")
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		seen.Store(r.Header.Get("X-Upstream-Grant"))
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Debug-Echo", r.Header.Get("X-Upstream-Grant"))
		fmt.Fprintf(w, `<html><body>request headers: X-Upstream-Grant: %s <a href="/search?q=hello">search</a></body></html>`, r.Header.Get("X-Upstream-Grant"))
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>Results for %s (%s)</body></html>", r.URL.Query().Get("q"), r.Header.Get("X-Upstream-Grant"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &hits, &seen
}

// authScopeFile is a scope for the app with its header read from authEnv,
// and a second host with no credential.
func authScopeFile(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "scope.toml")
	body := fmt.Sprintf("hosts = [%q, \"other.example.test\"]\nrequests_per_second = 50\n[[auth]]\nhost = %q\nheader = \"X-Upstream-Grant\"\nenv = %q\n", u.Host, u.Host, authEnv)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A header configured for the target's host is sent, the report says so
// without its value, and a target that echoes it leaves no trace of the
// value in the run or in what the model receives.
func TestLiveScanWithAuthHeader(t *testing.T) {
	const value = "grant-" + "Kq7Rm2Xw9Pz4"
	t.Setenv(authEnv, value)
	app, _, seen := echoingApp(t)

	fake := llm.NewFake()
	fake.Handler = func(llm.Request, int) (llm.Response, error) {
		return answer(`{"verdict":"not_confirmed","reason":"Checked."}`), nil
	}
	o := liveOpts(t, app.URL)
	o.ScopeFile = authScopeFile(t, app.URL)
	o.Yes = true
	o.Config.Model = config.Model{Provider: "ollama", Model: "fake-model"}
	// The fake is not wrapped in the redacting provider here: what the
	// client hands on must already be clean.
	o.ProviderFactory = func(config.Model) (llm.Provider, error) { return fake, nil }
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if seen.Load() != value {
		t.Fatalf("the target received X-Upstream-Grant %q", seen.Load())
	}
	if len(fake.Requests) == 0 {
		t.Fatal("no finding reached the model")
	}
	b, _ := json.Marshal(fake.Requests)
	if strings.Contains(string(b), value) {
		t.Error("the model received the credential")
	}
	if !strings.Contains(string(b), "[REDACTED:operator-credential:") {
		t.Error("the model did not see the echoed value replaced by its marker; the test no longer covers an echo")
	}
	err = filepath.WalkDir(o.Config.StateDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), value) {
			t.Errorf("%s holds the credential", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	notes := res.Run.Notes
	host := strings.TrimPrefix(app.URL, "http://")
	if !containsNote(notes, "Requests to "+host+" carried the X-Upstream-Grant header from $"+authEnv) {
		t.Errorf("the report does not say the scan was authenticated: %v", notes)
	}
	if !containsNote(notes, "Requests to other.example.test were sent without credentials") {
		t.Errorf("the report does not name the host without a credential: %v", notes)
	}
	if containsNote(notes, unauthenticatedNote) {
		t.Errorf("the report still says no credential was sent: %v", notes)
	}
}

// A configured variable that is unset, empty or too short stops the run
// before anything is sent, and the message names the variable only.
func TestLiveScanAuthEnvProblemsAreRefused(t *testing.T) {
	for name, value := range map[string]string{"unset": "", "too short": "abc123"} {
		t.Run(name, func(t *testing.T) {
			if name == "unset" {
				t.Setenv(authEnv, "")
				if err := os.Unsetenv(authEnv); err != nil {
					t.Fatal(err)
				}
			} else {
				t.Setenv(authEnv, value)
			}
			app, hits, _ := echoingApp(t)
			o := liveOpts(t, app.URL)
			o.ScopeFile = authScopeFile(t, app.URL)
			o.Yes = true
			_, err := Run(context.Background(), o)
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), authEnv) {
				t.Fatalf("err = %v, want a refusal naming %s", err, authEnv)
			}
			if value != "" && strings.Contains(err.Error(), value) {
				t.Fatalf("the error shows the value: %v", err)
			}
			if hits.Load() != 0 {
				t.Fatalf("%d requests were sent", hits.Load())
			}
			if entries, _ := os.ReadDir(RunsDir(o.Config.StateDir)); len(entries) != 0 {
				t.Fatal("a refused run left a run directory")
			}
		})
	}
}

// The note for a scope with no credential is unchanged.
func TestLiveAuthNoteWithoutAuth(t *testing.T) {
	if got := authNote(config.Scope{Hosts: []string{"a.test"}}); got != unauthenticatedNote {
		t.Fatalf("note = %q", got)
	}
}
