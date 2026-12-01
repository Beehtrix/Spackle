package dast

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TMHSDigital/spackle/internal/authz"
)

// twoHostGrant gates a scope file that lists both servers, with extra TOML
// appended.
func twoHostGrant(t *testing.T, a, b, extra string) *authz.Grant {
	t.Helper()
	file := filepath.Join(t.TempDir(), "scope.toml")
	body := fmt.Sprintf("hosts = [%q, %q]\nrequests_per_second = 50\n%s\n", hostOf(t, a), hostOf(t, b), extra)
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(a)
	if err != nil {
		t.Fatal(err)
	}
	g, err := authz.Gate(u, authz.Options{ScopeFile: file})
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	return g
}

// An operator's header goes only to its own host. A redirect to another
// host of the scope arrives there without it.
func TestAuthHeaderOnlyToItsHost(t *testing.T) {
	const value = "tok-" + "A1b2C3d4e5"
	var mu sync.Mutex
	got := map[string]string{}
	seen := func(who string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			got[who+r.URL.Path] = r.Header.Get("X-Upstream-Grant")
			mu.Unlock()
			_, _ = io.WriteString(w, "ok")
		}
	}
	b := httptest.NewServer(seen("b"))
	defer b.Close()
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/away" {
			mu.Lock()
			got["a/away"] = r.Header.Get("X-Upstream-Grant")
			mu.Unlock()
			http.Redirect(w, r, b.URL+"/landed", http.StatusFound)
			return
		}
		seen("a")(w, r)
	}))
	defer a.Close()

	g := twoHostGrant(t, a.URL, b.URL, fmt.Sprintf("[[auth]]\nhost = %q\nheader = \"X-Upstream-Grant\"\nenv = \"UNUSED_HERE\"\n", hostOf(t, a.URL)))
	c, err := NewClient(g, ClientOptions{
		Sleep: func(time.Duration) {},
		Auth:  []AuthHeader{{Host: hostOf(t, a.URL), Name: "X-Upstream-Grant", Value: value}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, u := range []string{a.URL + "/page", b.URL + "/direct", a.URL + "/away"} {
		if _, err := c.Do(ctx, "GET", u, nil, nil); err != nil {
			t.Fatalf("Do(%s): %v", u, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	want := map[string]string{"a/page": value, "a/away": value, "b/direct": "", "b/landed": ""}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s received X-Upstream-Grant %q, want %q", k, got[k], v)
		}
	}
	for _, ex := range c.Exchanges() {
		b, _ := json.Marshal(ex)
		if strings.Contains(string(b), value) {
			t.Errorf("exchange %s holds the credential: %s", ex.ID, b)
		}
		if strings.HasPrefix(ex.URL, a.URL) && ex.ReqHeaders["X-Upstream-Grant"] != masked {
			t.Errorf("exchange %s request headers = %v, want the operator's header masked", ex.ID, ex.ReqHeaders)
		}
	}
}

// A target that echoes the operator's header back, in its body, a response
// header or a redirect, leaves no trace of it in what is stored or in what
// the checks read.
func TestAuthValueEchoedIsScrubbed(t *testing.T) {
	const value = "echo-" + "Zq9Wx8Vy7U"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.Header.Get("X-Upstream-Grant")
		w.Header().Set("X-Debug-Echo", v)
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/r" {
			w.Header().Set("Location", "/next?seen="+v)
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = fmt.Fprintf(w, "<html><body>headers: X-Upstream-Grant=%s <a href=\"/p?k=%s\">x</a></body></html>", v, v)
	}))
	defer srv.Close()
	host := hostOf(t, srv.URL)
	g := grantFor(t, srv.URL, fmt.Sprintf("requests_per_second = 50\n[[auth]]\nhost = %q\nheader = \"X-Upstream-Grant\"\nenv = \"UNUSED_HERE\"\n", host))
	c, err := NewClient(g, ClientOptions{
		Sleep: func(time.Duration) {},
		Auth:  []AuthHeader{{Host: host, Name: "X-Upstream-Grant", Value: value}},
	})
	if err != nil {
		t.Fatal(err)
	}
	hops, err := c.roundTrips(context.Background(), "GET", srv.URL+"/r", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(hops) != 2 {
		t.Fatalf("%d hops", len(hops))
	}
	for _, h := range hops {
		if strings.Contains(string(h.body), value) || strings.Contains(fmt.Sprint(h.header), value) {
			t.Errorf("the checks would read the credential in %s: %q %v", h.ex.URL, h.body, h.header)
		}
		b, _ := json.Marshal(h.ex)
		if strings.Contains(string(b), value) {
			t.Errorf("stored exchange holds the credential: %s", b)
		}
	}
	if !strings.Contains(string(hops[1].body), "X-Upstream-Grant=[REDACTED:operator-credential:") {
		t.Errorf("body = %q, want the echoed value replaced by its marker", hops[1].body)
	}
}

func TestAuthValueTooShortIsRefused(t *testing.T) {
	srv, _ := counter(t)
	_, err := NewClient(grantFor(t, srv.URL, ""), ClientOptions{Auth: []AuthHeader{{Host: hostOf(t, srv.URL), Name: "Authorization", Value: "short"}}})
	if err == nil || !strings.Contains(err.Error(), "Authorization") {
		t.Fatalf("err = %v, want a refusal naming the header", err)
	}
	_, err = NewClient(grantFor(t, srv.URL, ""), ClientOptions{Auth: []AuthHeader{{Host: hostOf(t, srv.URL), Name: "Authorization", Value: "Bearer abcdefgh\r\nX: y"}}})
	if err == nil {
		t.Fatal("a value with a line break was accepted")
	}
}
