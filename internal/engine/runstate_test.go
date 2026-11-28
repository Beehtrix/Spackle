package engine

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/TMHSDigital/spackle/internal/config"
	"github.com/TMHSDigital/spackle/internal/gitx"
)

// Runs are never committed by Spackle, so a runs folder with files tracked
// by git came with the repository and is not read.
func TestTrackedRunsAreNotRead(t *testing.T) {
	if !gitx.Available() {
		t.Skip("git is not installed")
	}
	repo := t.TempDir()
	gitIn(t, repo, "init", "-q", "-b", "main")
	state := filepath.Join(repo, ".spackle")
	run := filepath.Join(RunsDir(state), "99991231-000000-ffffff")
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(run, "ledger.jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRun(state, "latest"); err != nil {
		t.Fatalf("an untracked run was refused: %v", err)
	}
	gitIn(t, repo, "add", "-f", ".spackle")
	gitIn(t, repo, "commit", "-q", "-m", "runs")
	if _, err := ResolveRun(state, "latest"); !errors.Is(err, ErrRefused) {
		t.Fatalf("a tracked run was read: err = %v", err)
	}
}

// A stored proof is held to the rules a scan applies before it runs one,
// and runs in the configured image of its language.
func TestStoredProofIsCheckedBeforeVerifyRunsIt(t *testing.T) {
	images := config.Default().Sandbox.Images
	good := pocManifest{FindingID: "SPK-0000000A", Command: []string{"python", "spackle_poc/poc.py"}, Marker: "m", Language: "python", Image: "someone/else:latest", Files: []string{"spackle_poc/poc.py"}}
	man := good
	man.Files = append([]string{}, good.Files...)
	if err := checkManifest(&man, images); err != nil {
		t.Fatal(err)
	}
	if man.Image != images["python"] {
		t.Fatalf("image = %q, want the configured %q", man.Image, images["python"])
	}
	for name, mutate := range map[string]func(m *pocManifest){
		"program":  func(m *pocManifest) { m.Command = []string{"sh", "-c", "id"} },
		"file":     func(m *pocManifest) { m.Files = []string{"../../outside.py"} },
		"language": func(m *pocManifest) { m.Language = "cobol" },
	} {
		m := good
		m.Files = append([]string{}, good.Files...)
		mutate(&m)
		if err := checkManifest(&m, images); err == nil {
			t.Errorf("%s: a stored proof outside the rules was accepted", name)
		}
	}

	dir := t.TempDir()
	if !within(dir, filepath.Join(dir, "sub")) || !within(dir, dir) || within(filepath.Join(dir, "sub"), dir) || within(dir, filepath.Dir(dir)) {
		t.Fatal("within answers wrongly")
	}
}
