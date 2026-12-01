package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden page in testdata")

// root is the repository root, seen from this package's directory.
var root = filepath.Join("..", "..")

func TestRewriteLink(t *testing.T) {
	published := map[string]string{
		"docs/config.md":   "config.html",
		"docs/findings.md": "findings.html",
	}
	isDir := func(p string) bool { return p == "bench/results" }
	cases := []struct {
		from, dest, want string
	}{
		// Between published documents: the site page, anchor kept.
		{"docs", "config.md", "config.html"},
		{"docs", "config.md#scope", "config.html#scope"},
		{"docs", "./findings.md", "findings.html"},
		{"", "docs/config.md#pricing", "config.html#pricing"},
		{"docs", "/docs/config.md", "config.html"},
		// Repository files that are not published: GitHub, on main.
		{"docs", "../ROADMAP.md", repoURL + "/blob/main/ROADMAP.md"},
		{"docs", "../CONTRIBUTING.md#tests", repoURL + "/blob/main/CONTRIBUTING.md#tests"},
		{"docs", "superpowers/specs/spec.md", repoURL + "/blob/main/docs/superpowers/specs/spec.md"},
		{"docs", "../bench/results", repoURL + "/tree/main/bench/results"},
		{"docs", "/internal/llm/fake.go", repoURL + "/blob/main/internal/llm/fake.go"},
		// Left alone: external URLs, anchors on the same page, other schemes,
		// and paths that leave the repository.
		{"docs", "https://example.com/config.md", "https://example.com/config.md"},
		{"docs", "//example.com/x.md", "//example.com/x.md"},
		{"docs", "#pricing", "#pricing"},
		{"docs", "mailto:security@example.com", "mailto:security@example.com"},
		{"docs", "../../outside.md", "../../outside.md"},
	}
	for _, c := range cases {
		if got := rewriteLink(c.dest, c.from, published, isDir); got != c.want {
			t.Errorf("rewriteLink(%q from %q) = %q, want %q", c.dest, c.from, got, c.want)
		}
	}
}

func TestHeadingIDsMatchGitHub(t *testing.T) {
	ids := newHeadingIDs()
	for _, c := range []struct{ text, want string }{
		{"Scan only what a pull request changed", "scan-only-what-a-pull-request-changed"},
		{"--fail-on and exit codes", "--fail-on-and-exit-codes"},
		{"THREAT_MODEL (draft)", "threat_model-draft"},
		{"Per-stage models", "per-stage-models"},
		{"Budgets", "budgets"},
		{"Budgets", "budgets-1"},
		{"Budgets", "budgets-2"},
		{"Top", "top-1"}, // "top" belongs to the page wrapper
		{"!!!", "section"},
	} {
		if got := ids.next(c.text); got != c.want {
			t.Errorf("id(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}

func TestRenderHeadingIDsUseRenderedText(t *testing.T) {
	_, body, err := renderMarkdown([]byte("# Doc\n\n## The `--since` flag and [links](https://example.com)\n"), "docs", nil, noDirs)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<h2 id="the---since-flag-and-links">`; !strings.Contains(string(body), want) {
		t.Errorf("body lacks %s:\n%s", want, body)
	}
}

func TestRawHTMLIsNotRendered(t *testing.T) {
	src := "# Doc\n\n<script>alert(1)</script>\n\nText with <b onclick=\"x()\">inline</b> HTML.\n\n[click](javascript:alert(1))\n"
	_, body, err := renderMarkdown([]byte(src), "docs", nil, noDirs)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"<script", "<b ", "onclick", "javascript:"} {
		if strings.Contains(string(body), bad) {
			t.Errorf("rendered body contains %q:\n%s", bad, body)
		}
	}
	if !strings.Contains(string(body), "inline") {
		t.Errorf("the text around the raw HTML is missing:\n%s", body)
	}
}

func TestTableAlignmentUsesClasses(t *testing.T) {
	// An inline style attribute would be blocked by the page's CSP.
	_, body, err := renderMarkdown([]byte("# Doc\n\n| a | b |\n| :--- | ---: |\n| 1 | 2 |\n"), "docs", nil, noDirs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "style=") {
		t.Errorf("table has a style attribute:\n%s", body)
	}
	if !strings.Contains(string(body), `<td class="ar">2</td>`) {
		t.Errorf("right-aligned cell lacks the ar class:\n%s", body)
	}
}

func TestGoldenPage(t *testing.T) {
	s := &site{
		base:   "https://example.github.io/Spackle/",
		header: `<header class="top"><a class="brand" href="./">spackle</a></header>`,
		footer: `<footer><p>Footer.</p></footer>`,
		pages: []page{
			{file: "guide.md", out: "guide.html", label: "Guide"},
			{file: "other.md", out: "other.html", label: "Other"},
		},
	}
	src := "# A small guide\n\nRead [the other page](other.md#setup) or the [roadmap](../ROADMAP.md).\n\n## Setup\n\n```shell\nspackle scan .\n```\n\n| Key | Value |\n| :--- | ---: |\n| `a` | 1 |\n"
	got, err := s.renderPage(s.pages[0], []byte(src), noDirs)
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "page.golden.html")
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Errorf("rendered page differs from %s (run go test ./tools/sitedocs -update and read the diff):\n%s", golden, got)
	}
}

var (
	hrefAttr = regexp.MustCompile(`href="([^"]*)"`)
	idAttr   = regexp.MustCompile(`id="([^"]*)"`)
)

// TestRealDocsHaveNoBrokenLinks renders the real docs/ and checks every link
// on the rendered pages and on docs/index.html: a link inside the site must
// reach a file that the site has, and its anchor an id on that page; a link to
// the repository on GitHub must name a file or directory that exists.
func TestRealDocsHaveNoBrokenLinks(t *testing.T) {
	out := t.TempDir()
	s, err := build(root, out)
	if err != nil {
		t.Fatal(err)
	}
	docs := filepath.Join(root, "docs")

	// The site is the rendered pages plus the static files the workflow copies.
	read := func(name string) ([]byte, bool) {
		for _, dir := range []string{out, docs} {
			if b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))); err == nil {
				return b, true
			}
		}
		return nil, false
	}

	pages := []string{"index.html"}
	for _, p := range s.pages {
		pages = append(pages, p.out)
	}
	if len(pages) < 2 {
		t.Fatal("no documents were published")
	}
	sitemap, err := os.ReadFile(filepath.Join(out, "sitemap.xml"))
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range pages {
		if !strings.Contains(string(sitemap), "<loc>"+s.base+strings.TrimSuffix(name, "index.html")+"</loc>") {
			t.Errorf("sitemap.xml does not list %s", name)
		}
		body, ok := read(name)
		if !ok {
			t.Fatalf("%s was not rendered", name)
		}
		for _, m := range hrefAttr.FindAllStringSubmatch(string(body), -1) {
			href := m[1]
			switch {
			case strings.HasPrefix(href, repoURL+"/blob/main/"), strings.HasPrefix(href, repoURL+"/tree/main/"):
				p, _, _ := strings.Cut(href[len(repoURL+"/blob/main/"):], "#")
				if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(p))); err != nil {
					t.Errorf("%s links to %s, which is not in the repository", name, href)
				}
				continue
			case strings.Contains(href, ":"):
				continue // another site, or mailto:
			}
			target, frag, _ := strings.Cut(href, "#")
			switch target {
			case "":
				target = name
			case "./":
				target = "index.html"
			}
			tb, ok := read(target)
			if !ok {
				t.Errorf("%s links to %s, which the site does not have", name, href)
				continue
			}
			if frag != "" && !hasID(tb, frag) {
				t.Errorf("%s links to %s, but %s has no id %q", name, href, target, frag)
			}
		}
	}
}

func hasID(page []byte, id string) bool {
	for _, m := range idAttr.FindAllSubmatch(page, -1) {
		if string(m[1]) == id {
			return true
		}
	}
	return false
}

func TestRealDocsLinkToSitePages(t *testing.T) {
	// docs/index.html points at the rendered pages, not at GitHub file views.
	index, err := os.ReadFile(filepath.Join(root, "docs", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(index), repoURL+"/blob/main/docs/") {
		t.Error("docs/index.html still links to a document on GitHub instead of its page on the site")
	}
}

func noDirs(string) bool { return false }
