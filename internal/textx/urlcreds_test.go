package textx

import "testing"

func TestStripURLCreds(t *testing.T) {
	cases := map[string]string{
		"clone https://user:pw0451@host/x.git: failed":  "clone https://host/x.git: failed",
		"https://TOKEN0451@host/x.git":                  "https://host/x.git",
		"http://user:p@ss0451@host/x.git":               "http://host/x.git",
		"http://user:a/b0451@host/x.git":                "http://host/x.git",
		"https://u:p@ss/w@rd0451@host/r.git":            "https://host/r.git",
		"x https://a:b@h/p and ssh://u@h2/r":            "x https://h/p and ssh://h2/r",
		"https://gitlab.test/@group/repo.git":           "https://gitlab.test/@group/repo.git",
		"https://github.com/org/repo@v2.git":            "https://github.com/org/repo@v2.git",
		"https://staging.example.test/?next=a@b":        "https://staging.example.test/?next=a@b",
		"https://registry.npmjs.org/@scope/pkg":         "https://registry.npmjs.org/@scope/pkg",
		"http://host:8080/path@x/y":                     "http://host:8080/path@x/y",
		"no url here, just user@example.test and a:b@c": "no url here, just user@example.test and a:b@c",
	}
	for in, want := range cases {
		if got := StripURLCreds(in); got != want {
			t.Errorf("StripURLCreds(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestURLHasPassword(t *testing.T) {
	for in, want := range map[string]bool{
		"https://user:pw@host/x.git":         true,
		"http://user:a/b@host/x.git":         true,
		"https://user@bitbucket.org/o/r.git": false,
		"https://host/@scope/repo.git":       false,
		"https://host/x.git":                 false,
		"https://host:8443/x.git":            false,
	} {
		if got := URLHasPassword(in); got != want {
			t.Errorf("URLHasPassword(%q) = %v, want %v", in, got, want)
		}
	}
}
