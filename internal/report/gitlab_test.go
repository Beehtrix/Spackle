package report

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/TMHSDigital/spackle/internal/finding"
)

// gitlabSchemaPath is the pinned GitLab SAST report schema. See
// testdata/gitlab/README.md for its version and source.
var gitlabSchemaPath = filepath.Join("testdata", "gitlab", "sast-report-format.json")

// The report validates against the pinned schema, for the fixture run, a run
// with hostile content, a failed run, an empty run and a scan of a
// repository subdirectory.
func TestGitLabSASTValidatesAgainstPinnedSchema(t *testing.T) {
	raw, err := os.ReadFile(gitlabSchemaPath)
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("pinned schema is not JSON: %v", err)
	}
	if self, _ := schema["self"].(map[string]any); self["version"] != gitlabSchemaVersion {
		t.Fatalf("pinned schema is version %v, the renderer writes %s", self["version"], gitlabSchemaVersion)
	}

	failed := fixtureRun()
	failed.Outcome = "failed"
	empty := fixtureRun()
	empty.Findings = nil
	empty.Version = ""
	sub := fixtureRun()
	sub.RepoPrefix = "services/api/"
	runs := map[string]Run{"fixture": fixtureRun(), "hostile": hostileRun(), "failed": failed, "empty": empty, "subdirectory": sub}
	names := make([]string, 0, len(runs))
	for name := range runs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		var doc any
		if err := json.Unmarshal(render(t, "gitlab-sast", runs[name]), &doc); err != nil {
			t.Fatalf("%s: output is not JSON: %v", name, err)
		}
		v := schemaValidator{root: schema}
		v.check("$", schema, doc)
		for _, e := range v.errs {
			t.Errorf("%s: %s", name, e)
		}
	}
}

func TestGitLabSAST(t *testing.T) {
	run := fixtureRun()
	run.RepoPrefix = "services/api"
	fs := run.Findings
	accepted := fs[0]
	accepted.ID, accepted.Status, accepted.AcceptReason = "SPK-ACCEPTED", finding.StatusAccepted, "known"
	patched := fs[0]
	patched.ID, patched.Status = "SPK-PATCHED", finding.StatusPatchAvailable
	run.Findings = append(append([]finding.Finding{}, fs...), accepted, patched)

	var rep struct {
		Schema          string `json:"schema"`
		Version         string `json:"version"`
		Vulnerabilities []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Description string `json:"description"`
			Severity    string `json:"severity"`
			Solution    string `json:"solution"`
			Identifiers []struct {
				Type  string `json:"type"`
				Name  string `json:"name"`
				Value string `json:"value"`
				URL   string `json:"url"`
			} `json:"identifiers"`
			Location map[string]any `json:"location"`
		} `json:"vulnerabilities"`
		Scan struct {
			Analyzer  map[string]any `json:"analyzer"`
			Scanner   map[string]any `json:"scanner"`
			Type      string         `json:"type"`
			Status    string         `json:"status"`
			StartTime string         `json:"start_time"`
			EndTime   string         `json:"end_time"`
		} `json:"scan"`
	}
	if err := json.Unmarshal(render(t, "gitlab-sast", run), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Version != "15.2.5" || !strings.Contains(rep.Schema, "/v15.2.5/dist/sast-report-format.json") {
		t.Errorf("schema = %q, version = %q", rep.Schema, rep.Version)
	}

	// Only what fails the run is reported: open and patch available.
	// Fixed, accepted and dismissed findings are left out.
	byID := map[string]int{}
	for i, v := range rep.Vulnerabilities {
		byID[v.ID] = i
	}
	for _, f := range run.Findings {
		_, got := byID[f.ID]
		want := f.Status == finding.StatusOpen || f.Status == finding.StatusPatchAvailable
		if got != want {
			t.Errorf("finding %s (%s): in report = %v, want %v", f.ID, f.Status, got, want)
		}
	}

	sqlID := fixtureFindings()[fxCritical].ID
	sql := rep.Vulnerabilities[byID[sqlID]]
	if sql.Severity != "Critical" {
		t.Errorf("critical finding has severity %q", sql.Severity)
	}
	if !strings.HasPrefix(sql.Name, "SQL injection in the order lookup") {
		t.Errorf("name = %q", sql.Name)
	}
	if sql.Solution == "" || sql.Description == "" {
		t.Errorf("solution %q, description %q", sql.Solution, sql.Description)
	}
	if len(sql.Identifiers) != 2 ||
		sql.Identifiers[0].Type != "spackle_class" || sql.Identifiers[0].Value != "sql-injection" ||
		sql.Identifiers[1].Type != "cwe" || sql.Identifiers[1].Name != "CWE-89" || sql.Identifiers[1].Value != "89" ||
		sql.Identifiers[1].URL != "https://cwe.mitre.org/data/definitions/89.html" {
		t.Errorf("identifiers = %+v", sql.Identifiers)
	}
	wantLoc := map[string]any{"file": "services/api/app/routes/orders.py", "start_line": float64(42), "end_line": float64(44)}
	if !reflect.DeepEqual(sql.Location, wantLoc) {
		t.Errorf("location = %v, want %v", sql.Location, wantLoc)
	}

	xss := rep.Vulnerabilities[byID[fixtureFindings()[fxHigh].ID]]
	if xss.Severity != "High" || len(xss.Location) != 0 || !strings.Contains(xss.Description, "GET /search") {
		t.Errorf("endpoint finding: severity %q, location %v, description %q", xss.Severity, xss.Location, xss.Description)
	}

	for _, s := range []map[string]any{rep.Scan.Analyzer, rep.Scan.Scanner} {
		vendor, _ := s["vendor"].(map[string]any)
		if s["id"] != "spackle" || s["name"] != "Spackle" || s["version"] != "0.1.0" || vendor["name"] == "" {
			t.Errorf("scan tool = %v", s)
		}
	}
	if rep.Scan.Type != "sast" || rep.Scan.Status != "success" ||
		rep.Scan.StartTime != "2026-11-22T12:00:00" || rep.Scan.EndTime != "2026-11-22T12:07:31" {
		t.Errorf("scan = %+v", rep.Scan)
	}

	failed := fixtureRun()
	failed.Outcome = "failed"
	if !strings.Contains(string(render(t, "gitlab-sast", failed)), `"status": "failure"`) {
		t.Error("a failed run must report scan status failure")
	}

	if got := gitlabSeverity("none"); got != "Info" {
		t.Errorf("gitlabSeverity(none) = %q", got)
	}
	if got := gitlabSeverity(""); got != "Unknown" {
		t.Errorf("gitlabSeverity(\"\") = %q", got)
	}
}

// Text from the target is cleaned of control and bidirectional characters,
// as in the other reports.
func TestGitLabSASTCleansControlAndBidiCharacters(t *testing.T) {
	var rep map[string]any
	if err := json.Unmarshal(render(t, "gitlab-sast", hostileRun()), &rep); err != nil {
		t.Fatal(err)
	}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			for _, r := range v {
				if (r < 0x20 && r != '\n' && r != '\t') || (r >= 0x7f && r <= 0x9f) || r == 0x202e {
					t.Fatalf("the GitLab report holds the raw character %U in %q", r, v)
				}
			}
		case map[string]any:
			for _, x := range v {
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(rep)
}

// schemaValidator checks a decoded JSON document against the subset of
// JSON Schema (draft 7) the GitLab report schema uses on the paths Spackle
// fills: type, required, properties, enum, const, pattern, minLength,
// maxLength, items, minItems, maxItems, minimum, $ref, oneOf, allOf and the
// boolean form of additionalProperties.
// Annotations are ignored. Any other keyword on a schema node the document
// reaches is an error, so the check cannot pass by skipping a rule it does
// not understand. It is stricter than the schema in one way: an object key
// that its schema does not declare in properties is an error, to catch a
// misspelled key.
type schemaValidator struct {
	root map[string]any
	errs []string
}

var schemaAnnotations = map[string]bool{
	"description": true, "examples": true, "default": true, "title": true,
	"$schema": true, "$id": true, "self": true, "definitions": true,
}

func (v *schemaValidator) fail(path, format string, a ...any) {
	v.errs = append(v.errs, path+": "+fmt.Sprintf(format, a...))
}

func (v *schemaValidator) resolve(ref string) map[string]any {
	rest, ok := strings.CutPrefix(ref, "#/")
	if !ok {
		return nil
	}
	var node any = v.root
	for _, part := range strings.Split(rest, "/") {
		m, _ := node.(map[string]any)
		node = m[part]
	}
	m, _ := node.(map[string]any)
	return m
}

func (v *schemaValidator) check(path string, schema map[string]any, doc any) {
	keys := make([]string, 0, len(schema))
	for k := range schema {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		kw := schema[k]
		switch k {
		case "$ref":
			target := v.resolve(kw.(string))
			if target == nil {
				v.fail(path, "unresolved $ref %v", kw)
				continue
			}
			v.check(path, target, doc)
		case "type":
			if !schemaTypeOK(kw, doc) {
				v.fail(path, "type %v wanted, got %T", kw, doc)
			}
		case "required":
			m, ok := doc.(map[string]any)
			if !ok {
				continue
			}
			for _, r := range kw.([]any) {
				if _, has := m[r.(string)]; !has {
					v.fail(path, "required key %q is missing", r)
				}
			}
		case "properties":
			m, ok := doc.(map[string]any)
			if !ok {
				continue
			}
			props := kw.(map[string]any)
			for name, val := range m {
				sub, declared := props[name].(map[string]any)
				if !declared {
					v.fail(path, "key %q is not declared by the schema", name)
					continue
				}
				v.check(path+"."+name, sub, val)
			}
		case "enum":
			found := false
			for _, e := range kw.([]any) {
				if reflect.DeepEqual(e, doc) {
					found = true
				}
			}
			if !found {
				v.fail(path, "%v is not one of %v", doc, kw)
			}
		case "const":
			if !reflect.DeepEqual(kw, doc) {
				v.fail(path, "%v is not the constant %v", doc, kw)
			}
		case "pattern":
			if s, ok := doc.(string); ok && !regexp.MustCompile(kw.(string)).MatchString(s) {
				v.fail(path, "%q does not match %s", s, kw)
			}
		case "minLength", "maxLength":
			s, ok := doc.(string)
			if !ok {
				continue
			}
			n := float64(len([]rune(s)))
			if (k == "minLength" && n < kw.(float64)) || (k == "maxLength" && n > kw.(float64)) {
				v.fail(path, "length %v breaks %s %v", n, k, kw)
			}
		case "items":
			arr, ok := doc.([]any)
			if !ok {
				continue
			}
			for i, item := range arr {
				v.check(fmt.Sprintf("%s[%d]", path, i), kw.(map[string]any), item)
			}
		case "minItems", "maxItems":
			arr, ok := doc.([]any)
			if !ok {
				continue
			}
			n := float64(len(arr))
			if (k == "minItems" && n < kw.(float64)) || (k == "maxItems" && n > kw.(float64)) {
				v.fail(path, "%v items breaks %s %v", n, k, kw)
			}
		case "additionalProperties":
			// Only the boolean form. true allows extra keys, which the
			// strict properties check above rejects anyway; false is the
			// same as that check.
			if _, ok := kw.(bool); !ok {
				v.fail(path, "additionalProperties as a schema is not implemented")
			}
		case "minimum":
			if n, ok := doc.(float64); ok && n < kw.(float64) {
				v.fail(path, "%v is below the minimum %v", n, kw)
			}
		case "allOf", "oneOf":
			passed := 0
			for _, sub := range kw.([]any) {
				inner := schemaValidator{root: v.root}
				inner.check(path, sub.(map[string]any), doc)
				if len(inner.errs) == 0 {
					passed++
				} else if k == "allOf" {
					v.errs = append(v.errs, inner.errs...)
				}
			}
			if k == "oneOf" && passed != 1 {
				v.fail(path, "%d of the oneOf branches match, want exactly 1", passed)
			}
		default:
			if !schemaAnnotations[k] {
				v.fail(path, "the schema uses keyword %q, which this check does not implement", k)
			}
		}
	}
}

func schemaTypeOK(kw, doc any) bool {
	types, ok := kw.([]any)
	if !ok {
		types = []any{kw}
	}
	for _, t := range types {
		switch t {
		case "object":
			if _, ok := doc.(map[string]any); ok {
				return true
			}
		case "array":
			if _, ok := doc.([]any); ok {
				return true
			}
		case "string":
			if _, ok := doc.(string); ok {
				return true
			}
		case "boolean":
			if _, ok := doc.(bool); ok {
				return true
			}
		case "null":
			if doc == nil {
				return true
			}
		case "number":
			if _, ok := doc.(float64); ok {
				return true
			}
		case "integer":
			if n, ok := doc.(float64); ok && n == math.Trunc(n) {
				return true
			}
		}
	}
	return false
}

// The validator itself rejects what it should, so a pass means something.
func TestSchemaValidatorRejects(t *testing.T) {
	raw, err := os.ReadFile(gitlabSchemaPath)
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	var good map[string]any
	if err := json.Unmarshal(render(t, "gitlab-sast", fixtureRun()), &good); err != nil {
		t.Fatal(err)
	}
	mutate := map[string]func(m map[string]any){
		"missing scan":       func(m map[string]any) { delete(m, "scan") },
		"bad scan type":      func(m map[string]any) { m["scan"].(map[string]any)["type"] = "dast" },
		"bad time":           func(m map[string]any) { m["scan"].(map[string]any)["start_time"] = "2026-11-22T12:00:00Z" },
		"bad severity":       func(m map[string]any) { vuln(m)["severity"] = "critical" },
		"no identifiers":     func(m map[string]any) { vuln(m)["identifiers"] = []any{} },
		"empty id":           func(m map[string]any) { vuln(m)["id"] = "" },
		"identifier no type": func(m map[string]any) { delete(vuln(m)["identifiers"].([]any)[0].(map[string]any), "type") },
		"undeclared key":     func(m map[string]any) { vuln(m)["serverity"] = "High" },
		"string line":        func(m map[string]any) { vuln(m)["location"].(map[string]any)["start_line"] = "42" },
	}
	for name, fn := range mutate {
		var doc map[string]any
		b, _ := json.Marshal(good)
		_ = json.Unmarshal(b, &doc)
		fn(doc)
		v := schemaValidator{root: schema}
		v.check("$", schema, doc)
		if len(v.errs) == 0 {
			t.Errorf("%s: the validator accepted an invalid report", name)
		}
	}
}

func vuln(m map[string]any) map[string]any {
	return m["vulnerabilities"].([]any)[0].(map[string]any)
}
