package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderExampleMatchesGolden(t *testing.T) {
	root := moduleRoot(t)
	doc, err := Load(filepath.Join(root, "schema", "report.schema.json"), filepath.Join(root, "testdata", "example-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	got := Render(doc)
	raw, err := os.ReadFile(filepath.Join(root, "testdata", "example-report.md"))
	if err != nil {
		t.Fatal(err)
	}
	want := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if got != want {
		t.Fatalf("markdown mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
	headings := []string{
		"## Executive summary",
		"## Findings",
		"## Org graph",
		"## Policy",
		"## Limits",
	}
	last := -1
	for _, heading := range headings {
		at := strings.Index(want, heading)
		if at < 0 || at <= last {
			t.Fatalf("golden section order missing %s", heading)
		}
		last = at
	}
	for _, name := range []string{"secret_read+network", "shell+network"} {
		if !strings.Contains(want, name) {
			t.Fatalf("golden missing %s", name)
		}
	}
	assertNoVerdict(t, want)
}

func TestRenderEmptyFindingsStillPrintsLimits(t *testing.T) {
	doc := OrgReport{
		Servers: []ServerReport{{
			Name:        "quiet-mcp",
			Path:        "servers/quiet-mcp",
			Findings:    []Finding{},
			NotReviewed: []Skip{{Path: "other.rb", Reason: "unsupported"}},
			Limits:      Limits{MaxFiles: 1000, MaxBytes: 524288, BinaryProbeBytes: 8192},
		}},
		Combinations: Combinations{},
		Groups:       []Group{{Capabilities: []string{}, Servers: []string{"quiet-mcp"}}},
	}
	got := Render(doc)
	if !strings.Contains(got, "No findings were recorded for the reviewed files.") {
		t.Fatalf("missing empty-findings sentence:\n%s", got)
	}
	if !strings.Contains(got, "## Limits") {
		t.Fatal("limits section missing")
	}
	if !strings.Contains(got, "other.rb") || !strings.Contains(got, "unsupported") {
		t.Fatalf("skip missing:\n%s", got)
	}
	if !strings.Contains(got, "None.") {
		t.Fatal("empty combination list should say None.")
	}
	if strings.Contains(got, "| Capability | Confidence |") {
		t.Fatal("empty findings rendered a findings table")
	}
	assertNoVerdict(t, got)
}

func TestRenderEscapesTablePipesAndKeepsEmptySkipPath(t *testing.T) {
	doc := OrgReport{
		Servers: []ServerReport{{
			Name: "pipe-mcp",
			Path: "servers/pipe-mcp",
			Findings: []Finding{{
				Capability: "shell",
				Confidence: "observed",
				Path:       "a|b.go",
				Line:       1,
				Evidence:   "cmd | tee",
			}},
			NotReviewed: []Skip{{Path: "", Reason: "file_limit"}},
			Limits:      Limits{MaxFiles: 1000, MaxBytes: 524288, BinaryProbeBytes: 8192},
		}},
	}
	got := Render(doc)
	if !strings.Contains(got, `a\|b.go`) || !strings.Contains(got, `cmd \| tee`) {
		t.Fatalf("pipes not escaped:\n%s", got)
	}
	if !strings.Contains(got, "|  | file_limit |") {
		t.Fatalf("empty skip path was rewritten:\n%s", got)
	}
	assertNoVerdict(t, got)
}

func assertNoVerdict(t *testing.T, text string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, word := range []string{"safe", "malicious", "clean", "passed"} {
		if strings.Contains(lower, word) {
			t.Fatalf("report contains %q", word)
		}
	}
}
