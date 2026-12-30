package report

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestExampleReportMatchesSchema(t *testing.T) {
	root := moduleRoot(t)
	doc, err := Load(filepath.Join(root, "schema", "report.schema.json"), filepath.Join(root, "testdata", "example-report.json"))
	if err != nil {
		t.Fatalf("load example: %v", err)
	}
	if !hasConfidence(doc, "observed") || !hasConfidence(doc, "inferred") {
		t.Fatal("example needs one observed finding and one inferred finding")
	}
	if !hasSkip(doc) {
		t.Fatal("example needs one not_reviewed skip")
	}
	if doc.Counts.Shell != 1 || doc.Counts.Network != 1 || doc.Counts.SecretRead != 1 || doc.Counts.FilesystemWrite != 0 {
		t.Fatalf("counts = %+v", doc.Counts)
	}
	if len(doc.Combinations.SecretReadNetwork) != 1 || doc.Combinations.SecretReadNetwork[0] != "ledger-mcp" {
		t.Fatalf("secret+network = %#v", doc.Combinations.SecretReadNetwork)
	}
	if len(doc.Combinations.ShellNetwork) != 0 {
		t.Fatalf("shell+network = %#v", doc.Combinations.ShellNetwork)
	}
}

func TestRejectsUnknownCapability(t *testing.T) {
	root := moduleRoot(t)
	schemaPath := filepath.Join(root, "schema", "report.schema.json")
	raw, err := os.ReadFile(filepath.Join(root, "testdata", "example-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	broken := bytes.Replace(raw, []byte(`"capability": "network"`), []byte(`"capability": "exec"`), 1)
	path := filepath.Join(t.TempDir(), "broken.json")
	if err := os.WriteFile(path, broken, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(schemaPath, path); err == nil {
		t.Fatal("expected schema to reject capability exec")
	}
}

func hasConfidence(doc OrgReport, confidence string) bool {
	for _, server := range doc.Servers {
		for _, finding := range server.Findings {
			if finding.Confidence == confidence {
				return true
			}
		}
	}
	return false
}

func hasSkip(doc OrgReport) bool {
	for _, server := range doc.Servers {
		if len(server.NotReviewed) > 0 {
			return true
		}
	}
	return false
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
