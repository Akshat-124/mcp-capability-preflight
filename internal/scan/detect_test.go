package scan

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Akshat-124/mcp-capability-preflight/internal/report"
)

func TestFixturesCoverCapabilities(t *testing.T) {
	root := filepath.Join(moduleRoot(t), "testdata", "fixtures")
	doc := walk(t, root, Options{MaxFiles: 50, MaxBytes: 1 << 20, BinaryProbeBytes: 8192})

	for _, capability := range []string{"shell", "network", "secret_read", "filesystem_write"} {
		if !seen(doc.Findings, capability, "observed", "") {
			t.Fatalf("missing observed %s\n%#v", capability, doc.Findings)
		}
		if !seen(doc.Findings, capability, "inferred", "") {
			t.Fatalf("missing inferred %s\n%#v", capability, doc.Findings)
		}
	}
	checks := []struct {
		path, capability, confidence, snippet string
	}{
		{"observed.go", "shell", "observed", "exec.Command("},
		{"observed.py", "shell", "observed", "subprocess.run"},
		{"observed.js", "network", "observed", "fetch("},
		{"observed.ts", "network", "observed", "fetch("},
		{"observed.sh", "shell", "inferred", "eval"},
	}
	for _, check := range checks {
		want := lineContaining(t, filepath.Join(root, check.path), check.snippet)
		if !seenLine(doc.Findings, check.path, check.capability, check.confidence, want) {
			t.Fatalf("%s %s %s line %d not found in %#v", check.path, check.confidence, check.capability, want, doc.Findings)
		}
	}
	for _, finding := range doc.Findings {
		if finding.Path == "" || finding.Line < 1 || finding.Evidence == "" {
			t.Fatalf("incomplete finding %#v", finding)
		}
		if finding.Confidence == "inferred" && !strings.Contains(finding.Evidence, ";") {
			t.Fatalf("inferred evidence has no reason: %#v", finding)
		}
		if finding.Path == "clean.go" || finding.Path == "other.rb" {
			t.Fatalf("unexpected finding %#v", finding)
		}
	}
	if !skipped(doc, "other.rb", "unsupported") {
		t.Fatalf("skips = %#v", doc.NotReviewed)
	}
}

func seen(findings []report.Finding, capability, confidence, path string) bool {
	for _, finding := range findings {
		if finding.Capability == capability && finding.Confidence == confidence && (path == "" || finding.Path == path) {
			return true
		}
	}
	return false
}

func seenLine(findings []report.Finding, path, capability, confidence string, line int) bool {
	for _, finding := range findings {
		if finding.Path == path && finding.Capability == capability && finding.Confidence == confidence && finding.Line == line {
			return true
		}
	}
	return false
}

func skipped(doc report.ServerReport, path, reason string) bool {
	for _, skip := range doc.NotReviewed {
		if skip.Path == path && skip.Reason == reason {
			return true
		}
	}
	return false
}

func lineContaining(t *testing.T, path, snippet string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	line := 0
	for scanner.Scan() {
		line++
		if strings.Contains(scanner.Text(), snippet) {
			return line
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	t.Fatalf("%s does not contain %q", path, snippet)
	return 0
}
