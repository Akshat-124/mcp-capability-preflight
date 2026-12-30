package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Akshat-124/mcp-capability-preflight/internal/report"
)

func TestScanTestdataFinishesWhenFindingsExist(t *testing.T) {
	root := moduleRoot(t)
	out := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	code := runScan([]string{"-out", out, filepath.Join(root, "testdata")}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr.String())
	}
	text := stdout.String()
	if !strings.Contains(text, "limits: 1000 files, 524288 bytes, binary probe 8192 bytes\n") {
		t.Fatalf("stdout missing limits:\n%s", text)
	}
	raw, err := os.ReadFile(filepath.Join(out, "server.json"))
	if err != nil {
		t.Fatal(err)
	}
	var server report.ServerReport
	if err := json.Unmarshal(raw, &server); err != nil {
		t.Fatal(err)
	}
	if server.Name != "testdata" {
		t.Fatalf("name = %s", server.Name)
	}
	if len(server.Findings) == 0 {
		t.Fatal("expected findings, exit 0 should still be a finished scan")
	}
	if !strings.Contains(text, "not_reviewed: "+strconv.Itoa(len(server.NotReviewed))+"\n") {
		t.Fatalf("stdout missing not_reviewed count:\n%s", text)
	}
	var skipped bool
	for _, skip := range server.NotReviewed {
		if skip.Path == "fixtures/other.rb" && skip.Reason == "unsupported" {
			skipped = true
		}
	}
	if !skipped {
		t.Fatalf("skips = %#v", server.NotReviewed)
	}
	md, err := os.ReadFile(filepath.Join(out, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	reportText := string(md)
	for _, heading := range []string{
		"## Executive summary",
		"## Findings",
		"## Org graph",
		"## Policy",
		"## Limits",
		"secret_read+network",
		"shell+network",
		"The starter policy is in policy/.",
	} {
		if !strings.Contains(reportText, heading) {
			t.Fatalf("report missing %s", heading)
		}
	}
}

func TestScanMissingPathExitsNonZero(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	code := runScan([]string{"-out", out, filepath.Join(t.TempDir(), "missing")}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("missing path exited 0")
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("output directory was created for a missing path")
	}
}

func TestScanFilePathExitsNonZero(t *testing.T) {
	root := moduleRoot(t)
	var stdout, stderr bytes.Buffer
	code := runScan([]string{filepath.Join(root, "testdata", "example-report.json")}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("file path exited 0")
	}
}

func TestScanRequiresOnePath(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runScan(nil, &stdout, &stderr); code == 0 {
		t.Fatal("no path exited 0")
	}
	stdout.Reset()
	stderr.Reset()
	if code := runScan([]string{"one", "two"}, &stdout, &stderr); code == 0 {
		t.Fatal("two paths exited 0")
	}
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
