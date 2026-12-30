package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Akshat-124/mcp-capability-preflight/internal/report"
)

func TestWalkLeavesFindingsEmpty(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.go"), []byte("package main\nfunc main() {}\n"))
	doc := walk(t, root, Options{MaxFiles: 10, MaxBytes: 1024, BinaryProbeBytes: 64})
	if len(doc.Findings) != 0 {
		t.Fatalf("findings = %#v", doc.Findings)
	}
	if len(doc.NotReviewed) != 0 {
		t.Fatalf("skips = %#v", doc.NotReviewed)
	}
	if doc.Name != filepath.Base(root) {
		t.Fatalf("name = %s", doc.Name)
	}
}

func TestBinaryFileIsSkipped(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "note.txt"), []byte("plain text"))
	writeFile(t, filepath.Join(root, "icon.bin"), []byte{0x00, 0x01, 0x02})
	doc := walk(t, root, Options{MaxFiles: 10, MaxBytes: 1024, BinaryProbeBytes: 64})
	if len(doc.Findings) != 0 {
		t.Fatalf("findings = %#v", doc.Findings)
	}
	if len(doc.NotReviewed) != 1 || doc.NotReviewed[0].Path != "icon.bin" || doc.NotReviewed[0].Reason != "binary" {
		t.Fatalf("skips = %#v", doc.NotReviewed)
	}
}

func TestByteLimitDoesNotOpenTheFile(t *testing.T) {
	root := t.TempDir()
	big := filepath.Join(root, "blob.txt")
	writeFile(t, big, bytesRepeat('a', 32))
	opened := trackOpens(t)
	doc := walk(t, root, Options{MaxFiles: 10, MaxBytes: 8, BinaryProbeBytes: 8})
	if len(doc.NotReviewed) != 1 || doc.NotReviewed[0].Path != "blob.txt" || doc.NotReviewed[0].Reason != "byte_limit" {
		t.Fatalf("skips = %#v", doc.NotReviewed)
	}
	if len(opened.paths) != 0 {
		t.Fatalf("opened %v", opened.paths)
	}
}

func TestFileCapStopsBeforeReadingTheRest(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt"} {
		writeFile(t, filepath.Join(root, name), []byte("text"))
	}
	opened := trackOpens(t)
	doc := walk(t, root, Options{MaxFiles: 2, MaxBytes: 1024, BinaryProbeBytes: 64})
	if len(doc.Findings) != 0 {
		t.Fatalf("findings = %#v", doc.Findings)
	}
	if len(doc.NotReviewed) != 1 || doc.NotReviewed[0].Reason != "file_limit" || doc.NotReviewed[0].Path != "" {
		t.Fatalf("skips = %#v", doc.NotReviewed)
	}
	if doc.Limits.MaxFiles != 2 {
		t.Fatalf("limits = %+v", doc.Limits)
	}
	if len(opened.paths) != 2 {
		t.Fatalf("opened %d files: %v", len(opened.paths), opened.paths)
	}
	for _, path := range opened.paths {
		base := filepath.Base(path)
		if base != "a.txt" && base != "b.txt" {
			t.Fatalf("opened a file past the cap: %s", base)
		}
	}
}

func TestSymlinkOutsideRootIsNotOpened(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	writeFile(t, outside, []byte("do not read"))
	link := filepath.Join(root, "jump.txt")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink not available: %v", err)
	}
	opened := trackOpens(t)
	doc := walk(t, root, Options{MaxFiles: 10, MaxBytes: 1024, BinaryProbeBytes: 64})
	if len(doc.Findings) != 0 || len(doc.NotReviewed) != 0 {
		t.Fatalf("doc findings %#v skips %#v", doc.Findings, doc.NotReviewed)
	}
	for _, path := range opened.paths {
		if filepath.Clean(path) == filepath.Clean(outside) || filepath.Clean(path) == filepath.Clean(link) {
			t.Fatalf("opened symlink or its target: %s", path)
		}
	}
}

func TestDefaultsOnEmptyDirectory(t *testing.T) {
	doc := walk(t, t.TempDir(), Options{})
	if doc.Limits.MaxFiles != DefaultMaxFiles || doc.Limits.MaxBytes != DefaultMaxBytes || doc.Limits.BinaryProbeBytes != DefaultBinaryProbeBytes {
		t.Fatalf("limits = %+v", doc.Limits)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"findings":[]`) || !strings.Contains(string(raw), `"not_reviewed":[]`) {
		t.Fatalf("empty slices must encode as arrays: %s", raw)
	}
}

func TestWalkResultFitsTheServerSchema(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "note.txt"), []byte("plain"))
	writeFile(t, filepath.Join(root, "icon.bin"), []byte{0})
	doc := walk(t, root, Options{MaxFiles: 10, MaxBytes: 1024, BinaryProbeBytes: 32})
	org := report.OrgReport{
		Servers: []report.ServerReport{doc},
		Counts:  report.Counts{},
		Combinations: report.Combinations{
			SecretReadNetwork: []string{},
			ShellNetwork:      []string{},
		},
		Groups: []report.Group{},
	}
	raw, err := json.Marshal(org)
	if err != nil {
		t.Fatal(err)
	}
	schema := filepath.Join(moduleRoot(t), "schema", "report.schema.json")
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := report.Load(schema, path); err != nil {
		t.Fatal(err)
	}
}

func walk(t *testing.T, root string, opt Options) report.ServerReport {
	t.Helper()
	doc, err := Walk(root, opt)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

type openLog struct {
	paths []string
}

func trackOpens(t *testing.T) *openLog {
	t.Helper()
	log := &openLog{}
	prev := openFile
	openFile = func(name string) (*os.File, error) {
		log.paths = append(log.paths, name)
		return prev(name)
	}
	t.Cleanup(func() { openFile = prev })
	return log
}

func writeFile(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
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
