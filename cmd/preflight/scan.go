package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Akshat-124/mcp-capability-preflight/internal/report"
	"github.com/Akshat-124/mcp-capability-preflight/internal/scan"
)

// runScan walks one local directory and writes its reports.
// Exit 0 means the scan finished, even when findings exist.
// A missing or unreadable path exits non-zero.
func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("out", "out", "directory for server.json and report.md")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: preflight scan [-out dir] <path>")
		return 2
	}
	server, err := scan.Walk(fs.Arg(0), scan.Options{})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := writeScan(server, *outDir); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "limits: %d files, %d bytes, binary probe %d bytes\n",
		server.Limits.MaxFiles, server.Limits.MaxBytes, server.Limits.BinaryProbeBytes)
	fmt.Fprintf(stdout, "not_reviewed: %d\n", len(server.NotReviewed))
	fmt.Fprintf(stdout, "json: %s\n", filepath.Join(*outDir, "server.json"))
	fmt.Fprintf(stdout, "markdown: %s\n", filepath.Join(*outDir, "report.md"))
	return 0
}

func writeScan(server report.ServerReport, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(server); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "server.json"), buf.Bytes(), 0o644); err != nil {
		return err
	}
	doc := report.Summarize([]report.ServerReport{server})
	return os.WriteFile(filepath.Join(dir, "report.md"), []byte(report.Render(doc)), 0o644)
}
