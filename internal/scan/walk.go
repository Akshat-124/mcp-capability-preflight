// Package scan walks a local tree and applies the v0 read limits.
// It does not detect capabilities. Findings stay empty.
package scan

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Akshat-124/mcp-capability-preflight/internal/report"
)

const (
	// DefaultMaxFiles is the number of regular files one walk will open.
	DefaultMaxFiles = 1000
	// DefaultMaxBytes is the largest file the walk will read.
	DefaultMaxBytes = 512 * 1024
	// DefaultBinaryProbeBytes is how far into a file the NUL check looks.
	DefaultBinaryProbeBytes = 8192
)

// Options are the limits for one walk. Zero means the v0 default.
// A negative limit is rejected.
type Options struct {
	MaxFiles         int
	MaxBytes         int
	BinaryProbeBytes int
}

// openFile is the only way the walker reads file bytes.
// Tests replace it to prove a capped walk does not open every file.
var openFile = os.Open

// Walk reads root and returns one server report.
// Symlinks are not followed, so a link that leaves the root is never opened.
// The walk does not execute the tree and does not make a network call.
func Walk(root string, opt Options) (report.ServerReport, error) {
	opt, err := normalize(opt)
	if err != nil {
		return report.ServerReport{}, err
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return report.ServerReport{}, err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return report.ServerReport{}, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return report.ServerReport{}, err
	}
	if !info.IsDir() {
		return report.ServerReport{}, fmt.Errorf("%s is not a directory", root)
	}

	doc := report.ServerReport{
		Name:        filepath.Base(resolved),
		Path:        filepath.ToSlash(resolved),
		Findings:    []report.Finding{},
		NotReviewed: []report.Skip{},
		Limits: report.Limits{
			MaxFiles:         opt.MaxFiles,
			MaxBytes:         opt.MaxBytes,
			BinaryProbeBytes: opt.BinaryProbeBytes,
		},
	}

	visited := 0
	err = filepath.WalkDir(resolved, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == resolved {
			return nil
		}
		// WalkDir does not follow symlinks. A symlink file or directory,
		// including one whose target is outside this root, is left unopened.
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		if visited >= opt.MaxFiles {
			doc.NotReviewed = append(doc.NotReviewed, report.Skip{Path: "", Reason: "file_limit"})
			return fs.SkipAll
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(resolved, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if info.Size() > int64(opt.MaxBytes) {
			doc.NotReviewed = append(doc.NotReviewed, report.Skip{Path: rel, Reason: "byte_limit"})
			visited++
			return nil
		}
		binary, err := probeBinary(path, opt)
		if err != nil {
			return err
		}
		if binary {
			doc.NotReviewed = append(doc.NotReviewed, report.Skip{Path: rel, Reason: "binary"})
		}
		visited++
		return nil
	})
	if err != nil {
		return report.ServerReport{}, err
	}
	return doc, nil
}

func probeBinary(path string, opt Options) (bool, error) {
	f, err := openFile(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	n := opt.BinaryProbeBytes
	if n > opt.MaxBytes {
		n = opt.MaxBytes
	}
	buf := make([]byte, n)
	read, err := io.ReadFull(f, buf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		err = nil
	}
	if err != nil {
		return false, err
	}
	return bytes.IndexByte(buf[:read], 0) >= 0, nil
}

func normalize(opt Options) (Options, error) {
	if opt.MaxFiles < 0 || opt.MaxBytes < 0 || opt.BinaryProbeBytes < 0 {
		return Options{}, fmt.Errorf("scan limits must be zero or positive")
	}
	if opt.MaxFiles == 0 {
		opt.MaxFiles = DefaultMaxFiles
	}
	if opt.MaxBytes == 0 {
		opt.MaxBytes = DefaultMaxBytes
	}
	if opt.BinaryProbeBytes == 0 {
		opt.BinaryProbeBytes = DefaultBinaryProbeBytes
	}
	return opt, nil
}
