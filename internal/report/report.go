// Package report loads an organisation preflight report and checks it
// against the JSON schema.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// OrgReport is the document the workspace renders.
type OrgReport struct {
	Servers      []ServerReport `json:"servers"`
	Counts       Counts         `json:"counts"`
	Combinations Combinations   `json:"combinations"`
	Groups       []Group        `json:"groups"`
}

// ServerReport is one scanned tree.
type ServerReport struct {
	Name        string    `json:"name"`
	Path        string    `json:"path"`
	Findings    []Finding `json:"findings"`
	NotReviewed []Skip    `json:"not_reviewed"`
	Limits      Limits    `json:"limits"`
}

// Finding is one capability in reviewed source.
type Finding struct {
	Capability string `json:"capability"`
	Confidence string `json:"confidence"`
	Path       string `json:"path"`
	Line       int    `json:"line"`
	Evidence   string `json:"evidence"`
}

// Skip is a file or remainder the walk did not review.
type Skip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Limits are the values applied to a server.
type Limits struct {
	MaxFiles         int `json:"max_files"`
	MaxBytes         int `json:"max_bytes"`
	BinaryProbeBytes int `json:"binary_probe_bytes"`
}

// Counts is how many servers have each capability at least once.
type Counts struct {
	Shell           int `json:"shell"`
	Network         int `json:"network"`
	SecretRead      int `json:"secret_read"`
	FilesystemWrite int `json:"filesystem_write"`
}

// Combinations names the two reaches the report always lists.
type Combinations struct {
	SecretReadNetwork []string `json:"secret_read+network"`
	ShellNetwork      []string `json:"shell+network"`
}

// Group is one capability set and the servers that have exactly that set.
type Group struct {
	Capabilities []string `json:"capabilities"`
	Servers      []string `json:"servers"`
}

// Load reads a report and refuses it when it does not match the schema.
func Load(schemaPath, reportPath string) (OrgReport, error) {
	compiler := jsonschema.NewCompiler()
	schema, err := compiler.Compile(schemaPath)
	if err != nil {
		return OrgReport{}, fmt.Errorf("compile schema: %w", err)
	}
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return OrgReport{}, fmt.Errorf("read report: %w", err)
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return OrgReport{}, fmt.Errorf("decode report: %w", err)
	}
	if err := schema.Validate(instance); err != nil {
		return OrgReport{}, fmt.Errorf("report does not match schema: %w", err)
	}
	var doc OrgReport
	if err := json.Unmarshal(raw, &doc); err != nil {
		return OrgReport{}, fmt.Errorf("unmarshal report: %w", err)
	}
	return doc, nil
}
