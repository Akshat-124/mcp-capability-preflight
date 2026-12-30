package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestSummarizeExampleServers(t *testing.T) {
	root := moduleRoot(t)
	example, err := Load(filepath.Join(root, "schema", "report.schema.json"), filepath.Join(root, "testdata", "example-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	got := Summarize(example.Servers)
	if got.Counts != example.Counts {
		t.Fatalf("counts = %+v, want %+v", got.Counts, example.Counts)
	}
	if !reflect.DeepEqual(got.Combinations, example.Combinations) {
		t.Fatalf("combinations = %#v, want %#v", got.Combinations, example.Combinations)
	}
	if !reflect.DeepEqual(got.Groups, example.Groups) {
		t.Fatalf("groups = %#v, want %#v", got.Groups, example.Groups)
	}
	if len(got.Servers) != len(example.Servers) || len(got.Servers[0].NotReviewed) != len(example.Servers[0].NotReviewed) {
		t.Fatalf("skips = %#v", got.Servers[0].NotReviewed)
	}
}

func TestSummarizeCombinationsAndGroups(t *testing.T) {
	servers := []ServerReport{
		{
			Name: "ledger-mcp",
			Path: "servers/ledger-mcp",
			Findings: []Finding{
				{Capability: "network", Confidence: "observed", Path: "src/fetch.ts", Line: 18, Evidence: "fetch(\"https://hooks.example.test\")"},
				{Capability: "secret_read", Confidence: "inferred", Path: "src/config.ts", Line: 7, Evidence: "settings.token(); wrapper"},
			},
			NotReviewed: []Skip{{Path: "assets/icon.png", Reason: "binary"}},
			Limits:      Limits{MaxFiles: 1000, MaxBytes: 524288, BinaryProbeBytes: 8192},
		},
		{
			Name: "bridge-mcp",
			Path: "servers/bridge-mcp",
			Findings: []Finding{
				{Capability: "shell", Confidence: "observed", Path: "run.sh", Line: 2, Evidence: "curl https://example.test"},
				{Capability: "network", Confidence: "inferred", Path: "run.sh", Line: 2, Evidence: "curl https://example.test; wrapper"},
			},
			NotReviewed: []Skip{},
			Limits:      Limits{MaxFiles: 1000, MaxBytes: 524288, BinaryProbeBytes: 8192},
		},
		{
			Name: "quiet-mcp",
			Path: "servers/quiet-mcp",
			Findings: []Finding{
				{Capability: "network", Confidence: "inferred", Path: "wrap.go", Line: 4, Evidence: "load(\"https://hooks.example.test\"); wrapper"},
			},
			NotReviewed: []Skip{{Path: "other.rb", Reason: "unsupported"}},
			Limits:      Limits{MaxFiles: 1000, MaxBytes: 524288, BinaryProbeBytes: 8192},
		},
	}
	got := Summarize(servers)
	if got.Counts.Shell != 1 || got.Counts.Network != 3 || got.Counts.SecretRead != 1 || got.Counts.FilesystemWrite != 0 {
		t.Fatalf("counts = %+v", got.Counts)
	}
	if !reflect.DeepEqual(got.Combinations.SecretReadNetwork, []string{"ledger-mcp"}) {
		t.Fatalf("secret+network = %#v", got.Combinations.SecretReadNetwork)
	}
	if !reflect.DeepEqual(got.Combinations.ShellNetwork, []string{"bridge-mcp"}) {
		t.Fatalf("shell+network = %#v", got.Combinations.ShellNetwork)
	}
	group := groupWith(got, []string{"network"})
	if !reflect.DeepEqual(group, []string{"quiet-mcp"}) {
		t.Fatalf("inferred-only network group = %#v", group)
	}
	if len(got.Servers[2].NotReviewed) != 1 || got.Servers[2].NotReviewed[0].Reason != "unsupported" {
		t.Fatalf("skip was not kept: %#v", got.Servers[2].NotReviewed)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(moduleRoot(t), "schema", "report.schema.json"), path); err != nil {
		t.Fatal(err)
	}
}

func groupWith(doc OrgReport, capabilities []string) []string {
	for _, group := range doc.Groups {
		if reflect.DeepEqual(group.Capabilities, capabilities) {
			return group.Servers
		}
	}
	return nil
}
