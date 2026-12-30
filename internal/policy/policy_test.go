package policy_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage/inmem"

	"github.com/Akshat-124/mcp-capability-preflight/internal/report"
)

var capabilities = []string{"shell", "network", "secret_read", "filesystem_write"}

func TestUnknownServerIsDeniedForAllFour(t *testing.T) {
	data := shippedAllow(t)
	for _, action := range capabilities {
		if allowed(t, data, "unknown-mcp", action) {
			t.Fatalf("%s allowed for an unknown server", action)
		}
	}
}

func TestListedActionIsAllowedAndTheOthersStayDenied(t *testing.T) {
	data := map[string]any{
		"allow": map[string]any{
			"ledger-mcp": []any{"network"},
		},
	}
	if !allowed(t, data, "ledger-mcp", "network") {
		t.Fatal("listed network action was denied")
	}
	for _, action := range []string{"shell", "secret_read", "filesystem_write"} {
		if allowed(t, data, "ledger-mcp", action) {
			t.Fatalf("%s allowed without being listed", action)
		}
	}
	for _, action := range capabilities {
		if allowed(t, data, "notes-mcp", action) {
			t.Fatalf("unlisted server allowed for %s", action)
		}
	}
}

func TestActionOutsideTheFourStaysDenied(t *testing.T) {
	data := map[string]any{
		"allow": map[string]any{
			"ledger-mcp": []any{"exec"},
		},
	}
	if allowed(t, data, "ledger-mcp", "exec") {
		t.Fatal("unknown action was allowed")
	}
}

func TestAllowEntryMustBeAnArray(t *testing.T) {
	data := map[string]any{
		"allow": map[string]any{
			"ledger-mcp": "network",
		},
	}
	if allowed(t, data, "ledger-mcp", "network") {
		t.Fatal("string allow entry was treated as a list")
	}
}

func TestMarkdownPolicyNoteMatchesBundlePath(t *testing.T) {
	root := moduleRoot(t)
	for _, name := range []string{"preflight.rego", "allow.json", "README.md"} {
		if _, err := os.Stat(filepath.Join(root, "policy", name)); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := report.Load(filepath.Join(root, "schema", "report.schema.json"), filepath.Join(root, "testdata", "example-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	note := report.Render(doc)
	if !strings.Contains(note, "The starter policy is in policy/.") {
		t.Fatal("markdown policy note does not point at policy/")
	}
	if !strings.Contains(note, "The buyer reviews that policy before any gateway enforces it.") {
		t.Fatal("markdown policy note does not say the buyer reviews it")
	}
	if !strings.Contains(note, "unless that action is listed for the server in the allow list") {
		t.Fatal("markdown policy note does not match the allow rule")
	}
}

func shippedAllow(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(moduleRoot(t), "policy", "allow.json"))
	if err != nil {
		t.Fatal(err)
	}
	var allow any
	if err := json.Unmarshal(raw, &allow); err != nil {
		t.Fatal(err)
	}
	object, ok := allow.(map[string]any)
	if !ok || len(object) != 0 {
		t.Fatalf("allow.json = %#v, want an empty object", allow)
	}
	return map[string]any{"allow": object}
}

func allowed(t *testing.T, data map[string]any, server, action string) bool {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(moduleRoot(t), "policy", "preflight.rego"))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rego.New(
		rego.Query("data.preflight.allow"),
		rego.Module("preflight.rego", string(src)),
		rego.Store(inmem.NewFromObject(data)),
		rego.Input(map[string]any{"server": server, "action": action}),
	).Eval(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		t.Fatalf("result = %#v", rs)
	}
	value, ok := rs[0].Expressions[0].Value.(bool)
	if !ok {
		t.Fatalf("allow = %#v, want bool", rs[0].Expressions[0].Value)
	}
	return value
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
