package scan

import (
	"bytes"
	"path/filepath"
	"strings"

	"github.com/Akshat-124/mcp-capability-preflight/internal/report"
)

const (
	kindData = iota
	kindScanned
	kindUnsupported
)

type rule struct {
	capability string
	match      func(string) bool
	why        string
}

func kindOf(path string) int {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go", ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".sh", ".bash":
		return kindScanned
	case ".rb", ".java", ".rs", ".c", ".cc", ".cpp", ".h", ".hh", ".cs", ".php",
		".swift", ".kt", ".kts", ".scala", ".lua", ".pl", ".pm", ".ex", ".exs",
		".dart", ".zig", ".r":
		return kindUnsupported
	default:
		return kindData
	}
}

func family(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go":
		return "go"
	case ".py":
		return "py"
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx":
		return "js"
	case ".sh", ".bash":
		return "sh"
	default:
		return ""
	}
}

func detect(rel string, src []byte) []report.Finding {
	fam := family(rel)
	if fam == "" {
		return nil
	}
	var out []report.Finding
	for i, raw := range bytes.Split(src, []byte("\n")) {
		line := strings.TrimSpace(strings.TrimRight(string(raw), "\r"))
		if line == "" || isComment(fam, line) {
			continue
		}
		seen := map[string]bool{}
		for _, item := range observedRules(fam) {
			if seen[item.capability] || !item.match(line) {
				continue
			}
			out = append(out, makeFinding(rel, i+1, item.capability, "observed", line, ""))
			seen[item.capability] = true
		}
		for _, item := range inferredRules(fam) {
			if seen[item.capability] || !item.match(line) {
				continue
			}
			out = append(out, makeFinding(rel, i+1, item.capability, "inferred", line, item.why))
			seen[item.capability] = true
		}
	}
	return out
}

func observedRules(fam string) []rule {
	switch fam {
	case "go":
		return []rule{
			{capability: "shell", match: hasAny("exec.Command(", "exec.CommandContext(", "syscall.Exec(", "syscall.ForkExec(", "os.StartProcess(")},
			{capability: "network", match: hasAny("http.Get(", "http.Post(", "http.Head(", "http.NewRequest(", "net.Dial(")},
			{capability: "secret_read", match: goSecret},
			{capability: "filesystem_write", match: hasAny("os.WriteFile(", "os.Create(", "os.OpenFile(")},
		}
	case "py":
		return []rule{
			{capability: "shell", match: hasAny("subprocess.", "os.system(", "os.popen(")},
			{capability: "network", match: hasAny("urlopen(", "requests.get(", "requests.post(", "socket.create_connection(", "http.client.")},
			{capability: "secret_read", match: pySecret},
			{capability: "filesystem_write", match: pyWrite},
		}
	case "js":
		return []rule{
			{capability: "shell", match: hasAny("execFile(", "execSync(", "spawnSync(", "spawn(", "child_process.exec(")},
			{capability: "network", match: hasAny("fetch(", "http.get(", "https.get(", "net.connect(", "axios.")},
			{capability: "secret_read", match: hasAny("process.env")},
			{capability: "filesystem_write", match: hasAny("writeFile(", "writeFileSync(", "appendFile(", "appendFileSync(", "createWriteStream(")},
		}
	case "sh":
		return []rule{
			{capability: "shell", match: shCommand},
			{capability: "network", match: hasAny("curl ", "curl\t", "wget ", "wget\t")},
			{capability: "secret_read", match: hasAny(".env", "id_rsa", ".pem")},
			{capability: "filesystem_write", match: hasAny(" >", ">>")},
		}
	default:
		return nil
	}
}

func inferredRules(fam string) []rule {
	common := []rule{
		{capability: "shell", match: hasAny("bash -c", "sh -c", "cmd /c"), why: "shell string, not a direct process API"},
		{capability: "network", match: inferredURL, why: "URL passed to a wrapper, not a direct client call"},
		{capability: "secret_read", match: hasAny(".token(", "getSecret(", "load_dotenv("), why: "wrapper call, not a direct environment read"},
		{capability: "filesystem_write", match: hasAny(".Write(", ".write(", ".write_text(", ".write_bytes("), why: "wrapper write, not a direct create or write API"},
	}
	switch fam {
	case "go", "py", "js":
		return common
	case "sh":
		return []rule{
			{capability: "shell", match: hasAny("eval "), why: "eval, not a direct command"},
			{capability: "network", match: inferredURL, why: "URL passed to a wrapper, not a direct client call"},
		}
	default:
		return nil
	}
}

func hasAny(parts ...string) func(string) bool {
	return func(line string) bool {
		for _, part := range parts {
			if strings.Contains(line, part) {
				return true
			}
		}
		return false
	}
}

func goSecret(line string) bool {
	if strings.Contains(line, "os.Getenv(") || strings.Contains(line, "os.LookupEnv(") {
		return true
	}
	return strings.Contains(line, ".env") && (strings.Contains(line, "os.ReadFile(") || strings.Contains(line, "os.Open("))
}

func pySecret(line string) bool {
	if strings.Contains(line, "os.getenv(") || strings.Contains(line, "os.environ") {
		return true
	}
	return strings.Contains(line, "open(") && (strings.Contains(line, ".env") || strings.Contains(line, "id_rsa") || strings.Contains(line, ".pem"))
}

func pyWrite(line string) bool {
	if !strings.Contains(line, "open(") {
		return false
	}
	for _, mode := range []string{`"w`, `'w`, `"a`, `'a`, `"x`, `'x`} {
		if strings.Contains(line, mode) {
			return true
		}
	}
	return false
}

func shCommand(line string) bool {
	if strings.HasPrefix(line, "eval ") || strings.Contains(line, " eval ") {
		return false
	}
	if strings.Contains(line, "=") && !strings.Contains(line, " ") {
		return false
	}
	return true
}

func inferredURL(line string) bool {
	return strings.Contains(line, "(") && (strings.Contains(line, "https://") || strings.Contains(line, "http://"))
}

func isComment(fam, line string) bool {
	switch fam {
	case "go", "js":
		return strings.HasPrefix(line, "//")
	case "py", "sh":
		return strings.HasPrefix(line, "#")
	default:
		return false
	}
}

func makeFinding(path string, line int, capability, confidence, source, why string) report.Finding {
	text := source
	if why != "" {
		text = source + "; " + why
	}
	if len(text) > 240 {
		text = text[:237] + "..."
	}
	return report.Finding{
		Capability: capability,
		Confidence: confidence,
		Path:       path,
		Line:       line,
		Evidence:   text,
	}
}
