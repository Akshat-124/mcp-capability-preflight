package web

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Akshat-124/mcp-capability-preflight/internal/auth"
	"github.com/Akshat-124/mcp-capability-preflight/internal/report"
	"golang.org/x/crypto/bcrypt"
)

func TestSignupSeesReportAndSignOut(t *testing.T) {
	site := testSite(t)
	client := testClient()

	body := get(t, client, site.URL+"/signup")
	if !strings.Contains(body, "Create account") || !strings.Contains(body, "secret_read") {
		t.Fatalf("signup page missing copy: %.200q", body)
	}
	status, body := post(t, client, site.URL+"/signup", url.Values{
		"csrf":     {csrfToken(t, body)},
		"name":     {"Asha"},
		"email":    {"asha@example.com"},
		"password": {"correct-horse-battery"},
	}, true)
	if status != http.StatusOK || !strings.Contains(body, "ledger-mcp") || !strings.Contains(body, "Sample report") || !strings.Contains(body, "Asha") {
		t.Fatalf("workspace status %d body %.300q", status, body)
	}

	page := get(t, client, site.URL+"/app")
	status, _ = post(t, client, site.URL+"/logout", url.Values{"csrf": {csrfToken(t, page)}}, true)
	if status != http.StatusOK {
		t.Fatalf("after logout status %d", status)
	}
	if strings.Contains(get(t, client, site.URL+"/app"), "ledger-mcp") {
		t.Fatal("signed-out request still rendered the report")
	}
}

func TestWrongPasswordAndDuplicateEmail(t *testing.T) {
	site := testSite(t)
	client := testClient()
	body := get(t, client, site.URL+"/signup")
	post(t, client, site.URL+"/signup", url.Values{
		"csrf":     {csrfToken(t, body)},
		"name":     {"Asha"},
		"email":    {"asha@example.com"},
		"password": {"correct-horse-battery"},
	}, false)

	other := testClient()
	page := get(t, other, site.URL+"/login")
	status, body := post(t, other, site.URL+"/login", url.Values{
		"csrf":     {csrfToken(t, page)},
		"email":    {"asha@example.com"},
		"password": {"not-the-password"},
	}, false)
	if status != http.StatusUnauthorized || !strings.Contains(body, "Email or password is wrong.") {
		t.Fatalf("bad login status %d body %.200q", status, body)
	}

	again := get(t, other, site.URL+"/signup")
	status, body = post(t, other, site.URL+"/signup", url.Values{
		"csrf":     {csrfToken(t, again)},
		"name":     {"Asha"},
		"email":    {"asha@example.com"},
		"password": {"correct-horse-battery"},
	}, false)
	if status != http.StatusConflict || !strings.Contains(body, "already exists") {
		t.Fatalf("duplicate status %d body %.200q", status, body)
	}
}

func TestScanReplacesTheSample(t *testing.T) {
	site := testSite(t)
	client := testClient()
	body := get(t, client, site.URL+"/signup")
	post(t, client, site.URL+"/signup", url.Values{
		"csrf":     {csrfToken(t, body)},
		"name":     {"Asha"},
		"email":    {"asha@example.com"},
		"password": {"correct-horse-battery"},
	}, true)
	page := get(t, client, site.URL+"/app")
	root := moduleRoot(t)
	status, body := post(t, client, site.URL+"/scan", url.Values{
		"csrf": {csrfToken(t, page)},
		"path": {filepath.Join(root, "testdata")},
	}, false)
	if status != http.StatusOK {
		t.Fatalf("scan status %d body %.400q", status, body)
	}
	if strings.Contains(body, "Sample report") || strings.Contains(body, "ledger-mcp") {
		t.Fatal("live scan still showed the sample")
	}
	for _, want := range []string{"This is a scan of", "testdata", "fixtures/other.rb", "Language is outside the v0 scan set", "The scan does not run the code."} {
		if !strings.Contains(body, want) {
			t.Fatalf("scan page missing %q", want)
		}
	}
	lower := strings.ToLower(body)
	for _, word := range []string{"safe", "malicious"} {
		if strings.Contains(lower, word) {
			t.Fatalf("scan page contains %q", word)
		}
	}
}

func TestScanMissingPathKeepsTheSample(t *testing.T) {
	site := testSite(t)
	client := testClient()
	body := get(t, client, site.URL+"/signup")
	post(t, client, site.URL+"/signup", url.Values{
		"csrf":     {csrfToken(t, body)},
		"name":     {"Asha"},
		"email":    {"asha@example.com"},
		"password": {"correct-horse-battery"},
	}, true)
	page := get(t, client, site.URL+"/app")
	status, body := post(t, client, site.URL+"/scan", url.Values{
		"csrf": {csrfToken(t, page)},
		"path": {filepath.Join(t.TempDir(), "missing")},
	}, false)
	if status != http.StatusBadRequest || !strings.Contains(body, "Sample report") || !strings.Contains(body, "ledger-mcp") {
		t.Fatalf("missing path status %d body %.300q", status, body)
	}
	if strings.Contains(body, "This is a scan of") {
		t.Fatal("failed scan was labeled as a scan")
	}
}

func TestScanRequiresLogin(t *testing.T) {
	site := testSite(t)
	client := testClient()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.PostForm(site.URL+"/scan", url.Values{"path": {"testdata"}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != "/login" {
		t.Fatalf("location %s", loc)
	}
}

func TestStylesheetIsServed(t *testing.T) {
	site := testSite(t)
	res, err := http.Get(site.URL + "/static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), "Fraunces") {
		t.Fatalf("css status %d", res.StatusCode)
	}
}

func testSite(t *testing.T) *httptest.Server {
	t.Helper()
	root := moduleRoot(t)
	doc, err := report.Load(filepath.Join(root, "schema", "report.schema.json"), filepath.Join(root, "testdata", "example-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := auth.Open(filepath.Join(t.TempDir(), "auth.db"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	site, err := New(store, doc, false)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(site.Handler())
	t.Cleanup(server.Close)
	return server
}

func testClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func get(t *testing.T, client *http.Client, rawURL string) string {
	t.Helper()
	res, err := client.Get(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func post(t *testing.T, client *http.Client, rawURL string, form url.Values, follow bool) (int, string) {
	t.Helper()
	if !follow {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		defer func() { client.CheckRedirect = nil }()
	}
	res, err := client.PostForm(rawURL, form)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(raw)
}

func csrfToken(t *testing.T, body string) string {
	t.Helper()
	const marker = `name="csrf" value="`
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatal("csrf field missing")
	}
	rest := body[i+len(marker):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		t.Fatal("csrf field unclosed")
	}
	return rest[:j]
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := filepath.Glob(filepath.Join(dir, "go.mod")); err == nil {
			matches, _ := filepath.Glob(filepath.Join(dir, "go.mod"))
			if len(matches) == 1 {
				return dir
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
