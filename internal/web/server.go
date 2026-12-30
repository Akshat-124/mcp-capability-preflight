// Package web serves the signed-in preflight workspace.
package web

import (
	"crypto/subtle"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/Akshat-124/mcp-capability-preflight/internal/auth"
	"github.com/Akshat-124/mcp-capability-preflight/internal/report"
	"github.com/Akshat-124/mcp-capability-preflight/internal/scan"
)

const (
	sessionCookie = "preflight_session"
	csrfCookie    = "preflight_csrf"
)

//go:embed templates static
var assets embed.FS

// Server is the local workspace.
type Server struct {
	store  *auth.Store
	report report.OrgReport
	tmpl   *template.Template
	secure bool
}

// New parses templates and returns a server.
func New(store *auth.Store, doc report.OrgReport, secureCookie bool) (*Server, error) {
	tmpl, err := template.New("").Funcs(template.FuncMap{
		"join": strings.Join,
		"reason": func(reason string) string {
			switch reason {
			case "binary":
				return "Binary file, not scanned as source"
			case "byte_limit":
				return "Larger than the byte cap"
			case "file_limit":
				return "File cap stopped the walk"
			case "unsupported":
				return "Language is outside the v0 scan set"
			default:
				return reason
			}
		},
	}).ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &Server{store: store, report: doc, tmpl: tmpl, secure: secureCookie}, nil
}

// Handler is the workspace router.
func (s *Server) Handler() http.Handler {
	static, err := fs.Sub(assets, "static")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /login", s.authPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /signup", s.authPage)
	mux.HandleFunc("POST /signup", s.signup)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /app", s.app)
	mux.HandleFunc("POST /scan", s.scanDir)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.current(r); ok {
		http.Redirect(w, r, "/app", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) authPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.current(r); ok {
		http.Redirect(w, r, "/app", http.StatusSeeOther)
		return
	}
	mode := "login"
	if strings.HasSuffix(r.URL.Path, "signup") {
		mode = "signup"
	}
	s.renderAuth(w, r, mode, nil, http.StatusOK)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !s.validCSRF(w, r) {
		return
	}
	user, token, err := s.store.Login(r.FormValue("email"), r.FormValue("password"))
	if errors.Is(err, auth.ErrBadLogin) {
		s.renderAuth(w, r, "login", []string{"Email or password is wrong."}, http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, "Sign in failed.", http.StatusInternalServerError)
		return
	}
	s.setSession(w, token)
	_ = user
	http.Redirect(w, r, "/app", http.StatusSeeOther)
}

func (s *Server) signup(w http.ResponseWriter, r *http.Request) {
	if !s.validCSRF(w, r) {
		return
	}
	_, token, err := s.store.CreateUser(r.FormValue("name"), r.FormValue("email"), r.FormValue("password"))
	if errors.Is(err, auth.ErrInvalid) {
		s.renderAuth(w, r, "signup", []string{"Use your name, a real email, and a password of at least 12 characters."}, http.StatusBadRequest)
		return
	}
	if errors.Is(err, auth.ErrExists) {
		s.renderAuth(w, r, "signup", []string{"An account with that email already exists."}, http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "Could not create the account.", http.StatusInternalServerError)
		return
	}
	s.setSession(w, token)
	http.Redirect(w, r, "/app", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if !s.validCSRF(w, r) {
		return
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = s.store.Logout(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.secure,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) app(w http.ResponseWriter, r *http.Request) {
	user, ok := s.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.renderApp(w, r, user, s.report, "", "", false, http.StatusOK)
}

func (s *Server) scanDir(w http.ResponseWriter, r *http.Request) {
	user, ok := s.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !s.validCSRF(w, r) {
		return
	}
	path := strings.TrimSpace(r.FormValue("path"))
	if path == "" {
		s.renderApp(w, r, user, s.report, "", "Enter a directory path.", false, http.StatusBadRequest)
		return
	}
	server, err := scan.Walk(path, scan.Options{})
	if err != nil {
		s.renderApp(w, r, user, s.report, path, err.Error(), false, http.StatusBadRequest)
		return
	}
	s.renderApp(w, r, user, report.Summarize([]report.ServerReport{server}), path, "", true, http.StatusOK)
}

func (s *Server) renderApp(w http.ResponseWriter, r *http.Request, user auth.User, doc report.OrgReport, path, scanErr string, live bool, status int) {
	csrf, err := s.ensureCSRF(w, r)
	if err != nil {
		http.Error(w, "Could not start the form.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	data := map[string]any{
		"User":   user,
		"Report": doc,
		"Lead":   lead(doc),
		"CSRF":   csrf,
		"Live":   live,
		"Path":   path,
		"Error":  scanErr,
	}
	if err := s.tmpl.ExecuteTemplate(w, "app.html", data); err != nil {
		return
	}
}

func (s *Server) renderAuth(w http.ResponseWriter, r *http.Request, mode string, errs []string, status int) {
	csrf, err := s.ensureCSRF(w, r)
	if err != nil {
		http.Error(w, "Could not start the form.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	title := "Sign in"
	if mode == "signup" {
		title = "Create account"
	}
	data := map[string]any{
		"Mode":   mode,
		"Title":  title,
		"Errors": errs,
		"Email":  r.FormValue("email"),
		"Name":   r.FormValue("name"),
		"CSRF":   csrf,
	}
	if err := s.tmpl.ExecuteTemplate(w, "auth.html", data); err != nil {
		return
	}
}

func (s *Server) current(r *http.Request) (auth.User, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return auth.User{}, false
	}
	user, err := s.store.Lookup(c.Value)
	if err != nil {
		return auth.User{}, false
	}
	return user, true
}

func (s *Server) ensureCSRF(w http.ResponseWriter, r *http.Request) (string, error) {
	if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) >= 32 {
		return c.Value, nil
	}
	token, err := auth.NewCSRF()
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.secure,
		MaxAge:   int((7 * 24 * time.Hour).Seconds()),
	})
	return token, nil
}

func (s *Server) validCSRF(w http.ResponseWriter, r *http.Request) bool {
	c, err := r.Cookie(csrfCookie)
	form := r.FormValue("csrf")
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(form)) != 1 {
		http.Error(w, "The form token did not match. Reload the page and try again.", http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) setSession(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.secure,
		MaxAge:   int((7 * 24 * time.Hour).Seconds()),
	})
}

func lead(doc report.OrgReport) string {
	switch n := len(doc.Combinations.SecretReadNetwork); n {
	case 0:
		return "No server combines secret access with outbound network."
	case 1:
		return doc.Combinations.SecretReadNetwork[0] + " can read secrets and open the network."
	default:
		return "More than one server can read secrets and open the network."
	}
}
