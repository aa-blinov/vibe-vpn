package webui

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"time"
)

//go:embed static/index.html static/app.css static/app.js static/favicon.svg static/fonts
var assets embed.FS

// TokenHeader carries the per-process API token. The token is embedded in the
// served page and required on every /api/ request, which blocks cross-origin
// requests and CSRF against the loopback dashboard.
// #nosec G101 -- this is the HTTP header name, not a credential.
const TokenHeader = "X-Vibe-Token"

// Options configures the dashboard server.
type Options struct {
	// Listen is the TCP address, e.g. "127.0.0.1:8787". It must resolve to
	// a loopback address or "localhost"; the dashboard has no authentication
	// beyond its loopback binding and per-process token.
	Listen     string
	Controller Controller
	Logger     *log.Logger
	// Token overrides the random per-process token (tests only).
	Token string
}

// Server is a running dashboard HTTP endpoint.
type Server struct {
	ln    net.Listener
	srv   *http.Server
	Token string
	ctrl  Controller
}

// Start binds the loopback listener and serves the dashboard.
func Start(opts Options) (*Server, error) {
	if opts.Controller == nil {
		return nil, errors.New("webui: controller is required")
	}
	if err := validateListen(opts.Listen); err != nil {
		return nil, err
	}
	token := opts.Token
	if token == "" {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, fmt.Errorf("webui: token: %w", err)
		}
		token = hex.EncodeToString(b[:])
	}
	h, err := newHandler(opts.Controller, token)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", opts.Listen)
	if err != nil {
		return nil, err
	}
	s := &Server{
		ln:    ln,
		Token: token,
		ctrl:  opts.Controller,
		srv: &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		},
	}
	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && opts.Logger != nil {
			opts.Logger.Printf("dashboard: %v", err)
		}
	}()
	return s, nil
}

func validateListen(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("webui: listen %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("webui: listen %q has no port", addr)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("webui: listen %q must be a loopback address (127.0.0.1, ::1 or localhost)", addr)
	}
	return nil
}

// Addr returns the bound address, e.g. "127.0.0.1:8787".
func (s *Server) Addr() string {
	if s == nil || s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Close stops the HTTP server.
func (s *Server) Close() error {
	if s == nil || s.srv == nil {
		return nil
	}
	return s.srv.Close()
}

func newHandler(ctrl Controller, token string) (http.Handler, error) {
	indexRaw, err := assets.ReadFile("static/index.html")
	if err != nil {
		return nil, err
	}
	tmpl, err := template.New("index").Parse(string(indexRaw))
	if err != nil {
		return nil, err
	}
	asset := func(name, ctype string) http.HandlerFunc {
		body, err := assets.ReadFile("static/" + name)
		if err != nil {
			return func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "asset missing", http.StatusInternalServerError)
			}
		}
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			h := w.Header()
			securityHeaders(h)
			h.Set("Content-Type", ctype)
			h.Set("Cache-Control", "no-store")
			_, _ = w.Write(body)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h := w.Header()
		securityHeaders(h)
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		if err := tmpl.Execute(w, map[string]string{"Token": token}); err != nil {
			http.Error(w, "render failed", http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/app.css", asset("app.css", "text/css; charset=utf-8"))
	mux.HandleFunc("/app.js", asset("app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("/favicon.svg", asset("favicon.svg", "image/svg+xml"))
	for _, font := range []string{
		"golos-text-cyrillic.woff2",
		"golos-text-latin.woff2",
		"literata-cyrillic.woff2",
		"literata-latin.woff2",
		"literata-italic-cyrillic.woff2",
		"literata-italic-latin.woff2",
	} {
		mux.HandleFunc("/fonts/"+font, asset("fonts/"+font, "font/woff2"))
	}

	api := &apiServer{ctrl: ctrl, token: token}
	mux.HandleFunc("/api/status", api.status)
	mux.HandleFunc("/api/config", api.config)
	mux.HandleFunc("/api/connect", api.connect)
	mux.HandleFunc("/api/disconnect", api.disconnect)
	mux.HandleFunc("/api/logs", api.logs)
	mux.HandleFunc("/api/history", api.history)
	mux.HandleFunc("/api/sessions", api.sessions)
	return mux, nil
}

func securityHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy",
		"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
			"connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
}

type apiServer struct {
	ctrl  Controller
	token string
}

func (a *apiServer) allowed(w http.ResponseWriter, r *http.Request) bool {
	securityHeaders(w.Header())
	got := r.Header.Get(TokenHeader)
	if len(got) != len(a.token) || subtle.ConstantTimeCompare([]byte(got), []byte(a.token)) != 1 {
		writeError(w, http.StatusUnauthorized, "missing or invalid dashboard token")
		return false
	}
	return true
}

func (a *apiServer) status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if !a.allowed(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, Overview{
		Role:       a.ctrl.Role(),
		ConfigPath: a.ctrl.ConfigPath(),
		Status:     a.ctrl.Status(r.Context()),
	})
}

type configEnvelope struct {
	Role   string `json:"role"`
	Config any    `json:"config"`
}

func (a *apiServer) config(w http.ResponseWriter, r *http.Request) {
	if !a.allowed(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		view, err := a.ctrl.Config(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, configEnvelope{Role: a.ctrl.Role(), Config: view})
	case http.MethodPost, http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "config body too large or unreadable")
			return
		}
		view, err := a.ctrl.SaveConfig(r.Context(), body)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, configEnvelope{Role: a.ctrl.Role(), Config: view})
	default:
		writeError(w, http.StatusMethodNotAllowed, "GET or POST required")
	}
}

func (a *apiServer) connect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !a.allowed(w, r) {
		return
	}
	if err := a.ctrl.Connect(r.Context()); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *apiServer) disconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !a.allowed(w, r) {
		return
	}
	if err := a.ctrl.Disconnect(r.Context()); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *apiServer) logs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if !a.allowed(w, r) {
		return
	}
	lines := 200
	if q := r.URL.Query().Get("lines"); q != "" {
		if n, err := strconv.Atoi(q); err == nil {
			lines = n
		}
	}
	if lines < 10 {
		lines = 10
	}
	if lines > 2000 {
		lines = 2000
	}
	writeJSON(w, http.StatusOK, a.ctrl.Logs(r.Context(), lines))
}

func (a *apiServer) history(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if !a.allowed(w, r) {
		return
	}
	minutes := 60
	if q := r.URL.Query().Get("minutes"); q != "" {
		if n, err := strconv.Atoi(q); err == nil {
			minutes = n
		}
	}
	if minutes < 1 {
		minutes = 1
	}
	if minutes > 10080 {
		minutes = 10080
	}
	writeJSON(w, http.StatusOK, a.ctrl.History(r.Context(), minutes))
}

func (a *apiServer) sessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if !a.allowed(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, a.ctrl.Sessions(r.Context()))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
