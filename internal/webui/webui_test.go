package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aa-blinov/vibe-vpn/internal/history"
)

type fakeController struct {
	role          string
	path          string
	status        StatusResult
	logs          LogsResult
	config        any
	saveResult    any
	saveErr       error
	connectErr    error
	disconnectErr error
	savedBody     []byte
	connectCalls  int
	disconnects   int
	lastLines     int
	history       HistoryResult
	lastMinutes   int
	sessions      SessionsResult
}

func (f *fakeController) Role() string       { return f.role }
func (f *fakeController) ConfigPath() string { return f.path }
func (f *fakeController) Status(context.Context) StatusResult {
	return f.status
}
func (f *fakeController) Logs(_ context.Context, lines int) LogsResult {
	f.lastLines = lines
	return f.logs
}
func (f *fakeController) History(_ context.Context, minutes int) HistoryResult {
	f.lastMinutes = minutes
	h := f.history
	h.RangeMinutes = minutes
	return h
}
func (f *fakeController) Sessions(context.Context) SessionsResult { return f.sessions }
func (f *fakeController) Config(context.Context) (any, error)     { return f.config, nil }
func (f *fakeController) SaveConfig(_ context.Context, body []byte) (any, error) {
	f.savedBody = append([]byte(nil), body...)
	if f.saveErr != nil {
		return nil, f.saveErr
	}
	if f.saveResult != nil {
		f.config = f.saveResult
	}
	return f.config, nil
}
func (f *fakeController) Connect(context.Context) error {
	f.connectCalls++
	return f.connectErr
}
func (f *fakeController) Disconnect(context.Context) error {
	f.disconnects++
	return f.disconnectErr
}

func startTest(t *testing.T, ctrl Controller) *Server {
	t.Helper()
	srv, err := Start(Options{Listen: "127.0.0.1:0", Controller: ctrl, Token: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func get(t *testing.T, url, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set(TokenHeader, token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestDashboardServesPageAndAssets(t *testing.T) {
	srv := startTest(t, &fakeController{role: "client", path: "client.yaml"})
	resp := get(t, "http://"+srv.Addr()+"/", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / = %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	text := string(body)
	if !strings.Contains(text, `content="test-token"`) {
		t.Fatal("index page does not embed the API token")
	}
	if !strings.Contains(text, "/app.js") || !strings.Contains(text, "/app.css") {
		t.Fatal("index page is missing assets")
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("content-type = %q", resp.Header.Get("Content-Type"))
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("CSP missing: %q", resp.Header.Get("Content-Security-Policy"))
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("X-Frame-Options = %q", resp.Header.Get("X-Frame-Options"))
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", resp.Header.Get("Cache-Control"))
	}

	css := get(t, "http://"+srv.Addr()+"/app.css", "")
	if css.StatusCode != http.StatusOK || !strings.Contains(css.Header.Get("Content-Type"), "text/css") {
		t.Fatalf("GET /app.css = %d %q", css.StatusCode, css.Header.Get("Content-Type"))
	}
	js := get(t, "http://"+srv.Addr()+"/app.js", "")
	jsBody, _ := io.ReadAll(js.Body)
	if js.StatusCode != http.StatusOK || !strings.Contains(string(jsBody), `"use strict"`) {
		t.Fatalf("GET /app.js = %d", js.StatusCode)
	}
	icon := get(t, "http://"+srv.Addr()+"/favicon.svg", "")
	if icon.StatusCode != http.StatusOK || !strings.Contains(icon.Header.Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("GET /favicon.svg = %d", icon.StatusCode)
	}
	font := get(t, "http://"+srv.Addr()+"/fonts/golos-text-cyrillic.woff2", "")
	if font.StatusCode != http.StatusOK || !strings.Contains(font.Header.Get("Content-Type"), "font/woff2") {
		t.Fatalf("GET /fonts/golos-text-cyrillic.woff2 = %d %q", font.StatusCode, font.Header.Get("Content-Type"))
	}
	missing := get(t, "http://"+srv.Addr()+"/nope", "")
	if missing.StatusCode != http.StatusNotFound {
		t.Fatalf("missing path = %d", missing.StatusCode)
	}
}

func TestDashboardAPIRequiresToken(t *testing.T) {
	srv := startTest(t, &fakeController{role: "client", path: "client.yaml"})
	cases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/status", ""},
		{http.MethodGet, "/api/config", ""},
		{http.MethodPost, "/api/config", "{}"},
		{http.MethodPost, "/api/connect", ""},
		{http.MethodPost, "/api/disconnect", ""},
		{http.MethodGet, "/api/logs", ""},
		{http.MethodGet, "/api/history", ""},
		{http.MethodGet, "/api/sessions", ""},
	}
	for _, tc := range cases {
		for _, tok := range []string{"", "wrong-token", "test-tokeX"} {
			req, err := http.NewRequest(tc.method, "http://"+srv.Addr()+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if tok != "" {
				req.Header.Set(TokenHeader, tok)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s %s token %q = %d, want 401", tc.method, tc.path, tok, resp.StatusCode)
			}
		}
	}
}

func TestDashboardStatusAndConfig(t *testing.T) {
	ctrl := &fakeController{
		role: "client",
		path: "/tmp/client.yaml",
		status: StatusResult{
			Connected: true,
			Raw:       "role=client tx_pkts=3 dropped=0",
			Fields:    map[string]string{"role": "client", "tx_pkts": "3"},
			Metrics:   Metrics{TxBytes: 42, RxPackets: 7},
		},
		config: ClientConfigView{Server: "vpn.example.com:443", MTU: 1280},
	}
	srv := startTest(t, ctrl)
	base := "http://" + srv.Addr()

	resp := get(t, base+"/api/status", "test-token")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/status = %d", resp.StatusCode)
	}
	var ov Overview
	if err := json.NewDecoder(resp.Body).Decode(&ov); err != nil {
		t.Fatal(err)
	}
	if ov.Role != "client" || ov.ConfigPath != "/tmp/client.yaml" || !ov.Status.Connected {
		t.Fatalf("unexpected overview: %+v", ov)
	}
	if ov.Status.Metrics.TxBytes != 42 || ov.Status.Metrics.RxPackets != 7 {
		t.Fatalf("unexpected metrics: %+v", ov.Status.Metrics)
	}

	cfgResp := get(t, base+"/api/config", "test-token")
	var env configEnvelope
	if err := json.NewDecoder(cfgResp.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	if env.Role != "client" {
		t.Fatalf("config role = %q", env.Role)
	}
	m, ok := env.Config.(map[string]any)
	if !ok || m["server"] != "vpn.example.com:443" {
		t.Fatalf("unexpected config payload: %#v", env.Config)
	}

	// POST saves and returns the updated view.
	ctrl.saveResult = ClientConfigView{Server: "new.example.com:443", MTU: 1300}
	req, _ := http.NewRequest(http.MethodPost, base+"/api/config", strings.NewReader(`{"server":"new.example.com:443"}`))
	req.Header.Set(TokenHeader, "test-token")
	postResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/config = %d", postResp.StatusCode)
	}
	if string(ctrl.savedBody) != `{"server":"new.example.com:443"}` {
		t.Fatalf("controller got body %q", ctrl.savedBody)
	}
	var saved configEnvelope
	if err := json.NewDecoder(postResp.Body).Decode(&saved); err != nil {
		t.Fatal(err)
	}
	sm := saved.Config.(map[string]any)
	if sm["server"] != "new.example.com:443" {
		t.Fatalf("saved config view = %#v", saved.Config)
	}

	// A controller validation error surfaces as 400 with a JSON message.
	ctrl.saveErr = io.ErrUnexpectedEOF
	badReq, _ := http.NewRequest(http.MethodPost, base+"/api/config", strings.NewReader(`{}`))
	badReq.Header.Set(TokenHeader, "test-token")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	defer badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid POST /api/config = %d, want 400", badResp.StatusCode)
	}
	var errBody map[string]string
	_ = json.NewDecoder(badResp.Body).Decode(&errBody)
	if !strings.Contains(errBody["error"], "unexpected EOF") {
		t.Fatalf("error body = %q", errBody["error"])
	}

	// PUT works too; GET on an action returns 405.
	ctrl.saveErr = nil
	putReq, _ := http.NewRequest(http.MethodPut, base+"/api/config", strings.NewReader(`{}`))
	putReq.Header.Set(TokenHeader, "test-token")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/config = %d", putResp.StatusCode)
	}

	connectGet := get(t, base+"/api/connect", "test-token")
	if connectGet.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/connect = %d, want 405", connectGet.StatusCode)
	}
}

func TestDashboardConnectDisconnectAndLogs(t *testing.T) {
	ctrl := &fakeController{
		role:   "client",
		path:   "client.yaml",
		logs:   LogsResult{Path: "client.sock.log", Available: true, Lines: []string{"a", "b"}},
		config: ClientConfigView{},
	}
	srv := startTest(t, ctrl)
	base := "http://" + srv.Addr()

	doPost := func(path string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(TokenHeader, "test-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	if resp := doPost("/api/connect"); resp.StatusCode != http.StatusOK {
		t.Fatalf("connect = %d", resp.StatusCode)
	}
	if ctrl.connectCalls != 1 {
		t.Fatalf("connect calls = %d", ctrl.connectCalls)
	}
	ctrl.connectErr = io.ErrClosedPipe
	resp := doPost("/api/connect")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("failed connect = %d", resp.StatusCode)
	}
	var e map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&e)
	if !strings.Contains(e["error"], "closed pipe") {
		t.Fatalf("connect error = %q", e["error"])
	}
	if resp := doPost("/api/disconnect"); resp.StatusCode != http.StatusOK {
		t.Fatalf("disconnect = %d", resp.StatusCode)
	}
	if ctrl.disconnects != 1 {
		t.Fatalf("disconnect calls = %d", ctrl.disconnects)
	}

	resp = get(t, base+"/api/logs?lines=99999", "test-token")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logs = %d", resp.StatusCode)
	}
	if ctrl.lastLines != 2000 {
		t.Fatalf("clamped lines = %d, want 2000", ctrl.lastLines)
	}
	var logs LogsResult
	_ = json.NewDecoder(resp.Body).Decode(&logs)
	if logs.Path != "client.sock.log" || len(logs.Lines) != 2 {
		t.Fatalf("logs payload = %+v", logs)
	}
	ctrl.history = HistoryResult{
		Path:      "client.sock.history.jsonl",
		Available: true,
		Samples:   []history.Sample{{Time: 1700000000, TxBytes: 10, RxBytes: 20}},
	}
	resp = get(t, base+"/api/history?minutes=99999", "test-token")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("history = %d", resp.StatusCode)
	}
	if ctrl.lastMinutes != 10080 {
		t.Fatalf("clamped minutes = %d, want 10080", ctrl.lastMinutes)
	}
	var hist HistoryResult
	if err := json.NewDecoder(resp.Body).Decode(&hist); err != nil {
		t.Fatal(err)
	}
	if !hist.Available || len(hist.Samples) != 1 || hist.Samples[0].RxBytes != 20 {
		t.Fatalf("history payload = %+v", hist)
	}
	get(t, base+"/api/history?minutes=0", "test-token")
	if ctrl.lastMinutes != 1 {
		t.Fatalf("clamped low minutes = %d, want 1", ctrl.lastMinutes)
	}
	get(t, base+"/api/logs?lines=1", "test-token")
	if ctrl.lastLines != 10 {
		t.Fatalf("clamped low lines = %d, want 10", ctrl.lastLines)
	}

	ctrl.sessions = SessionsResult{
		Available: true,
		Sessions:  []ClientSession{{SID: 7, IP: "10.77.0.2", KeyFingerprint: "abcdef012345", TxBytes: 123}},
	}
	sessResp := get(t, base+"/api/sessions", "test-token")
	if sessResp.StatusCode != http.StatusOK {
		t.Fatalf("sessions = %d", sessResp.StatusCode)
	}
	var sess SessionsResult
	if err := json.NewDecoder(sessResp.Body).Decode(&sess); err != nil {
		t.Fatal(err)
	}
	if !sess.Available || len(sess.Sessions) != 1 || sess.Sessions[0].IP != "10.77.0.2" {
		t.Fatalf("sessions payload = %+v", sess)
	}
}

func TestDashboardRejectsLargeBodyAndNonLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8787", ":8787", "192.168.1.10:8787", "example.com:8787"} {
		if _, err := Start(Options{Listen: addr, Controller: &fakeController{}}); err == nil {
			t.Fatalf("Start(%q) succeeded, want loopback rejection", addr)
		}
	}
	srv := startTest(t, &fakeController{role: "client", path: "client.yaml", config: ClientConfigView{}})
	body := bytes.Repeat([]byte("a"), (1<<20)+10)
	req, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/config", bytes.NewReader(body))
	req.Header.Set(TokenHeader, "test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized config body = %d, want 400", resp.StatusCode)
	}
}
