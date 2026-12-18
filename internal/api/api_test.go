package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moonlipe/vpnhub-api/internal/auth"
	"github.com/moonlipe/vpnhub-api/internal/inventory"
	"github.com/moonlipe/vpnhub-api/internal/monitor"
	"github.com/moonlipe/vpnhub-api/internal/podman"
	"github.com/moonlipe/vpnhub-api/internal/store"
	"github.com/moonlipe/vpnhub-api/internal/tunnels"
)

type sentMail struct {
	kind  string
	to    string
	token string
}

type mockMailer struct {
	mu      sync.Mutex
	enabled bool
	sent    []sentMail
}

func (m *mockMailer) Enabled() bool { return m.enabled }
func (m *mockMailer) Send(_ context.Context, to, _, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{kind: "raw", to: to})
	return nil
}
func (m *mockMailer) SendVerification(_ context.Context, kind, to, token, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{kind: kind, to: to, token: token})
	return nil
}
func (m *mockMailer) lastToken() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sent) == 0 {
		return ""
	}
	return m.sent[len(m.sent)-1].token
}

func newTestServer(t *testing.T, pm *podman.Client) (*Server, *store.Store, *auth.Manager, *mockMailer) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	authMgr := auth.New(st, 24*time.Hour)
	ml := &mockMailer{enabled: true}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	inv := inventory.New(pm, st, "vpn-hub", log)
	mon := monitor.New(pm, st, inv, log, time.Minute)
	tun := tunnels.NewManager(pm, "ghcr.io/moonlipe/vpn-hub:latest")

	srv := New(Options{
		Store:          st,
		Podman:         pm,
		Inventory:      inv,
		Monitor:        mon,
		Tunnels:        tun,
		Auth:           authMgr,
		Limiter:        auth.NewLimiter(10, time.Minute, time.Minute),
		Mailer:         ml,
		CORSOrigins:    []string{"https://panel.example.com"},
		PublicURL:      "https://panel.example.com",
		EmailVerifyTTL: time.Hour,
		Log:            log,
	})
	return srv, st, authMgr, ml
}

func doJSON(t *testing.T, srv http.Handler, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func TestOpenAPIAndCORSAndHealth(t *testing.T) {
	srv, _, _, _ := newTestServer(t, nil)

	// Offline contract export.
	yamlBytes, err := NewContractAPI().OpenAPIYAML()
	if err != nil || !strings.Contains(string(yamlBytes), "openapi: 3.1") {
		t.Fatalf("unexpected OpenAPI YAML: err=%v", err)
	}

	// /openapi.json and /docs
	if rec := doJSON(t, srv, http.MethodGet, "/openapi.json", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /openapi.json = %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodGet, "/docs", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /docs = %d", rec.Code)
	}

	// /healthz degraded when Podman is nil.
	if rec := doJSON(t, srv, http.MethodGet, "/healthz", nil, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /healthz = %d, want 503", rec.Code)
	}

	// CORS allowed vs disallowed origin.
	rec := doJSON(t, srv, http.MethodOptions, "/api/v1/vpns", nil, map[string]string{"Origin": "https://panel.example.com"})
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://panel.example.com" {
		t.Fatalf("expected CORS allow for allowed origin, got code=%d hdr=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
	rec2 := doJSON(t, srv, http.MethodOptions, "/api/v1/vpns", nil, map[string]string{"Origin": "https://evil.example.com"})
	if rec2.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected no CORS allow for evil origin, got %q", rec2.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestBootstrapTwoZoneOnboardingAndRBAC(t *testing.T) {
	srv, st, authMgr, ml := newTestServer(t, nil)
	ctx := context.Background()

	// 1. Bootstrap creation.
	created, bootPW, err := authMgr.EnsureBootstrapAdmin(ctx, "admin")
	if err != nil || !created {
		t.Fatalf("EnsureBootstrapAdmin: %v", err)
	}

	// Self-signup blocked when whitelist is empty.
	rec := doJSON(t, srv, http.MethodPost, "/api/v1/onboarding/signup", map[string]any{
		"username": "outsider",
		"email":    "outsider@example.com",
		"password": "password123",
	}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when whitelist empty, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Bootstrap logs into Zone 1 (Bearer).
	loginRec := doJSON(t, srv, http.MethodPost, "/api/v1/account/login", map[string]string{
		"login":    "admin",
		"password": bootPW,
	}, nil)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("bootstrap login = %d: %s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp struct {
		Token            string `json:"token"`
		BootstrapWarning bool   `json:"bootstrap_warning"`
		User             struct {
			ID int64 `json:"id"`
		} `json:"user"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginResp)
	if !loginResp.BootstrapWarning {
		t.Fatal("expected bootstrap_warning == true")
	}

	// Zone 2 rejects Bearer token!
	if r := doJSON(t, srv, http.MethodGet, "/api/v1/vpns", nil, map[string]string{"Authorization": "Bearer " + loginResp.Token}); r.Code != http.StatusUnauthorized && r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected Zone 2 to reject Bearer token, got %d", r.Code)
	}

	// 3. Create 1st API key with Zone 1 only; subsequent keys & revokes require Zone 2 step-up.
	kr1 := doJSON(t, srv, http.MethodPost, "/api/v1/account/keys", map[string]string{
		"name": "k1",
	}, map[string]string{"Authorization": "Bearer " + loginResp.Token})
	if kr1.Code != http.StatusCreated {
		t.Fatalf("create key 1 = %d: %s", kr1.Code, kr1.Body.String())
	}
	var k1Resp struct {
		Key struct {
			ID int64 `json:"id"`
		} `json:"key"`
		APIKey    string `json:"api_key"`
		APISecret string `json:"api_secret"`
	}
	_ = json.Unmarshal(kr1.Body.Bytes(), &k1Resp)
	apiKey, apiSecret := k1Resp.APIKey, k1Resp.APISecret

	// Zone 1 alone cannot create a 2nd key or revoke the 1st key.
	if r := doJSON(t, srv, http.MethodPost, "/api/v1/account/keys", map[string]string{
		"name": "k2",
	}, map[string]string{"Authorization": "Bearer " + loginResp.Token}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 creating 2nd key with Zone 1 only, got %d: %s", r.Code, r.Body.String())
	}
	if r := doJSON(t, srv, http.MethodDelete, "/api/v1/account/keys/"+strconvI(k1Resp.Key.ID), nil, map[string]string{
		"Authorization": "Bearer " + loginResp.Token,
	}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 revoking key with Zone 1 only, got %d: %s", r.Code, r.Body.String())
	}

	stepUpHeaders := map[string]string{
		"Authorization": "Bearer " + loginResp.Token,
		"X-API-Key":     apiKey,
		"X-API-Secret":  apiSecret,
	}
	for i := 2; i <= 4; i++ {
		kr := doJSON(t, srv, http.MethodPost, "/api/v1/account/keys", map[string]string{
			"name": "k" + string(rune('0'+i)),
		}, stepUpHeaders)
		if i <= 3 {
			if kr.Code != http.StatusCreated {
				t.Fatalf("create key %d with Zone 2 step-up = %d: %s", i, kr.Code, kr.Body.String())
			}
			if i == 3 {
				var k3Resp struct {
					Key struct {
						ID int64 `json:"id"`
					} `json:"key"`
				}
				_ = json.Unmarshal(kr.Body.Bytes(), &k3Resp)
				// Revoke k3 with Zone 2 step-up, then recreate to keep 3 active keys.
				if del := doJSON(t, srv, http.MethodDelete, "/api/v1/account/keys/"+strconvI(k3Resp.Key.ID), nil, stepUpHeaders); del.Code != http.StatusNoContent {
					t.Fatalf("expected 204 revoking key with Zone 2 step-up, got %d: %s", del.Code, del.Body.String())
				}
				if rec3 := doJSON(t, srv, http.MethodPost, "/api/v1/account/keys", map[string]string{"name": "k3-re"}, stepUpHeaders); rec3.Code != http.StatusCreated {
					t.Fatalf("recreate key 3 = %d: %s", rec3.Code, rec3.Body.String())
				}
			}
		} else if kr.Code != http.StatusConflict {
			t.Fatalf("expected 409 on 4th key, got %d", kr.Code)
		}
	}

	// Zone 1 rejects API Key headers!
	if r := doJSON(t, srv, http.MethodGet, "/api/v1/account/keys", nil, map[string]string{
		"X-API-Key":    apiKey,
		"X-API-Secret": apiSecret,
	}); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected Zone 1 to reject API keys, got %d", r.Code)
	}

	opHeaders := map[string]string{"X-API-Key": apiKey, "X-API-Secret": apiSecret}

	// 4. Bootstrap invites permanent superadmin via Zone 2.
	invRec := doJSON(t, srv, http.MethodPost, "/api/v1/users/invite", map[string]any{
		"email":    "super@corp.com",
		"username": "super",
		"is_admin": true,
	}, opHeaders)
	if invRec.Code != http.StatusCreated {
		t.Fatalf("invite superadmin = %d: %s", invRec.Code, invRec.Body.String())
	}
	invTok := ml.lastToken()
	verRec := doJSON(t, srv, http.MethodPost, "/api/v1/onboarding/verify", map[string]string{
		"token":    invTok,
		"password": "super-secret-password",
	}, nil)
	if verRec.Code != http.StatusOK {
		t.Fatalf("verify superadmin = %d: %s", verRec.Code, verRec.Body.String())
	}

	// 5. New superadmin logs in, creates key, deletes bootstrap, clears warning.
	sLogin := doJSON(t, srv, http.MethodPost, "/api/v1/account/login", map[string]string{
		"login":    "super@corp.com",
		"password": "super-secret-password",
	}, nil)
	if sLogin.Code != http.StatusOK {
		t.Fatalf("super login = %d: %s", sLogin.Code, sLogin.Body.String())
	}
	var sLoginResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(sLogin.Body.Bytes(), &sLoginResp)

	sKeyRec := doJSON(t, srv, http.MethodPost, "/api/v1/account/keys", map[string]string{"name": "main"}, map[string]string{"Authorization": "Bearer " + sLoginResp.Token})
	var skResp struct {
		APIKey    string `json:"api_key"`
		APISecret string `json:"api_secret"`
	}
	_ = json.Unmarshal(sKeyRec.Body.Bytes(), &skResp)
	superOp := map[string]string{"X-API-Key": skResp.APIKey, "X-API-Secret": skResp.APISecret}

	delBoot := doJSON(t, srv, http.MethodDelete, "/api/v1/users/1", nil, superOp)
	if delBoot.Code != http.StatusNoContent {
		t.Fatalf("delete bootstrap = %d: %s", delBoot.Code, delBoot.Body.String())
	}

	whoRec := doJSON(t, srv, http.MethodGet, "/api/v1/whoami", nil, superOp)
	if whoRec.Code != http.StatusOK || strings.Contains(whoRec.Body.String(), `"bootstrap_warning":true`) {
		t.Fatalf("expected bootstrap_warning false, got %s", whoRec.Body.String())
	}

	// 6. Superadmin enables whitelist for corp.com; self-signup works for corp.com and fails for evil.com.
	curSet, _ := st.GetSettings(ctx)
	curSet.AllowedEmailDomains = []string{"corp.com"}
	putSet := doJSON(t, srv, http.MethodPut, "/api/v1/settings", curSet, superOp)
	if putSet.Code != http.StatusOK {
		t.Fatalf("put settings = %d: %s", putSet.Code, putSet.Body.String())
	}

	badSignup := doJSON(t, srv, http.MethodPost, "/api/v1/onboarding/signup", map[string]string{
		"username": "bad",
		"email":    "bad@evil.com",
		"password": "password123",
	}, nil)
	if badSignup.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-whitelisted domain, got %d", badSignup.Code)
	}

	goodSignup := doJSON(t, srv, http.MethodPost, "/api/v1/onboarding/signup", map[string]string{
		"username": "carol",
		"email":    "carol@corp.com",
		"password": "password123",
	}, nil)
	if goodSignup.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for whitelisted signup, got %d: %s", goodSignup.Code, goodSignup.Body.String())
	}
	if r := doJSON(t, srv, http.MethodPost, "/api/v1/onboarding/verify", map[string]string{"token": ml.lastToken()}, nil); r.Code != http.StatusOK {
		t.Fatalf("verify carol = %d: %s", r.Code, r.Body.String())
	}
}

func TestSSELogsCancellation(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "podman.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	closed := make(chan struct{})
	podMux := http.NewServeMux()
	podMux.HandleFunc("/v4.0.0/libpod/containers/vpn-test/logs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("line-1-ready\n"))
		if fl != nil {
			fl.Flush()
		}
		<-r.Context().Done()
		close(closed)
	})
	podSrv := &http.Server{Handler: podMux}
	go func() { _ = podSrv.Serve(ln) }()
	defer podSrv.Close()

	pm := podman.New(sockPath)
	srv, st, authMgr, _ := newTestServer(t, pm)
	ctx := context.Background()

	_ = st.CreateVPN(ctx, "vpn-test", "wireguard")
	vpn, _ := st.VPNByName(ctx, "vpn-test")
	_, pw, _ := authMgr.EnsureBootstrapAdmin(ctx, "admin")
	u, _, _, _ := authMgr.LoginAccount(ctx, "admin", pw, "127.0.0.1", "test")
	ck, _ := authMgr.CreateAPIKey(ctx, u.ID, "sse", nil)

	ts := httptest.NewServer(srv)
	defer ts.Close()

	sctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(sctx, http.MethodGet, ts.URL+"/api/v1/vpns/"+strconvI(vpn.ID)+"/logs?source=container&follow=true", nil)
	req.Header.Set("X-API-Key", ck.Key.KeyID)
	req.Header.Set("X-API-Secret", ck.Secret)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("SSE request: %v", err)
	}
	defer resp.Body.Close()

	rd := bufio.NewReader(resp.Body)
	line, err := rd.ReadString('\n')
	if err != nil || !strings.Contains(line, "line-1-ready") {
		t.Fatalf("expected SSE data line-1-ready, got %q err=%v", line, err)
	}

	cancel()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("expected Podman log stream to close when client disconnected")
	}
}

func strconvI(id int64) string {
	b, _ := json.Marshal(id)
	return string(b)
}

func TestBatchImportAcceptsVpnhubTunnelsV1Schema(t *testing.T) {
	yamlBytes, err := NewContractAPI().OpenAPIYAML()
	if err != nil {
		t.Fatalf("OpenAPIYAML: %v", err)
	}
	yamlStr := string(yamlBytes)
	idx := strings.Index(yamlStr, "    BatchImportItem:\n")
	if idx < 0 {
		t.Fatal("missing BatchImportItem schema in OpenAPI")
	}
	section := yamlStr[idx:]
	if end := strings.Index(section, "\n    BatchImportOutBody:"); end > 0 {
		section = section[:end]
	}
	for _, field := range []string{"container_name:", "display_name:", "latency_target:", "spec:", "needs:", "secrets:"} {
		if !strings.Contains(section, field) {
			t.Fatalf("BatchImportItem schema missing %s:\n%s", field, section)
		}
	}

	srv, st, authMgr, _ := newTestServer(t, nil)
	ctx := context.Background()
	_, pw, err := authMgr.EnsureBootstrapAdmin(ctx, "admin")
	if err != nil {
		t.Fatalf("EnsureBootstrapAdmin: %v", err)
	}
	u, _, _, err := authMgr.LoginAccount(ctx, "admin", pw, "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("LoginAccount: %v", err)
	}
	ck, err := authMgr.CreateAPIKey(ctx, u.ID, "import", nil)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if err := st.CreateVPN(ctx, "vpn-existing", "forti"); err != nil {
		t.Fatalf("CreateVPN: %v", err)
	}

	payload := map[string]any{
		"format":      "vpnhub-tunnels",
		"version":     1,
		"exported_at": "2026-12-18T10:00:00Z",
		"tunnels": []map[string]any{
			{
				"container_name": "vpn-existing",
				"display_name":   "Existing VPN",
				"latency_target": "10.0.0.1",
				"spec": map[string]any{
					"type":        "forti",
					"forwards":    []any{},
					"dns_servers": "",
					"debug":       false,
					"forti": map[string]any{
						"gateway":      "vpn.example.com:443",
						"username":     "alice",
						"auth":         "saml",
						"trusted_cert": "",
						"realm":        "",
						"set_dns":      true,
						"extra_args":   "",
					},
				},
				"needs": map[string]any{
					"password":    true,
					"private_key": false,
					"psk_peers":   []string{},
				},
			},
		},
	}

	rec := doJSON(t, srv, http.MethodPost, "/api/v1/tunnels/import", payload, map[string]string{
		"X-API-Key":    ck.Key.KeyID,
		"X-API-Secret": ck.Secret,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for vpnhub-tunnels v1 bundle, got %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Results []batchImportResult `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if len(out.Results) != 1 || out.Results[0].Status != "skipped" {
		t.Fatalf("expected 1 skipped result, got %+v", out.Results)
	}
}

func TestBuildViewAttachesForwardAliases(t *testing.T) {
	srv, st, _, _ := newTestServer(t, nil)
	ctx := context.Background()
	rawSpec, _ := json.Marshal(tunnels.Spec{
		Type: tunnels.TypeForti,
		Forwards: []tunnels.Forward{
			{Alias: "SQL Server", HostPort: 4024, RemoteHost: "10.0.0.10", RemotePort: 1433},
			{HostPort: 4025, RemoteHost: "10.0.0.11", RemotePort: 3389},
		},
		Forti: &tunnels.Forti{Gateway: "vpn.example.com:443", Username: "alice", Auth: "saml"},
	})
	id, err := st.SaveManagedVPN(ctx, "forti-alias", "forti", "Forti Alias", "", string(rawSpec))
	if err != nil {
		t.Fatalf("SaveManagedVPN: %v", err)
	}
	v, err := st.VPNByID(ctx, id)
	if err != nil {
		t.Fatalf("VPNByID: %v", err)
	}
	c := &podman.Container{
		Names: []string{"/forti-alias"},
		State: "running",
		Ports: []podman.Port{
			{HostPort: 4024, ContainerPort: 4024, Protocol: "tcp"},
			{HostPort: 4025, ContainerPort: 4025, Protocol: "tcp"},
		},
	}
	view := srv.buildView(*v, store.Perms{}, c, monitor.State{}, false)
	if len(view.Ports) != 2 {
		t.Fatalf("expected 2 ports, got %+v", view.Ports)
	}
	if view.Ports[0].Alias != "SQL Server" || view.Ports[1].Alias != "" {
		t.Fatalf("unexpected port aliases: %+v", view.Ports)
	}
}
