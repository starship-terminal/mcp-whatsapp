package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testToken = "test-token-0123456789abcdef0123456789abcdef"

// guardedStub returns a guarded handler and a pointer that records whether
// the stub behind the guard ran.
func guardedStub(t *testing.T, listenAddr string) (http.Handler, *bool) {
	t.Helper()
	hosts, err := allowedHosts(listenAddr)
	if err != nil {
		t.Fatalf("allowedHosts: %v", err)
	}
	called := false
	stub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	return apiGuard(testToken, hosts, stub), &called
}

// goodRequest returns a request that passes every check.
func goodRequest() *http.Request {
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/send", strings.NewReader(`{"recipient":"x","message":"y"}`))
	r.Host = "127.0.0.1:8080"
	r.Header.Set("Authorization", "Bearer "+testToken)
	r.Header.Set("Content-Type", "application/json")
	return r
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestGuardAllowsValidRequest(t *testing.T) {
	h, called := guardedStub(t, defaultListenAddr)
	for _, host := range []string{"127.0.0.1:8080", "localhost:8080", "LOCALHOST:8080", "[::1]:8080"} {
		*called = false
		r := goodRequest()
		r.Host = host
		if w := serve(h, r); w.Code != http.StatusOK || !*called {
			t.Errorf("host %q: got %d, called=%v; want 200 and handler called", host, w.Code, *called)
		}
	}
}

func TestGuardAcceptsJSONWithCharset(t *testing.T) {
	h, called := guardedStub(t, defaultListenAddr)
	r := goodRequest()
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	if w := serve(h, r); w.Code != http.StatusOK || !*called {
		t.Fatalf("got %d, called=%v; want 200", w.Code, *called)
	}
}

func TestGuardRejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(r *http.Request)
		want   int
	}{
		{"no token", func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized},
		{"wrong token", func(r *http.Request) { r.Header.Set("Authorization", "Bearer wrong") }, http.StatusUnauthorized},
		{"token prefix only", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+testToken[:10]) }, http.StatusUnauthorized},
		{"not bearer scheme", func(r *http.Request) { r.Header.Set("Authorization", "Basic "+testToken) }, http.StatusUnauthorized},
		{"empty bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") }, http.StatusUnauthorized},
		{"origin present", func(r *http.Request) { r.Header.Set("Origin", "https://example.com") }, http.StatusForbidden},
		{"origin null", func(r *http.Request) { r.Header.Set("Origin", "null") }, http.StatusForbidden},
		{"origin localhost", func(r *http.Request) { r.Header.Set("Origin", "http://localhost:8080") }, http.StatusForbidden},
		{"rebinding host", func(r *http.Request) { r.Host = "attacker.example:8080" }, http.StatusForbidden},
		{"wrong port", func(r *http.Request) { r.Host = "127.0.0.1:9999" }, http.StatusForbidden},
		{"missing port", func(r *http.Request) { r.Host = "localhost" }, http.StatusForbidden},
		{"lan address", func(r *http.Request) { r.Host = "192.168.1.10:8080" }, http.StatusForbidden},
		{"text plain", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusUnsupportedMediaType},
		{"form post", func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }, http.StatusUnsupportedMediaType},
		{"no content type", func(r *http.Request) { r.Header.Del("Content-Type") }, http.StatusUnsupportedMediaType},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, called := guardedStub(t, defaultListenAddr)
			r := goodRequest()
			tc.mutate(r)
			w := serve(h, r)
			if w.Code != tc.want {
				t.Errorf("got %d, want %d", w.Code, tc.want)
			}
			if *called {
				t.Errorf("handler ran for a rejected request")
			}
			if strings.Contains(w.Body.String(), testToken) {
				t.Errorf("response body leaks the token")
			}
		})
	}
}

func TestGuardFailsClosedWithEmptyToken(t *testing.T) {
	hosts, _ := allowedHosts(defaultListenAddr)
	called := false
	h := apiGuard("", hosts, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	r := goodRequest()
	// Whitespace after the scheme trims to an empty token, which must not
	// match an empty expected token.
	r.Header.Set("Authorization", "Bearer    ")
	if w := serve(h, r); w.Code != http.StatusUnauthorized || called {
		t.Fatalf("got %d, called=%v; want 401 and handler not called", w.Code, called)
	}
}

func TestGuardLimitsBodySize(t *testing.T) {
	hosts, _ := allowedHosts(defaultListenAddr)
	var readErr error
	h := apiGuard(testToken, hosts, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, readErr = io.ReadAll(r.Body)
	}))
	r := goodRequest()
	r.Body = io.NopCloser(strings.NewReader(strings.Repeat("a", maxRequestBodyBytes+1)))
	serve(h, r)
	if readErr == nil {
		t.Fatal("reading an oversized body succeeded; want a MaxBytesReader error")
	}
}

func TestAllowedHostsForSpecificBindAddress(t *testing.T) {
	hosts, err := allowedHosts("192.168.1.10:9000")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"192.168.1.10:9000", "127.0.0.1:9000", "localhost:9000"} {
		if !hosts[h] {
			t.Errorf("%q not allowed", h)
		}
	}
	if hosts["192.168.1.10:8080"] {
		t.Errorf("wrong port allowed")
	}

	hosts, _ = allowedHosts("0.0.0.0:8080")
	if hosts["0.0.0.0:8080"] {
		t.Errorf("unspecified address accepted as a Host value")
	}
}

func TestResolveListenAddr(t *testing.T) {
	t.Setenv(listenAddrEnv, "")
	addr, nonLoopback, err := resolveListenAddr()
	if err != nil || addr != "127.0.0.1:8080" || nonLoopback {
		t.Fatalf("default: got %q, %v, %v", addr, nonLoopback, err)
	}

	t.Setenv(listenAddrEnv, "[::1]:9000")
	if addr, nonLoopback, err = resolveListenAddr(); err != nil || addr != "[::1]:9000" || nonLoopback {
		t.Fatalf("ipv6 loopback: got %q, %v, %v", addr, nonLoopback, err)
	}

	for _, v := range []string{":8080", "0.0.0.0:8080", "192.168.1.10:8080"} {
		t.Setenv(listenAddrEnv, v)
		if _, nonLoopback, err = resolveListenAddr(); err != nil || !nonLoopback {
			t.Errorf("%q: got nonLoopback=%v err=%v; want a non-loopback warning", v, nonLoopback, err)
		}
	}

	for _, v := range []string{"8080", "127.0.0.1", "127.0.0.1:"} {
		t.Setenv(listenAddrEnv, v)
		if _, _, err = resolveListenAddr(); err == nil {
			t.Errorf("%q: want an error", v)
		}
	}
}

func TestTokenFileCreatedPrivateAndReused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api_token")

	first, err := loadOrCreateAPIToken(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if len(first) != 2*apiTokenBytes {
		t.Fatalf("token length %d, want %d hex chars", len(first), 2*apiTokenBytes)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("token file mode %o, want 600", perm)
	}

	second, err := loadOrCreateAPIToken(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if second != first {
		t.Fatal("token changed on reload; want the stored token reused")
	}
}

func TestTokenFileTightenedWhenTooOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api_token")
	if err := os.WriteFile(path, []byte(testToken+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := loadOrCreateAPIToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != testToken {
		t.Fatalf("got %q, want the stored token", got)
	}
	info, _ := os.Stat(path)
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("token file mode %o, want 600", perm)
	}
}

func TestTokenFileTooShortIsRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api_token")
	if err := os.WriteFile(path, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateAPIToken(path); err == nil {
		t.Fatal("want an error for a short token")
	}
}

func TestTokensAreRandom(t *testing.T) {
	a, err := loadOrCreateAPIToken(filepath.Join(t.TempDir(), "a"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadOrCreateAPIToken(filepath.Join(t.TempDir(), "b"))
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two new tokens are identical")
	}
}

// TestAPIServerOverLoopback runs the real server on a loopback port and checks
// that the guard sits in front of every route.
func TestAPIServerOverLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/send", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	srv, err := newAPIServer(ln.Addr().String(), testToken, mux)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	base := "http://" + ln.Addr().String()
	post := func(path, token string) int {
		req, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := post("/api/send", testToken); got != http.StatusOK {
		t.Errorf("authorized send: got %d, want 200", got)
	}
	if got := post("/api/send", ""); got != http.StatusUnauthorized {
		t.Errorf("unauthorized send: got %d, want 401", got)
	}
	if got := post("/api/unknown", ""); got != http.StatusUnauthorized {
		t.Errorf("unauthorized unknown route: got %d, want 401", got)
	}
}

func TestNewAPIServerSetsTimeouts(t *testing.T) {
	srv, err := newAPIServer(defaultListenAddr, testToken, http.NewServeMux())
	if err != nil {
		t.Fatal(err)
	}
	if srv.Addr != defaultListenAddr {
		t.Errorf("Addr %q, want %q", srv.Addr, defaultListenAddr)
	}
	if srv.ReadHeaderTimeout == 0 || srv.ReadTimeout == 0 || srv.WriteTimeout == 0 || srv.IdleTimeout == 0 {
		t.Errorf("a timeout is unset: %+v", srv)
	}
}
