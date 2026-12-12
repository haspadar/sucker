package hobot

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTLSFingerprintValidation(t *testing.T) {
	invalid := map[string]string{
		"unknown profile": `{"request":{"url":"http://127.0.0.1/"},"tls_fingerprint":"not_a_browser"}`,
		"browser mode":    `{"mode":"browser","request":{"url":"http://127.0.0.1/"},"tls_fingerprint":"chrome_154"}`,
		"read_only_post":  `{"request":{"method":"POST","url":"http://127.0.0.1/","body":{"query":"pear"}},"tls_fingerprint":"chrome_154","retry_policy":{"attempts":3,"backoff_ms":100,"read_only_post":true}}`,
	}
	for name, payload := range invalid {
		t.Run(name, func(t *testing.T) {
			response := postOperation(t, &FetchHandler{}, payload)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("HTTP %d, want 400: %s", response.Code, response.Body)
			}
		})
	}

	operation, err := decodeOperation(strings.NewReader(`{"request":{"url":"https://example.com/"},"tls_fingerprint":"chrome_154"}`))
	if err != nil {
		t.Fatalf("valid fingerprint rejected: %v", err)
	}
	if operation.TLSFingerprint != "chrome_154" {
		t.Fatalf("fingerprint not preserved: %q", operation.TLSFingerprint)
	}
	cloudflared, err := decodeOperation(strings.NewReader(`{"request":{"url":"https://example.com/","cloudflare":true},"tls_fingerprint":"chrome_154"}`))
	if err != nil {
		t.Fatalf("fingerprint with cloudflare rejected: %v", err)
	}
	if !cloudflared.Requests[0].Cloudflare {
		t.Fatalf("cloudflare flag not preserved")
	}
}

func TestFingerprintWithCloudflareAppliesPass(t *testing.T) {
	var gotCookie, gotUA string
	donor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		gotUA = r.UserAgent()
		_, _ = io.WriteString(w, "ok")
	}))
	defer donor.Close()

	solver := &countingSolver{pass: Pass{Cookie: "cf_clearance=abc", UserAgent: "browser-ua"}}
	pool := newFingerprintPool()
	defer pool.close()
	handler := &FetchHandler{
		Plain:        &PlainFetcher{},
		policy:       &hostPolicy{hosts: make(map[string]*hostState)},
		fingerprints: pool,
		solver:       newCachedPass(solver),
		routes:       proxyRoutes{endpoints: map[string]*url.URL{}},
	}

	result := decodeResult(t, postOperation(t, handler, `{"request":{"url":"`+donor.URL+`","cloudflare":true},"tls_fingerprint":"chrome_154"}`))
	if result.Status != http.StatusOK {
		t.Fatalf("unexpected result: %+v", result)
	}
	if gotCookie != "cf_clearance=abc" || gotUA != "browser-ua" {
		t.Fatalf("pass not applied: cookie=%q ua=%q", gotCookie, gotUA)
	}
	if solver.calls != 1 {
		t.Fatalf("solver calls=%d want=1", solver.calls)
	}
}

func TestFingerprintTransportRoundTrip(t *testing.T) {
	donor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "fingerprint ok")
	}))
	defer donor.Close()

	pool := newFingerprintPool()
	defer pool.close()
	transport, err := pool.transport("chrome_154", nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport}
	response, err := client.Get(donor.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	if response.StatusCode != http.StatusOK || string(body) != "fingerprint ok" {
		t.Fatalf("unexpected response: status=%d body=%q", response.StatusCode, body)
	}
}

func TestFingerprintClientHelloDiffersFromGo(t *testing.T) {
	standard := captureClientHello(t, &http.Transport{})
	pool := newFingerprintPool()
	defer pool.close()
	fingerprint, err := pool.transport("chrome_154", nil)
	if err != nil {
		t.Fatal(err)
	}
	fingerprinted := captureClientHello(t, fingerprint)
	if bytes.Equal(standard, fingerprinted) {
		t.Fatal("fingerprint transport sent the same ClientHello as Go's default")
	}
	if !containsGREASE(fingerprinted) {
		t.Fatal("fingerprint transport ClientHello does not contain a browser GREASE value")
	}
}

func TestFetchHandlerSelectsFingerprintFetcher(t *testing.T) {
	donor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "fingerprint via handler")
	}))
	defer donor.Close()

	pool := newFingerprintPool()
	defer pool.close()
	handler := &FetchHandler{
		Plain:        &PlainFetcher{},
		policy:       &hostPolicy{hosts: make(map[string]*hostState)},
		fingerprints: pool,
		routes:       proxyRoutes{endpoints: map[string]*url.URL{}},
	}
	result := decodeResult(t, postOperation(t, handler, `{"request":{"url":"`+donor.URL+`"},"tls_fingerprint":"chrome_154"}`))
	if result.Status != http.StatusOK || result.Body != "fingerprint via handler" {
		t.Fatalf("unexpected fingerprint result: %+v", result)
	}
}

// captureClientHello opens a raw listener, triggers one HTTPS request through the
// transport and returns the bytes the client sent first, i.e. its TLS ClientHello.
func captureClientHello(t *testing.T, transport http.RoundTripper) []byte {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()

	captured := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			captured <- nil
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buffer := make([]byte, 8192)
		n, _ := conn.Read(buffer)
		captured <- append([]byte(nil), buffer[:n]...)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = (&http.Client{Transport: transport}).Do(request)

	hello := <-captured
	if len(hello) == 0 {
		t.Fatal("no ClientHello captured")
	}
	return hello
}

// containsGREASE reports whether the ClientHello carries a Chrome-style GREASE
// value (0x0a0a .. 0xfafa). Go's default ClientHello does not send GREASE.
func containsGREASE(data []byte) bool {
	for i := 0; i+1 < len(data); i++ {
		if data[i] == data[i+1] && data[i] <= 0xfa && data[i]&0x0f == 0x0a {
			return true
		}
	}
	return false
}

func TestDiagnoseFingerprintCaseAndExport(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "fingerprinted")
	}))
	defer target.Close()

	cases := diagnosticCases(t, `{"cases":[{"name":"fingerprint","transport":"plain","operation":{"request":{"url":"`+target.URL+`"},"tls_fingerprint":"chrome_154"},"check":{"status":200,"contains":"fingerprinted"}}]}`, proxyRoutes{})
	report := diagnosticTestRun(t, proxyRoutes{}).execute(context.Background(), cases)
	item := report.Cases[0]
	if item.SourceStatus != http.StatusOK || item.CheckStatus != "pass" || !strings.Contains(item.Defaults, "tls-client") {
		t.Fatalf("%+v", item)
	}

	path := filepath.Join(t.TempDir(), "operation.json")
	if err := exportDiagnostic(cases, report, "fingerprint", path); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	operation, err := decodeOperation(bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if operation.TLSFingerprint != "chrome_154" {
		t.Fatalf("fingerprint not exported: %s", payload)
	}
}
