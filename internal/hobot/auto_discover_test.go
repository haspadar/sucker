package hobot

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDiscoverySucceeded(t *testing.T) {
	cases := []struct {
		name     string
		result   Result
		err      error
		contains string
		want     bool
	}{
		{"real content", Result{Status: 200, Body: "hello"}, nil, "", true},
		{"401", Result{Status: 401, Body: "x"}, nil, "", false},
		{"403", Result{Status: 403, Body: "x"}, nil, "", false},
		{"404", Result{Status: 404, Body: "x"}, nil, "", false},
		{"429", Result{Status: 429, Body: "x"}, nil, "", false},
		{"500", Result{Status: 500, Body: "x"}, nil, "", false},
		{"302", Result{Status: 302, Body: "x"}, nil, "", false},
		{"cf-mitigated", Result{Status: 200, Body: "x", Headers: http.Header{"Cf-Mitigated": {"challenge"}}}, nil, "", false},
		{"challenge body", Result{Status: 200, Body: "<script>_cf_chl_opt=1</script>"}, nil, "", false},
		{"attention required", Result{Status: 200, Body: "Attention Required | Cloudflare"}, nil, "", false},
		{"empty body", Result{Status: 200, Body: ""}, nil, "", false},
		{"contains match", Result{Status: 200, Body: "hello world"}, nil, "world", true},
		{"contains miss", Result{Status: 200, Body: "hello"}, nil, "world", false},
		{"error", Result{}, errors.New("boom"), "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := discoverySucceeded(tc.result, tc.err, tc.contains); got != tc.want {
				t.Fatalf("discoverySucceeded = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDiscoverFetchMethodStopsAtPlain(t *testing.T) {
	donor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello donor")
	}))
	defer donor.Close()

	var out bytes.Buffer
	if err := discoverFetchMethod(context.Background(), donor.URL, "", solverConfig{}, 10*time.Second, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Способ: plain") {
		t.Fatalf("unexpected output: %s", out.String())
	}
	if strings.Contains(out.String(), "Способ: browser") {
		t.Fatalf("browser should not run when plain succeeds: %s", out.String())
	}
}
