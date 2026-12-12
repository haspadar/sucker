package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// discoveryAttempt — один шаг лестницы эскалации.
type discoveryAttempt struct {
	name      string
	operation Operation
	fetcher   Fetcher
}

// discoverySucceeded сообщает, отдал ли донор настоящее содержимое, а не отказ.
func discoverySucceeded(result Result, err error, contains string) bool {
	if err != nil {
		return false
	}
	if result.Status == http.StatusUnauthorized || result.Status == http.StatusForbidden {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(result.Headers.Get("Cf-Mitigated")), "challenge") {
		return false
	}
	body := result.Body
	if result.BodyEncoding == "base64" {
		if decoded, decodeErr := base64.StdEncoding.DecodeString(body); decodeErr == nil {
			body = string(decoded)
		}
	}
	if challengeBody(body) || len(body) == 0 {
		return false
	}
	return contains == "" || strings.Contains(body, contains)
}

// challengeBody опознаёт частые страницы-заглушки Cloudflare и подобных защит.
func challengeBody(body string) bool {
	for _, marker := range []string{"_cf_chl_opt", "Attention Required", "Just a moment"} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(marker)) {
			return true
		}
	}
	return false
}

// discoverFetchMethod прогоняет лестницу эскалации и возвращает первый сработавший способ.
func discoverFetchMethod(ctx context.Context, target, contains string, solver solverConfig, timeout time.Duration, out io.Writer) error {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return errors.New("стандартный HTTP-транспорт недоступен")
	}
	plainTransport := defaultTransport.Clone()
	defer plainTransport.CloseIdleConnections()

	pool := newFingerprintPool()
	defer pool.close()
	fingerprintTransport, err := pool.transport("chrome_154", nil)
	if err != nil {
		return err
	}

	browser := newBrowserFetcher("", false, 1)
	defer browser.Close()

	var pass *cachedPass
	if solver.baseURL != "" {
		pass = newCachedPass(newRetryingSolver(newFlareSolverr(solver.baseURL, solver.timeout), solver.attempts, solver.backoff))
	}

	timeoutMS := int(timeout / time.Millisecond)
	attempts := []discoveryAttempt{
		{name: "plain", operation: Operation{Mode: "plain", Request: &Request{URL: target}, TimeoutMS: timeoutMS}, fetcher: &PlainFetcher{Transport: plainTransport}},
		{name: "tls_fingerprint", operation: Operation{Mode: "plain", Request: &Request{URL: target}, TLSFingerprint: "chrome_154", TimeoutMS: timeoutMS}, fetcher: &PlainFetcher{Transport: fingerprintTransport}},
	}
	if pass != nil {
		attempts = append(attempts, discoveryAttempt{
			name:      "tls_fingerprint+cloudflare",
			operation: Operation{Mode: "plain", Request: &Request{URL: target, Cloudflare: true}, TLSFingerprint: "chrome_154", TimeoutMS: timeoutMS},
			fetcher:   &cloudflaredFetcher{solver: pass, next: &PlainFetcher{Transport: fingerprintTransport}},
		})
	}
	attempts = append(attempts, discoveryAttempt{name: "browser", operation: Operation{Mode: "browser", Request: &Request{URL: target}, TimeoutMS: timeoutMS}, fetcher: browser})

	for _, attempt := range attempts {
		operation := attempt.operation
		if err := operation.validate(); err != nil {
			continue
		}
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		result, fetchErr := attempt.fetcher.Fetch(attemptCtx, operation)
		cancel()
		if !discoverySucceeded(result, fetchErr, contains) {
			continue
		}
		return writeDiscoveryReport(out, attempt.name, operation)
	}
	return errors.New("ни один способ не дал настоящее содержимое")
}

func writeDiscoveryReport(out io.Writer, method string, operation Operation) error {
	payload, err := json.MarshalIndent(operation, "", "  ")
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "Способ: %s\nОперация:\n%s\n", method, payload); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Команда (hobot serve):\ncurl -sS http://127.0.0.1:3030/fetch -H 'Content-Type: application/json' -d '%s'\n", jsonEscape(string(payload)))
	return err
}

func jsonEscape(raw string) string {
	replacer := strings.NewReplacer("'", `'\''`)
	return replacer.Replace(raw)
}
