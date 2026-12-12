package hobot

import (
	"fmt"
	"net/http"
	"net/url"
	"sync"

	fhttp "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

// validTLSFingerprint reports whether name is a browser profile in the
// tls-client catalog (for example chrome_154, firefox_148, safari_27_2).
func validTLSFingerprint(name string) bool {
	_, ok := profiles.MappedTLSClients[name]
	return ok
}

// fingerprintPool caches one fingerprint transport per profile and proxy so
// connection reuse and TLS session resumption survive across operations.
type fingerprintPool struct {
	mu      sync.Mutex
	clients map[string]*fingerprintTransport
}

func newFingerprintPool() *fingerprintPool {
	return &fingerprintPool{clients: make(map[string]*fingerprintTransport)}
}

func (p *fingerprintPool) transport(profileName string, proxy *url.URL) (*fingerprintTransport, error) {
	profile, ok := profiles.MappedTLSClients[profileName]
	if !ok {
		return nil, fmt.Errorf("unknown tls_fingerprint %q", profileName)
	}
	key := profileName
	if proxy != nil {
		key += "\x00" + proxy.String()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if existing := p.clients[key]; existing != nil {
		return existing, nil
	}
	options := []tls_client.HttpClientOption{
		tls_client.WithClientProfile(profile),
		tls_client.WithNotFollowRedirects(),
		// hobot owns deadlines and cancellations through the request context.
		tls_client.WithTimeoutMilliseconds(0),
		// Only TLS and HTTP/2 are emulated; QUIC is not part of the contract.
		tls_client.WithDisableHttp3(),
	}
	if proxy != nil {
		options = append(options, tls_client.WithProxyUrl(proxy.String()))
	}
	client, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(), options...)
	if err != nil {
		return nil, err
	}
	transport := &fingerprintTransport{client: client}
	p.clients[key] = transport
	return transport, nil
}

func (p *fingerprintPool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, transport := range p.clients {
		transport.client.Close()
	}
	p.clients = make(map[string]*fingerprintTransport)
}

// fingerprintTransport adapts a tls-client client to net/http.RoundTripper.
// The caller's http.Client owns cookies, redirects and limits; this transport
// only replaces the wire layer (TLS ClientHello and HTTP/2 frames).
type fingerprintTransport struct {
	client tls_client.HttpClient
}

func (t *fingerprintTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	request, err := toFhttpRequest(req)
	if err != nil {
		return nil, err
	}
	response, err := t.client.Do(request)
	if err != nil {
		return nil, err
	}
	return fromFhttpResponse(response, req), nil
}

func toFhttpRequest(req *http.Request) (*fhttp.Request, error) {
	header := make(fhttp.Header, len(req.Header))
	for name, values := range req.Header {
		header[name] = append([]string(nil), values...)
	}
	body := req.Body
	if body == http.NoBody {
		body = fhttp.NoBody
	}
	request := &fhttp.Request{
		Method:           req.Method,
		URL:              req.URL,
		Proto:            req.Proto,
		ProtoMajor:       req.ProtoMajor,
		ProtoMinor:       req.ProtoMinor,
		Header:           header,
		Body:             body,
		GetBody:          req.GetBody,
		ContentLength:    req.ContentLength,
		TransferEncoding: req.TransferEncoding,
		Close:            req.Close,
		Host:             req.Host,
		Trailer:          fhttp.Header(req.Trailer),
	}
	return request.WithContext(req.Context()), nil
}

func fromFhttpResponse(response *fhttp.Response, req *http.Request) *http.Response {
	body := response.Body
	if body == fhttp.NoBody {
		body = http.NoBody
	}
	return &http.Response{
		Status:           response.Status,
		StatusCode:       response.StatusCode,
		Proto:            response.Proto,
		ProtoMajor:       response.ProtoMajor,
		ProtoMinor:       response.ProtoMinor,
		Header:           fromFhttpHeader(response.Header),
		Body:             body,
		ContentLength:    response.ContentLength,
		TransferEncoding: response.TransferEncoding,
		Close:            response.Close,
		Uncompressed:     response.Uncompressed,
		Trailer:          fromFhttpHeader(response.Trailer),
		Request:          req,
	}
}

func fromFhttpHeader(header fhttp.Header) http.Header {
	out := make(http.Header, len(header))
	for name, values := range header {
		if name == fhttp.HeaderOrderKey || name == fhttp.PHeaderOrderKey {
			continue
		}
		out[name] = append([]string(nil), values...)
	}
	return out
}
