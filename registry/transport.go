package registry

import (
	"context"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Timeouts for all registry HTTP requests. go-containerregistry's default
// transport has no response timeout, so a registry that accepts the TCP
// connection and never answers would block a request (and its caller)
// forever.
const (
	registryDialTimeout           = 10 * time.Second
	registryTLSHandshakeTimeout   = 10 * time.Second
	registryResponseHeaderTimeout = 15 * time.Second
	registryRequestTimeout        = 2 * time.Minute // whole request incl. reading the body
)

func init() {
	// Every remote.* call that does not pass remote.WithTransport uses
	// remote.DefaultTransport, so this applies the timeouts to all of them.
	remote.DefaultTransport = newTimeoutTransport(registryResponseHeaderTimeout, registryRequestTimeout)
}

// newTimeoutTransport returns remote.DefaultTransport's settings with dial,
// TLS handshake and response header timeouts, wrapped so that each request
// (including reading its body) is bounded by requestTimeout.
func newTimeoutTransport(headerTimeout, requestTimeout time.Duration) http.RoundTripper {
	return &requestTimeoutTransport{
		base: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   registryDialTimeout,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   50,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   registryTLSHandshakeTimeout,
			ResponseHeaderTimeout: headerTimeout,
			ExpectContinueTimeout: time.Second,
		},
		timeout: requestTimeout,
	}
}

// requestTimeoutTransport bounds each request, including its body, by timeout.
type requestTimeoutTransport struct {
	base    http.RoundTripper
	timeout time.Duration
}

func (t *requestTimeoutTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(req.Context(), t.timeout)
	resp, err := t.base.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

// cancelOnClose releases the request context when the body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}
