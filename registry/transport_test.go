package registry

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// hangingRegistry accepts TCP connections and never responds.
func hangingRegistry(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() }) // close error is irrelevant in cleanup
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 4096)
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestResolveDigestHangingRegistryTimesOut(t *testing.T) {
	host := hangingRegistry(t)
	orig := remote.DefaultTransport
	remote.DefaultTransport = newTimeoutTransport(200*time.Millisecond, time.Second)
	t.Cleanup(func() { remote.DefaultTransport = orig })

	tests := []struct {
		name  string
		ctx   func() (context.Context, context.CancelFunc)
		bound time.Duration
	}{
		{
			name:  "transport timeouts without a context deadline",
			ctx:   func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) },
			bound: 10 * time.Second, // header timeout x retries/backoff x https/http fallback
		},
		{
			name: "context deadline",
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 300*time.Millisecond)
			},
			bound: 3 * time.Second,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := tt.ctx()
			defer cancel()
			start := time.Now()
			_, err := ResolveDigestContext(ctx, host+"/x:latest")
			elapsed := time.Since(start)
			if err == nil {
				t.Fatal("ResolveDigestContext succeeded against a hanging registry")
			}
			if elapsed > tt.bound {
				t.Errorf("took %v, want <= %v", elapsed, tt.bound)
			}
			t.Logf("failed after %v: %v", elapsed.Round(time.Millisecond), err)
		})
	}
}

func TestDefaultTransportHasTimeouts(t *testing.T) {
	rt, ok := remote.DefaultTransport.(*requestTimeoutTransport)
	if !ok {
		t.Fatalf("remote.DefaultTransport is %T, want *requestTimeoutTransport", remote.DefaultTransport)
	}
	if rt.timeout != registryRequestTimeout {
		t.Errorf("request timeout = %v, want %v", rt.timeout, registryRequestTimeout)
	}
}
