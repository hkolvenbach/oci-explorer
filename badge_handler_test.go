package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestBadgeSVGMissingImage(t *testing.T) {
	req := httptest.NewRequest("GET", "/badge/score.svg", nil)
	w := httptest.NewRecorder()

	handleBadgeSVG(w, req)

	resp := w.Result()
	if resp.Header.Get("Content-Type") != "image/svg+xml" {
		t.Errorf("Content-Type = %q, want image/svg+xml", resp.Header.Get("Content-Type"))
	}
	if st := resp.Header.Get("X-Badge-State"); st != string(badgeError) {
		t.Errorf("X-Badge-State = %q, want %q", st, badgeError)
	}
	body := w.Body.String()
	if !strings.Contains(body, "<svg") {
		t.Error("response is not SVG")
	}
	if !strings.Contains(body, "error") {
		t.Error("error badge should contain 'error'")
	}
}

func TestBadgeJSONMissingImage(t *testing.T) {
	req := httptest.NewRequest("GET", "/badge/score.json", nil)
	w := httptest.NewRecorder()

	handleBadgeJSON(w, req)

	resp := w.Result()
	if st := resp.Header.Get("X-Badge-State"); st != string(badgeError) {
		t.Errorf("X-Badge-State = %q, want %q", st, badgeError)
	}
	if resp.Header.Get("Content-Type") != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", resp.Header.Get("Content-Type"))
	}
	body := w.Body.String()
	if !strings.Contains(body, `"isError"`) {
		t.Error("error JSON should contain isError field")
	}
	if !strings.Contains(body, `"schemaVersion"`) {
		t.Error("JSON should contain schemaVersion")
	}
}

func TestBadgeSVGCacheControl(t *testing.T) {
	req := httptest.NewRequest("GET", "/badge/score.svg", nil)
	w := httptest.NewRecorder()

	handleBadgeSVG(w, req)

	cc := w.Result().Header.Get("Cache-Control")
	if cc != "no-cache" {
		t.Errorf("error badge Cache-Control = %q, want no-cache", cc)
	}
}

func TestBadgeHandlersCacheStates(t *testing.T) {
	const ref = "ghcr.io/example/app:latest"
	tests := []struct {
		name        string
		handler     http.HandlerFunc
		contentType string
		block       bool  // compute blocks past the budget
		err         error // compute error
		wantState   badgeState
		wantCC      string
		wantBody    string
	}{
		{"svg computed", handleBadgeSVG, "image/svg+xml", false, nil, badgeComputed, badgeCacheControl, ">A<"},
		{"svg pending", handleBadgeSVG, "image/svg+xml", true, nil, badgePending, "no-cache", "scanning..."},
		{"svg error", handleBadgeSVG, "image/svg+xml", false, errors.New("boom"), badgeError, "no-cache", "not found"},
		{"json computed", handleBadgeJSON, "application/json", false, nil, badgeComputed, badgeCacheControl, `"message":"A"`},
		{"json pending", handleBadgeJSON, "application/json", true, nil, badgePending, "no-cache", `"message":"scanning..."`},
		{"json error", handleBadgeJSON, "application/json", false, errors.New("boom"), badgeError, "no-cache", `"message":"not found"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeCompute("A")
			f.set("A", tt.err)
			if tt.block {
				f.release = make(chan struct{})
				defer close(f.release)
			}
			orig := badgeScores
			badgeScores = newTestBadgeCache(f, &fakeClock{t: time.Now()}, nil)
			defer func() { badgeScores.Close(); badgeScores = orig }()

			req := httptest.NewRequest("GET", "/badge/x?image="+url.QueryEscape(ref), nil)
			w := httptest.NewRecorder()
			tt.handler(w, req)

			resp := w.Result()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("status = %d, want 200", resp.StatusCode)
			}
			if got := resp.Header.Get("Content-Type"); got != tt.contentType {
				t.Errorf("Content-Type = %q, want %q", got, tt.contentType)
			}
			if got := resp.Header.Get("Cache-Control"); got != tt.wantCC {
				t.Errorf("Cache-Control = %q, want %q", got, tt.wantCC)
			}
			if got := resp.Header.Get("X-Badge-State"); got != string(tt.wantState) {
				t.Errorf("X-Badge-State = %q, want %q", got, tt.wantState)
			}
			if body := w.Body.String(); !strings.Contains(body, tt.wantBody) {
				t.Errorf("body missing %q: %s", tt.wantBody, body)
			}
		})
	}
}

func TestBadgeSVGAndJSONShareCacheEntry(t *testing.T) {
	f := newFakeCompute("A")
	orig := badgeScores
	badgeScores = newTestBadgeCache(f, &fakeClock{t: time.Now()}, nil)
	defer func() { badgeScores.Close(); badgeScores = orig }()

	for _, h := range []http.HandlerFunc{handleBadgeSVG, handleBadgeJSON, handleBadgeSVG} {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest("GET", "/badge/x?image=alpine", nil))
		if cc := w.Result().Header.Get("Cache-Control"); cc != badgeCacheControl {
			t.Errorf("Cache-Control = %q, want %q", cc, badgeCacheControl)
		}
	}
	if n := f.calls.Load(); n != 1 {
		t.Errorf("compute calls = %d, want 1 (svg and json share one entry)", n)
	}
}

func TestBadgeInvalidImageRef(t *testing.T) {
	w := httptest.NewRecorder()
	handleBadgeSVG(w, httptest.NewRequest("GET", "/badge/score.svg?image="+url.QueryEscape("INVALID::ref"), nil))
	resp := w.Result()
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control = %q, want no-cache", cc)
	}
	if st := resp.Header.Get("X-Badge-State"); st != string(badgeError) {
		t.Errorf("X-Badge-State = %q, want %q", st, badgeError)
	}
}
