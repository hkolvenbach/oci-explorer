package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hkolvenbach/oci-explorer/cache"
	"github.com/hkolvenbach/oci-explorer/score"
)

const (
	testBadgeRef     = "ghcr.io/example/app:latest"
	testBadgeDigest  = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
	testBadgeKey     = "ghcr.io/example/app@" + testBadgeDigest
	testBadgeDigest2 = "sha256:0000000000000000000000000000000000000000000000000000000000000002"
)

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.t = f.t.Add(d)
}

// fakeCompute counts calls and returns the configured grade or error,
// optionally blocking until release is closed.
type fakeCompute struct {
	calls       atomic.Int32
	resolves    atomic.Int32
	mu          sync.Mutex
	grade       string
	err         error
	refs        []string
	release     chan struct{}
	digest      string // resolved digest (default testBadgeDigest)
	slowResolve bool   // resolve waits for ctx
}

func newFakeCompute(grade string) *fakeCompute { return &fakeCompute{grade: grade} }

func (f *fakeCompute) set(grade string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.grade, f.err = grade, err
}

func (f *fakeCompute) fn(ctx context.Context, ref string) (score.Result, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.refs = append(f.refs, ref)
	release := f.release
	f.mu.Unlock()
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return score.Result{}, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return score.Result{}, f.err
	}
	return score.Result{Grade: f.grade}, nil
}

func (f *fakeCompute) resolve(ctx context.Context, _ string) (string, error) {
	f.resolves.Add(1)
	f.mu.Lock()
	digest, slow := f.digest, f.slowResolve
	f.mu.Unlock()
	if slow {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if digest == "" {
		digest = testBadgeDigest
	}
	return digest, nil
}

// fakeStore is an in-memory badgeStore. If block is set, Get waits for ctx.
type fakeStore struct {
	mu    sync.Mutex
	data  map[string][]byte
	sets  int
	block bool
}

func newFakeStore() *fakeStore { return &fakeStore{data: map[string][]byte{}} }

func (s *fakeStore) Get(ctx context.Context, key string) ([]byte, time.Time, error) {
	s.mu.Lock()
	block := s.block
	d, ok := s.data[key]
	s.mu.Unlock()
	if block {
		<-ctx.Done()
		return nil, time.Time{}, ctx.Err()
	}
	if !ok {
		return nil, time.Time{}, cache.ErrNotFound
	}
	return d, time.Time{}, nil
}

func (s *fakeStore) Set(_ context.Context, key string, data []byte, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[key] = data
	s.sets++
	return nil
}

func (s *fakeStore) entry(t *testing.T) (badgeEntry, bool) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.data[badgeStoreKeyPrefix+testBadgeKey]
	if !ok {
		return badgeEntry{}, false
	}
	var e badgeEntry
	if err := json.Unmarshal(d, &e); err != nil {
		t.Fatal(err)
	}
	return e, true
}

func newTestBadgeCache(f *fakeCompute, clock *fakeClock, store badgeStore) *badgeCache {
	c := newBadgeCache(f.fn, f.resolve, clock.Now)
	if store != nil {
		c.store = store
	}
	c.budget = 100 * time.Millisecond
	c.storeTimeout = 20 * time.Millisecond
	return c
}

// waitFor polls cond until it is true or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func mustGet(t *testing.T, c *badgeCache, ref string, wantState badgeState, wantGrade string) {
	t.Helper()
	res, state, err := c.Get(context.Background(), ref)
	if state != wantState || res.Grade != wantGrade {
		t.Fatalf("Get(%q) = grade %q state %q err %v, want grade %q state %q", ref, res.Grade, state, err, wantGrade, wantState)
	}
}

func TestBadgeCache(t *testing.T) {
	errBoom := errors.New("boom")

	tests := []struct {
		name      string
		withStore bool
		run       func(t *testing.T, c *badgeCache, f *fakeCompute, clock *fakeClock, s *fakeStore)
	}{
		{
			name: "miss within budget computes pinned digest ref, then fresh hit",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, _ *fakeClock, _ *fakeStore) {
				mustGet(t, c, testBadgeRef, badgeComputed, "A")
				mustGet(t, c, testBadgeRef, badgeFresh, "A")
				if n := f.calls.Load(); n != 1 {
					t.Errorf("compute calls = %d, want 1", n)
				}
				if want := testBadgeKey; f.refs[0] != want {
					t.Errorf("computed ref = %q, want %q", f.refs[0], want)
				}
			},
		},
		{
			name: "stale serves old result and refreshes in background",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, clock *fakeClock, _ *fakeStore) {
				mustGet(t, c, testBadgeRef, badgeComputed, "A")
				f.set("B", nil)
				clock.Advance(badgeFreshTTL + time.Second)
				mustGet(t, c, testBadgeRef, badgeStale, "A")
				waitFor(t, "refresh to B", func() bool {
					e, _ := c.entries.Peek(testBadgeKey)
					return e.Result.Grade == "B"
				})
				mustGet(t, c, testBadgeRef, badgeFresh, "B")
			},
		},
		{
			name: "miss exceeding budget returns pending, then hit",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, _ *fakeClock, _ *fakeStore) {
				f.release = make(chan struct{})
				mustGet(t, c, testBadgeRef, badgePending, "")
				mustGet(t, c, testBadgeRef, badgePending, "") // joins in-flight call, still bounded
				close(f.release)
				waitFor(t, "entry", func() bool { return c.entries.Contains(testBadgeKey) })
				mustGet(t, c, testBadgeRef, badgeFresh, "A")
				if n := f.calls.Load(); n != 1 {
					t.Errorf("compute calls = %d, want 1", n)
				}
			},
		},
		{
			name: "concurrent requests dedupe to one compute",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, _ *fakeClock, _ *fakeStore) {
				f.release = make(chan struct{})
				c.budget = 2 * time.Second
				var wg sync.WaitGroup
				for range 20 {
					wg.Go(func() {
						if _, _, err := c.Get(context.Background(), testBadgeRef); err != nil {
							t.Error(err)
						}
					})
				}
				waitFor(t, "compute start", func() bool { return f.calls.Load() >= 1 })
				close(f.release)
				wg.Wait()
				// A goroutine scheduled after the load finished may re-resolve
				// the tag, but the score is computed exactly once.
				if n := f.calls.Load(); n != 1 {
					t.Errorf("compute calls = %d, want 1", n)
				}
			},
		},
		{
			name:      "error is remembered briefly in memory only, then retried",
			withStore: true,
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, clock *fakeClock, s *fakeStore) {
				f.set("", errBoom)
				if _, state, err := c.Get(context.Background(), testBadgeRef); state != badgeError || !errors.Is(err, errBoom) {
					t.Fatalf("Get = %q %v, want error boom", state, err)
				}
				mustGet(t, c, testBadgeRef, badgeError, "")
				if n := f.calls.Load(); n != 1 {
					t.Fatalf("compute calls = %d, want 1 (error remembered)", n)
				}
				s.mu.Lock()
				sets := s.sets
				s.mu.Unlock()
				if sets != 0 {
					t.Fatalf("store sets = %d, want 0 (errors never persisted)", sets)
				}
				f.set("A", nil)
				clock.Advance(badgeErrorTTL + time.Second)
				mustGet(t, c, testBadgeRef, badgeComputed, "A")
			},
		},
		{
			name:      "refresh error never overwrites a good result",
			withStore: true,
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, clock *fakeClock, s *fakeStore) {
				mustGet(t, c, testBadgeRef, badgeComputed, "A")
				f.set("", errBoom)
				clock.Advance(badgeFreshTTL + time.Second)
				mustGet(t, c, testBadgeRef, badgeStale, "A")
				waitFor(t, "refresh attempt", func() bool { return f.calls.Load() == 2 })
				waitFor(t, "refresh done", func() bool { return c.busySlots() == 0 })
				mustGet(t, c, testBadgeRef, badgeStale, "A")
				if e, ok := s.entry(t); !ok || e.Result.Grade != "A" {
					t.Errorf("stored = %+v %v, want A", e, ok)
				}
			},
		},
		{
			name:      "older results never overwrite newer ones",
			withStore: true,
			run: func(t *testing.T, c *badgeCache, _ *fakeCompute, clock *fakeClock, s *fakeStore) {
				older := badgeEntry{Result: score.Result{Grade: "OLD"}, ComputedAt: clock.Now()}
				newer := badgeEntry{Result: score.Result{Grade: "NEW"}, ComputedAt: clock.Now().Add(time.Minute)}
				c.put(testBadgeKey, newer)
				c.put(testBadgeKey, older)
				c.persist(context.Background(), testBadgeKey, newer)
				c.persist(context.Background(), testBadgeKey, older)
				if e, _ := c.entries.Peek(testBadgeKey); e.Result.Grade != "NEW" {
					t.Errorf("memory grade = %q, want NEW", e.Result.Grade)
				}
				if e, _ := s.entry(t); e.Result.Grade != "NEW" {
					t.Errorf("stored grade = %q, want NEW", e.Result.Grade)
				}
			},
		},
		{
			name:      "result survives restart via store",
			withStore: true,
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, clock *fakeClock, s *fakeStore) {
				mustGet(t, c, testBadgeRef, badgeComputed, "A")
				f2 := newFakeCompute("Z")
				restarted := newTestBadgeCache(f2, clock, s)
				defer restarted.Close()
				mustGet(t, restarted, testBadgeRef, badgeStored, "A")
				mustGet(t, restarted, testBadgeRef, badgeFresh, "A")
				if n := f2.calls.Load(); n != 0 {
					t.Errorf("compute calls after restart = %d, want 0", n)
				}
			},
		},
		{
			name:      "stale stored result is served and refreshed in background",
			withStore: true,
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, clock *fakeClock, s *fakeStore) {
				mustGet(t, c, testBadgeRef, badgeComputed, "A")
				clock.Advance(badgeFreshTTL + time.Second)
				f2 := newFakeCompute("B") // e.g. VEX attached after push
				restarted := newTestBadgeCache(f2, clock, s)
				defer restarted.Close()
				mustGet(t, restarted, testBadgeRef, badgeStored, "A")
				waitFor(t, "store overwrite", func() bool {
					e, _ := s.entry(t)
					return e.Result.Grade == "B"
				})
				waitFor(t, "memory refresh", func() bool {
					e, _ := restarted.entries.Peek(testBadgeKey)
					return e.Result.Grade == "B"
				})
				mustGet(t, restarted, testBadgeRef, badgeFresh, "B")
			},
		},
		{
			name:      "slow store falls through to compute within budget",
			withStore: true,
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, _ *fakeClock, s *fakeStore) {
				s.block = true
				mustGet(t, c, testBadgeRef, badgeComputed, "A")
			},
		},
		{
			name: "tag to digest memo expires",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, clock *fakeClock, _ *fakeStore) {
				c.freshTTL = time.Minute // refresh more often than the digest memo expires
				mustGet(t, c, testBadgeRef, badgeComputed, "A")
				clock.Advance(2 * time.Minute)
				mustGet(t, c, testBadgeRef, badgeStale, "A")
				waitFor(t, "refresh", func() bool { return f.calls.Load() == 2 })
				waitFor(t, "idle", func() bool { return c.busySlots() == 0 })
				if r := f.resolves.Load(); r != 1 {
					t.Errorf("resolves within digest TTL = %d, want 1", r)
				}
				clock.Advance(badgeDigestTTL)
				mustGet(t, c, testBadgeRef, badgeStale, "A")
				waitFor(t, "refresh", func() bool { return f.calls.Load() == 3 })
				if r := f.resolves.Load(); r != 2 {
					t.Errorf("resolves after digest TTL = %d, want 2", r)
				}
			},
		},
		{
			name: "tag moved to a new digest is picked up after memo expiry",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, clock *fakeClock, _ *fakeStore) {
				mustGet(t, c, testBadgeRef, badgeComputed, "A")
				f.mu.Lock()
				f.digest, f.grade = testBadgeDigest2, "B"
				f.mu.Unlock()
				clock.Advance(time.Minute)
				mustGet(t, c, testBadgeRef, badgeFresh, "A") // memo still valid
				clock.Advance(badgeDigestTTL)
				mustGet(t, c, testBadgeRef, badgeComputed, "B")
			},
		},
		{
			name: "slow re-resolve serves previous digest's score instead of pending",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, clock *fakeClock, _ *fakeStore) {
				mustGet(t, c, testBadgeRef, badgeComputed, "A")
				f.mu.Lock()
				f.slowResolve = true
				f.mu.Unlock()
				clock.Advance(badgeDigestTTL + time.Second) // score itself is still fresh
				mustGet(t, c, testBadgeRef, badgeFresh, "A")
			},
		},
		{
			name: "equivalent references share one entry",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, _ *fakeClock, _ *fakeStore) {
				mustGet(t, c, "alpine", badgeComputed, "A")
				mustGet(t, c, "docker.io/library/alpine:latest", badgeFresh, "A")
				mustGet(t, c, "index.docker.io/library/alpine", badgeFresh, "A")
				if n := f.calls.Load(); n != 1 {
					t.Errorf("compute calls = %d, want 1", n)
				}
			},
		},
		{
			name: "invalid reference is rejected without compute or caching",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, _ *fakeClock, _ *fakeStore) {
				if _, state, err := c.Get(context.Background(), "INVALID::ref"); state != badgeError || err == nil {
					t.Fatalf("Get = %q %v, want error", state, err)
				}
				if f.calls.Load() != 0 || c.entries.Len() != 0 || c.failures.Len() != 0 {
					t.Errorf("invalid ref caused compute or caching")
				}
			},
		},
		{
			name: "in-memory layers are bounded",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, _ *fakeClock, _ *fakeStore) {
				c.entries = mustLRU[badgeEntry](3)
				c.failures = mustLRU[badgeFailure](3)
				c.digests = mustLRU[digestEntry](3)
				for i := range 10 {
					mustGet(t, c, fmt.Sprintf("example.com/good%d:latest", i), badgeComputed, "A")
				}
				f.set("", errors.New("not found"))
				for i := range 10 {
					mustGet(t, c, fmt.Sprintf("example.com/missing%d:latest", i), badgeError, "")
				}
				if c.entries.Len() > 3 || c.failures.Len() > 3 || c.digests.Len() > 3 {
					t.Errorf("sizes = %d/%d/%d, want <= 3", c.entries.Len(), c.failures.Len(), c.digests.Len())
				}
			},
		},
		{
			name: "concurrent computations are capped",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, _ *fakeClock, _ *fakeStore) {
				c.maxInFlight = 0
				mustGet(t, c, testBadgeRef, badgePending, "")
				if n := f.calls.Load(); n != 0 {
					t.Errorf("compute calls = %d, want 0 while at capacity", n)
				}
				c.maxInFlight = badgeMaxInFlight
				mustGet(t, c, testBadgeRef, badgeComputed, "A")
			},
		},
		{
			name: "one registry host cannot take every slot",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, _ *fakeClock, _ *fakeStore) {
				f.release = make(chan struct{})
				defer close(f.release)
				for i := range badgeMaxInFlight {
					mustGet(t, c, fmt.Sprintf("slow.example.com/app%d:latest", i), badgePending, "")
				}
				waitFor(t, "per-host limit reached", func() bool { return c.busySlots() == badgeMaxPerHost })
				if n := f.calls.Load(); n != badgeMaxPerHost {
					t.Errorf("compute calls on slow host = %d, want %d", n, badgeMaxPerHost)
				}
				c.budget = time.Second
				f.mu.Lock()
				f.release = nil // other hosts compute immediately
				f.mu.Unlock()
				mustGet(t, c, "other.example.com/app:latest", badgeComputed, "A")
			},
		},
		{
			name: "slots are released when resolve hits the timeout",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, _ *fakeClock, _ *fakeStore) {
				c.computeTimeout = 50 * time.Millisecond
				f.slowResolve = true
				if _, state, _ := c.Get(context.Background(), testBadgeRef); state != badgeError {
					t.Errorf("state = %q, want %q (resolve timed out)", state, badgeError)
				}
				waitFor(t, "slots released", func() bool { return c.busySlots() == 0 })
			},
		},
		{
			name:      "stored digest is served even when no slot is free",
			withStore: true,
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, clock *fakeClock, s *fakeStore) {
				c.persist(context.Background(), testBadgeKey, badgeEntry{Result: score.Result{Grade: "A"}, ComputedAt: clock.Now()})
				c.maxInFlight = 0
				mustGet(t, c, testBadgeKey, badgeStored, "A")
				if n := f.calls.Load(); n != 0 {
					t.Errorf("compute calls = %d, want 0", n)
				}
			},
		},
		{
			name: "failing revalidation is retried at most once per error TTL",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, clock *fakeClock, _ *fakeStore) {
				mustGet(t, c, testBadgeKey, badgeComputed, "A")
				f.set("", errBoom)
				clock.Advance(badgeFreshTTL + time.Second)
				for range 5 {
					mustGet(t, c, testBadgeKey, badgeStale, "A")
					waitFor(t, "idle", func() bool { return c.busySlots() == 0 })
				}
				waitFor(t, "first revalidation", func() bool { return f.calls.Load() == 2 })
				if n := f.calls.Load(); n != 2 {
					t.Fatalf("compute calls = %d, want 2 (one revalidation)", n)
				}
				clock.Advance(badgeErrorTTL)
				mustGet(t, c, testBadgeKey, badgeStale, "A")
				waitFor(t, "second revalidation", func() bool { return f.calls.Load() == 3 })
			},
		},
		{
			name: "fallback for a moved tag is not revalidated",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, clock *fakeClock, _ *fakeStore) {
				mustGet(t, c, testBadgeRef, badgeComputed, "A")
				clock.Advance(badgeFreshTTL + time.Second) // old score stale, digest memo expired
				f.mu.Lock()
				f.digest, f.release = testBadgeDigest2, make(chan struct{})
				f.mu.Unlock()
				defer close(f.release)
				mustGet(t, c, testBadgeRef, badgeStale, "A") // new digest not ready: fallback
				waitFor(t, "new digest compute", func() bool { return f.calls.Load() == 2 })
				time.Sleep(20 * time.Millisecond)
				f.mu.Lock()
				defer f.mu.Unlock()
				for _, r := range f.refs[1:] {
					if r == testBadgeKey {
						t.Errorf("old digest %s was revalidated", r)
					}
				}
			},
		},
		{
			name: "close cancels background work without leaking goroutines",
			run: func(t *testing.T, c *badgeCache, f *fakeCompute, _ *fakeClock, _ *fakeStore) {
				before := runtime.NumGoroutine()
				f.release = make(chan struct{}) // never closed: compute waits for ctx
				for i := range 5 {
					mustGet(t, c, fmt.Sprintf("example.com/slow%d:latest", i), badgePending, "")
				}
				c.Close()
				waitFor(t, "goroutines to exit", func() bool { return runtime.NumGoroutine() <= before })
				waitFor(t, "slots released", func() bool { return c.busySlots() == 0 })
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeCompute("A")
			clock := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
			var s *fakeStore
			var store badgeStore
			if tt.withStore {
				s = newFakeStore()
				store = s
			}
			c := newTestBadgeCache(f, clock, store)
			defer c.Close()
			tt.run(t, c, f, clock, s)
		})
	}
}

func TestBadgeEntryJSON(t *testing.T) {
	data, err := json.Marshal(badgeEntry{Result: score.Result{Grade: "A"}, ComputedAt: time.Unix(0, 0).UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"computedAt"`) || !strings.Contains(string(data), `"grade":"A"`) {
		t.Errorf("unexpected payload %s", data)
	}
}

// TestBadgeHungRegistryDoesNotStarveBadges is the regression test for a
// registry that accepts TCP connections and never answers: it must not hold
// job slots past computeTimeout, and stored badges must still be served.
func TestBadgeHungRegistryDoesNotStarveBadges(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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

	c := newBadgeCache(computeBadgeScore, resolveBadgeDigest, time.Now)
	defer c.Close()
	c.budget = 100 * time.Millisecond
	c.computeTimeout = 300 * time.Millisecond
	store := newFakeStore()
	c.store = store
	data, err := json.Marshal(badgeEntry{Result: score.Result{Grade: "A"}, ComputedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	store.data[badgeStoreKeyPrefix+testBadgeKey] = data

	for i := range badgeMaxInFlight {
		_, st, _ := c.Get(context.Background(), fmt.Sprintf("%s/evil%d:latest", ln.Addr(), i))
		if st != badgePending && st != badgeError {
			t.Errorf("hung registry %d: state %q, want pending or error", i, st)
		}
	}
	if n := c.busySlots(); n > badgeMaxPerHost {
		t.Errorf("hung host holds %d slots, want <= %d", n, badgeMaxPerHost)
	}
	mustGet(t, c, testBadgeKey, badgeStored, "A")
	waitFor(t, "slots released after computeTimeout", func() bool { return c.busySlots() == 0 })
}
