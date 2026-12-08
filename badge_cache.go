package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	lru "github.com/hashicorp/golang-lru/v2"
	"golang.org/x/sync/singleflight"

	"github.com/hkolvenbach/oci-explorer/score"
)

// Badge cache tuning. GitHub's camo image proxy gives up after ~4s, so a
// badge request must never block longer than badgeComputeBudget.
const (
	badgeFreshTTL       = 10 * time.Minute           // older results are served but revalidated in background
	badgeErrorTTL       = time.Minute                // how long a failure is remembered (memory only)
	badgeDigestTTL      = 5 * time.Minute            // tag -> digest memo lifetime (tags are mutable)
	badgeStoreTTL       = 100 * 365 * 24 * time.Hour // S3 TTL: effectively no expiry
	badgeComputeBudget  = 3 * time.Second            // max time a request waits on a cache miss
	badgeComputeTimeout = 2 * time.Minute            // context deadline for background work (see badgeCache.compute)
	badgeStoreTimeout   = time.Second                // max time for one S3 Get/Set
	badgeMaxEntries     = 1000                       // LRU size of each in-memory layer
	badgeMaxInFlight    = 16                         // max concurrent registry jobs (resolve or compute)
	badgeMaxPerHost     = 4                          // max concurrent registry jobs per registry host
	badgeCacheControl   = "public, max-age=300"
	badgeStoreKeyPrefix = "badge/"
)

// badgeState describes how a badge result was obtained. It is exposed in the
// X-Badge-State response header.
type badgeState string

const (
	badgeFresh    badgeState = "fresh"    // cached, younger than badgeFreshTTL
	badgeStale    badgeState = "stale"    // cached, older than badgeFreshTTL; revalidation started
	badgeStored   badgeState = "stored"   // loaded from the S3 store (revalidated if not fresh)
	badgeComputed badgeState = "computed" // computed within the request budget
	badgePending  badgeState = "pending"  // budget exceeded or busy; work continues in background
	badgeError    badgeState = "error"    // invalid reference or computation failed
)

// errBadgeBusy is returned when badgeMaxInFlight computations are already running.
var errBadgeBusy = errors.New("badge: too many concurrent computations")

// badgeStore is the subset of *cache.Store used for persistence.
type badgeStore interface {
	Get(ctx context.Context, key string) ([]byte, time.Time, error)
	Set(ctx context.Context, key string, data []byte, ttl time.Duration) error
}

// badgeEntry is a successfully computed score. It is also the JSON payload
// persisted under badge/<repo>@<digest>.
type badgeEntry struct {
	Result     score.Result `json:"result"`
	ComputedAt time.Time    `json:"computedAt"`
}

type badgeFailure struct {
	err error
	at  time.Time
}

type digestEntry struct {
	digestRef string // repo@digest
	digest    string
	at        time.Time
}

// loaded is the outcome of a load: the entry, its key and where it came from.
type loaded struct {
	entry badgeEntry
	key   string
	state badgeState
}

// badgeCache is a stale-while-revalidate cache of badge scores keyed by
// repo@digest: a bounded in-memory LRU in front of an optional S3 store.
// Entries never expire. A digest's score is not immutable — signatures,
// attestations, SBOMs and VEX can be attached long after push — so entries
// older than freshTTL are served immediately and revalidated in the
// background. Only the tag -> digest resolution is kept short (digestTTL).
type badgeCache struct {
	// compute and resolve receive a context bounded by computeTimeout and
	// cancelled by Close. resolve honors it; the production compute
	// (registry.Client.InspectImage) does not take a context and is bounded
	// by the registry package's HTTP transport timeouts instead.
	compute func(ctx context.Context, imageRef string) (score.Result, error)
	resolve func(ctx context.Context, imageRef string) (string, error)
	now     func() time.Time
	store   badgeStore // nil: memory only

	freshTTL, errorTTL, digestTTL, budget, computeTimeout, storeTimeout time.Duration

	baseCtx context.Context // parent of all background work; cancelled by Close
	cancel  context.CancelFunc

	// Registry job slots: at most maxInFlight overall and maxPerHost per
	// registry host, so one slow or hostile registry cannot starve others.
	slotMu                  sync.Mutex
	active                  int
	perHost                 map[string]int
	maxInFlight, maxPerHost int

	entries  *lru.Cache[string, badgeEntry]   // repo@digest -> score
	failures *lru.Cache[string, badgeFailure] // normalized ref -> recent failure
	digests  *lru.Cache[string, digestEntry]  // normalized ref -> digest
	attempts *lru.Cache[string, time.Time]    // repo@digest -> last revalidation attempt
	group    singleflight.Group
}

func newBadgeCache(
	compute func(context.Context, string) (score.Result, error),
	resolve func(context.Context, string) (string, error),
	now func() time.Time,
) *badgeCache {
	ctx, cancel := context.WithCancel(context.Background())
	return &badgeCache{
		compute:        compute,
		resolve:        resolve,
		now:            now,
		freshTTL:       badgeFreshTTL,
		errorTTL:       badgeErrorTTL,
		digestTTL:      badgeDigestTTL,
		budget:         badgeComputeBudget,
		computeTimeout: badgeComputeTimeout,
		storeTimeout:   badgeStoreTimeout,
		baseCtx:        ctx,
		cancel:         cancel,
		perHost:        make(map[string]int),
		maxInFlight:    badgeMaxInFlight,
		maxPerHost:     badgeMaxPerHost,
		entries:        mustLRU[badgeEntry](badgeMaxEntries),
		failures:       mustLRU[badgeFailure](badgeMaxEntries),
		digests:        mustLRU[digestEntry](badgeMaxEntries),
		attempts:       mustLRU[time.Time](badgeMaxEntries),
	}
}

func mustLRU[V any](size int) *lru.Cache[string, V] {
	c, err := lru.New[string, V](size)
	if err != nil {
		panic(err) // only fails for size <= 0
	}
	return c
}

// Close cancels all background work.
func (c *badgeCache) Close() { c.cancel() }

// Get returns the badge score for imageRef. It never blocks longer than the
// compute budget. A cached score is always served immediately; if the tag's
// digest memo expired, the previous digest's score is the fallback while the
// tag is re-resolved. With nothing cached, it returns badgePending on
// timeout while the computation continues in the background.
func (c *badgeCache) Get(ctx context.Context, imageRef string) (score.Result, badgeState, error) {
	parsed, err := name.ParseReference(imageRef)
	if err != nil {
		return score.Result{}, badgeError, fmt.Errorf("invalid image reference: %w", err)
	}
	ref := parsed.Name()

	// fallback is the score of the previously resolved digest. It is served
	// (without revalidation, since the tag may have moved) when the tag
	// cannot be re-resolved in time.
	var fallback *loaded
	if d, ok := c.digests.Get(ref); ok {
		if e, ok := c.entries.Get(d.digestRef); ok {
			l := loaded{entry: e, key: d.digestRef, state: badgeFresh}
			if c.now().Sub(d.at) < c.digestTTL {
				return c.serve(l, true)
			}
			fallback = &l
		}
	}
	if f, ok := c.failures.Get(ref); ok && c.now().Sub(f.at) < c.errorTTL {
		if fallback != nil {
			return c.serve(*fallback, false)
		}
		return score.Result{}, badgeError, f.err
	}

	timer := time.NewTimer(c.budget)
	defer timer.Stop()
	select {
	case res := <-c.group.DoChan("load:"+ref, func() (any, error) { return c.load(parsed) }):
		switch {
		case res.Err == nil:
			return c.serve(res.Val.(loaded), true)
		case fallback != nil:
			return c.serve(*fallback, false)
		case errors.Is(res.Err, errBadgeBusy):
			return score.Result{}, badgePending, nil
		default:
			return score.Result{}, badgeError, res.Err
		}
	case <-timer.C:
	case <-ctx.Done():
	}
	if fallback != nil {
		return c.serve(*fallback, false)
	}
	return score.Result{}, badgePending, nil
}

// serve returns a cached entry. If revalidate is set and the entry is older
// than freshTTL, a background revalidation is started.
func (c *badgeCache) serve(l loaded, revalidate bool) (score.Result, badgeState, error) {
	if c.now().Sub(l.entry.ComputedAt) >= c.freshTTL {
		if revalidate {
			c.refresh(l.key)
		}
		if l.state == badgeFresh {
			l.state = badgeStale
		}
	}
	return l.entry.Result, l.state, nil
}

// acquire takes a registry job slot for host without blocking.
func (c *badgeCache) acquire(host string) bool {
	c.slotMu.Lock()
	defer c.slotMu.Unlock()
	if c.active >= c.maxInFlight || c.perHost[host] >= c.maxPerHost {
		return false
	}
	c.active++
	c.perHost[host]++
	return true
}

func (c *badgeCache) release(host string) {
	c.slotMu.Lock()
	defer c.slotMu.Unlock()
	c.active--
	if c.perHost[host]--; c.perHost[host] <= 0 {
		delete(c.perHost, host)
	}
}

// busySlots returns the number of registry job slots in use.
func (c *badgeCache) busySlots() int {
	c.slotMu.Lock()
	defer c.slotMu.Unlock()
	return c.active
}

// load resolves ref to its digest, then serves from memory, the S3 store or
// a fresh computation. It runs inside singleflight on a context detached
// from the request. Only registry work (resolving a tag, computing a score)
// takes a job slot; memory and S3 lookups never wait for one, so stored
// scores are served even while slow registries occupy every slot.
func (c *badgeCache) load(parsed name.Reference) (loaded, error) {
	ctx, cancel := context.WithTimeout(c.baseCtx, c.computeTimeout)
	defer cancel()
	ref := parsed.Name()
	host := parsed.Context().RegistryStr()

	key := ref
	if _, isDigest := parsed.(name.Digest); !isDigest {
		if !c.acquire(host) {
			return loaded{}, errBadgeBusy
		}
		digest, err := c.resolve(ctx, ref)
		c.release(host)
		if err != nil {
			c.fail(ref, err)
			return loaded{}, err
		}
		key = parsed.Context().Digest(digest).Name()
		c.digests.Add(ref, digestEntry{digestRef: key, digest: digest, at: c.now()})
	}

	if e, ok := c.entries.Get(key); ok {
		return loaded{entry: e, key: key, state: badgeFresh}, nil
	}
	if e, ok := c.loadStored(ctx, key); ok {
		c.put(key, e)
		return loaded{entry: e, key: key, state: badgeStored}, nil
	}

	if !c.acquire(host) {
		return loaded{}, errBadgeBusy
	}
	defer c.release(host)
	e, err := c.computeAndStore(ctx, key)
	if err != nil {
		c.fail(ref, err)
		return loaded{}, err
	}
	return loaded{entry: e, key: key, state: badgeComputed}, nil
}

// refresh revalidates the score for key (repo@digest) in the background,
// deduplicated per key, bounded by the job slots (a no-op when none is free)
// and attempted at most once per errorTTL, so a failing revalidation is not
// retried on every request. Failures leave the cached entry untouched.
func (c *badgeCache) refresh(key string) {
	if last, ok := c.attempts.Get(key); ok && c.now().Sub(last) < c.errorTTL {
		return
	}
	c.attempts.Add(key, c.now())
	c.group.DoChan("refresh:"+key, func() (any, error) {
		parsed, err := name.ParseReference(key)
		if err != nil {
			return nil, err
		}
		host := parsed.Context().RegistryStr()
		if !c.acquire(host) {
			return nil, errBadgeBusy
		}
		defer c.release(host)
		ctx, cancel := context.WithTimeout(c.baseCtx, c.computeTimeout)
		defer cancel()
		e, err := c.computeAndStore(ctx, key)
		if err != nil {
			slog.Warn("badge revalidation failed, keeping cached score", "image", key, "error", err)
		}
		return e, err
	})
}

// loadStored reads the S3 entry for key. Any error (including a slow store
// hitting storeTimeout) is treated as a miss.
func (c *badgeCache) loadStored(ctx context.Context, key string) (badgeEntry, bool) {
	if c.store == nil {
		return badgeEntry{}, false
	}
	ctx, cancel := context.WithTimeout(ctx, c.storeTimeout)
	defer cancel()
	data, _, err := c.store.Get(ctx, badgeStoreKeyPrefix+key)
	if err != nil {
		return badgeEntry{}, false
	}
	var e badgeEntry
	if err := json.Unmarshal(data, &e); err != nil || e.ComputedAt.IsZero() {
		return badgeEntry{}, false
	}
	return e, true
}

// computeAndStore computes the score for key (repo@digest) and, on success,
// writes it to memory and the S3 store.
func (c *badgeCache) computeAndStore(ctx context.Context, key string) (badgeEntry, error) {
	startedAt := c.now()
	result, err := c.compute(ctx, key)
	if err != nil {
		return badgeEntry{}, err
	}
	e := badgeEntry{Result: result, ComputedAt: startedAt}
	c.put(key, e)
	c.persist(ctx, key, e)
	return e, nil
}

// put stores e in memory unless a newer result is already there.
func (c *badgeCache) put(key string, e badgeEntry) {
	if prev, ok := c.entries.Peek(key); ok && prev.ComputedAt.After(e.ComputedAt) {
		return
	}
	c.entries.Add(key, e)
}

// persist writes e to the S3 store unless a newer result is already stored.
func (c *badgeCache) persist(ctx context.Context, key string, e badgeEntry) {
	if c.store == nil {
		return
	}
	if prev, ok := c.loadStored(ctx, key); ok && prev.ComputedAt.After(e.ComputedAt) {
		return
	}
	data, err := json.Marshal(e)
	if err != nil {
		slog.Warn("badge persist: marshal failed", "image", key, "error", err)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, c.storeTimeout)
	defer cancel()
	if err := c.store.Set(ctx, badgeStoreKeyPrefix+key, data, badgeStoreTTL); err != nil {
		slog.Warn("badge persist failed", "image", key, "error", err)
	}
}

// fail records a failure for ref briefly in memory. Scores live in a
// separate layer, so a failure never replaces a good cached score.
func (c *badgeCache) fail(ref string, err error) {
	slog.Warn("badge compute failed", "image", ref, "error", err)
	c.failures.Add(ref, badgeFailure{err: err, at: c.now()})
}
