package registry

import "sync"

// Docker BuildKit stores attestation manifests as entries in the image index,
// annotated with these keys (see https://docs.docker.com/build/metadata/attestations/attestation-storage/).
const (
	dockerReferenceTypeAnnotation          = "vnd.docker.reference.type"
	dockerReferenceDigestAnnotation        = "vnd.docker.reference.digest"
	dockerReferenceTypeAttestationManifest = "attestation-manifest"
)

// referrerKey identifies a referrer row. One BuildKit attestation manifest
// yields several rows (SBOM, provenance) that all carry the manifest digest,
// because FetchSBOMContent fetches by manifest digest. Deduplicating on the
// digest alone therefore dropped rows, so the key also includes the row type
// and artifact (predicate) type.
type referrerKey struct {
	digest       string
	refType      string
	artifactType string
}

func keyOf(r Referrer) referrerKey {
	return referrerKey{digest: r.Digest, refType: r.Type, artifactType: r.ArtifactType}
}

// referrerCollector merges referrers discovered concurrently by the different
// discovery mechanisms. It is safe for concurrent use.
//
// A BuildKit attestation manifest can be reported twice: expanded into typed
// rows (sbom, provenance) by the index walker, and as a single generic row by
// the Referrers API of the platform manifest it is attached to. result()
// drops such generic rows whenever the expanded rows for that manifest are
// present, so the outcome does not depend on which goroutine finishes first.
type referrerCollector struct {
	mu       sync.Mutex
	rows     []Referrer
	expanded []bool              // expanded[i] is true if rows[i] came from addExpanded
	seen     map[referrerKey]int // index into rows
	// expandedDigests holds attestation manifest digests whose layers were
	// expanded into typed rows.
	expandedDigests map[string]bool
}

func newReferrerCollector() *referrerCollector {
	return &referrerCollector{
		seen:            make(map[referrerKey]int),
		expandedDigests: make(map[string]bool),
	}
}

func (rc *referrerCollector) add(rs []Referrer) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.appendLocked(rs, false)
}

// addExpanded adds the typed rows produced by expanding the BuildKit
// attestation manifest manifestDigest.
func (rc *referrerCollector) addExpanded(manifestDigest string, rs []Referrer) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.expandedDigests[manifestDigest] = true
	rc.appendLocked(rs, true)
}

func (rc *referrerCollector) appendLocked(rs []Referrer, expanded bool) {
	for _, r := range rs {
		k := keyOf(r)
		if i, ok := rc.seen[k]; ok {
			// An identical row from an expansion must survive result().
			rc.expanded[i] = rc.expanded[i] || expanded
			continue
		}
		rc.seen[k] = len(rc.rows)
		rc.rows = append(rc.rows, r)
		rc.expanded = append(rc.expanded, expanded)
	}
}

// result returns the merged referrers. Call it after all producers finished.
func (rc *referrerCollector) result() []Referrer {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	out := make([]Referrer, 0, len(rc.rows))
	for i, r := range rc.rows {
		if !rc.expanded[i] && rc.expandedDigests[r.Digest] {
			continue // generic duplicate of an expanded attestation manifest
		}
		out = append(out, r)
	}
	return out
}
