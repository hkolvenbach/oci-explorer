package registry

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// referrerSource names the discovery path that reports a referrer row, so the
// collector tests can feed the same attestation manifest through both paths.
type referrerSource string

const (
	sourcePlatformReferrersAPI referrerSource = "platform-referrers-api"
	sourceBuildKitExpansion    referrerSource = "buildkit-expansion"
)

const (
	testAttestationManifestDigest   = "sha256:601863ab3a147a34727b88788842b0d16f5f20998e295b60558d0162ba015071"
	testPlatformDigest              = "sha256:b58453d2da4b40e21f1978011d7ac7eb18ac4fda2e5973eca74e8d49bbb1827f"
	dockerAttestationManifestType   = "application/vnd.docker.attestation.manifest.v1+json"
	spdxPredicateType               = "https://spdx.dev/Document"
	slsaProvenanceV1PredicateType   = "https://slsa.dev/provenance/v1"
	sigstoreBundleArtifactType      = "application/vnd.dev.sigstore.bundle.v0.3+json"
	cosignSimpleSigningArtifactType = "application/vnd.dev.cosign.simplesigning.v1+json"
	openVEXPredicateType            = "https://openvex.dev/ns"
)

// TestReferrerCollectorBuildKitDedup is the regression test for #282: the
// platform Referrers API and the BuildKit index walker both report the same
// attestation manifest. Whatever order they finish in, the expanded SBOM and
// provenance rows must both survive and the generic row must be dropped.
func TestReferrerCollectorBuildKitDedup(t *testing.T) {
	generic := Referrer{
		Type:         "attestation",
		MediaType:    "application/vnd.oci.image.manifest.v1+json",
		Digest:       testAttestationManifestDigest,
		ArtifactType: dockerAttestationManifestType,
		Annotations:  map[string]string{dockerReferenceDigestAnnotation: testPlatformDigest},
	}
	expanded := []Referrer{
		{Type: "sbom", Digest: testAttestationManifestDigest, ArtifactType: spdxPredicateType},
		{Type: "attestation", Digest: testAttestationManifestDigest, ArtifactType: slsaProvenanceV1PredicateType},
	}

	feed := func(rc *referrerCollector, src referrerSource) {
		switch src {
		case sourcePlatformReferrersAPI:
			rc.add([]Referrer{generic})
		case sourceBuildKitExpansion:
			rc.addExpanded(testAttestationManifestDigest, expanded)
		}
	}

	tests := []struct {
		name     string
		order    []referrerSource
		wantKeys []referrerKey
	}{
		{
			name:  "referrers API first",
			order: []referrerSource{sourcePlatformReferrersAPI, sourceBuildKitExpansion},
			wantKeys: []referrerKey{
				keyOf(expanded[0]), keyOf(expanded[1]),
			},
		},
		{
			name:  "BuildKit expansion first",
			order: []referrerSource{sourceBuildKitExpansion, sourcePlatformReferrersAPI},
			wantKeys: []referrerKey{
				keyOf(expanded[0]), keyOf(expanded[1]),
			},
		},
		{
			name:     "referrers API only (expansion failed)",
			order:    []referrerSource{sourcePlatformReferrersAPI},
			wantKeys: []referrerKey{keyOf(generic)},
		},
		{
			name:  "both paths report twice",
			order: []referrerSource{sourcePlatformReferrersAPI, sourceBuildKitExpansion, sourcePlatformReferrersAPI, sourceBuildKitExpansion},
			wantKeys: []referrerKey{
				keyOf(expanded[0]), keyOf(expanded[1]),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc := newReferrerCollector()
			for _, src := range tt.order {
				feed(rc, src)
			}
			got := rc.result()

			gotKeys := make(map[referrerKey]int)
			for _, r := range got {
				gotKeys[keyOf(r)]++
			}
			if len(got) != len(tt.wantKeys) {
				t.Errorf("got %d rows, want %d: %+v", len(got), len(tt.wantKeys), got)
			}
			for _, k := range tt.wantKeys {
				if gotKeys[k] != 1 {
					t.Errorf("row %+v present %d times, want 1", k, gotKeys[k])
				}
			}
		})
	}
}

// TestReferrerCollectorExpandedRowMatchingGenericKey covers an expanded row
// that has the same key as a row added earlier by another path: it must not
// be dropped together with the generic rows.
func TestReferrerCollectorExpandedRowMatchingGenericKey(t *testing.T) {
	row := Referrer{Type: "attestation", Digest: testAttestationManifestDigest, ArtifactType: "attestation"}
	rc := newReferrerCollector()
	rc.add([]Referrer{row})
	rc.addExpanded(testAttestationManifestDigest, []Referrer{row})
	if got := rc.result(); len(got) != 1 {
		t.Fatalf("got %d rows, want 1: %+v", len(got), got)
	}
}

// buildKitFixture names a pinned multi-arch BuildKit image used by
// TestBuildKitSBOMAndProvenanceStable.
type buildKitFixture string

const (
	// Published by .github/workflows/testdata-images.yml (sbom + provenance
	// mode=max), signed with a cosign v3 bundle; VEX via the referrers tag schema.
	fixtureGHCRCosignBundle buildKitFixture = "ghcr-cosign-bundle"
	// Same workflow, signed with legacy cosign .sig/.att tags incl. a VEX attestation.
	fixtureGHCRCosignLegacy buildKitFixture = "ghcr-cosign-legacy"
	// Third-party Docker Hub image; Docker Hub's Referrers API also lists the
	// attestation manifests, which is what triggered #282.
	fixtureDockerHubGrepular buildKitFixture = "dockerhub-grepular"
)

// expectedRow is a referrer row that must be present (type + artifactType).
type expectedRow struct {
	refType      string
	artifactType string
}

// TestBuildKitSBOMAndProvenanceStable runs the full pipeline (discover →
// fetch → parse) against multi-arch BuildKit images whose index carries an
// attestation manifest (SPDX SBOM + SLSA provenance) per platform. Before
// #282 was fixed, SBOMs were lost depending on goroutine timing and the
// provenance rows always, so the discovery is repeated.
func TestBuildKitSBOMAndProvenanceStable(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	const runs = 10

	tests := []struct {
		fixture buildKitFixture
		ref     string
		// platform manifest digests (linux/amd64, linux/arm64)
		platforms []string
		// skipIfGone skips the case when the pinned digest no longer exists
		// (third-party image outside our control).
		skipIfGone bool
		// extra rows from other discovery mechanisms that must survive
		// alongside the BuildKit rows
		extra []expectedRow
	}{
		{
			fixture: fixtureGHCRCosignBundle,
			ref:     "ghcr.io/hkolvenbach/oci-explorer/testdata@sha256:5036dc1b1a39ddb151ad36a0514b9fd0116913a9c4ed626397a2861c4bb04f53",
			platforms: []string{
				"sha256:678673ca6194d577288b4cbffecfdb8e6e709cb29581883e71cb31d3c46eb8cc",
				"sha256:7cb38ffcc381f5afc78c2786f403b62915a735abab12ec5faed28026b15810c9",
			},
			extra: []expectedRow{
				{refType: "vex", artifactType: sigstoreBundleArtifactType},
			},
		},
		{
			fixture: fixtureGHCRCosignLegacy,
			ref:     "ghcr.io/hkolvenbach/oci-explorer/testdata@sha256:96db8bae2683ccbaadf62ecfeab74ebb28849cc116dd694b595c1f58d7011381",
			platforms: []string{
				"sha256:86f842c412f55da1f9e4f7065c42dca7944dd85344ef426b7ea1b856b4511040",
				"sha256:b34183e85d391315e963dfbfc3a22e8503499740f28e7dbca38c199e9bca6e9b",
			},
			extra: []expectedRow{
				{refType: "signature", artifactType: cosignSimpleSigningArtifactType},
				{refType: "vex", artifactType: openVEXPredicateType},
			},
		},
		{
			fixture: fixtureDockerHubGrepular,
			ref:     "index.docker.io/grepular/pdns-recursor-trimmed@sha256:3dbf7e59936568abe8562e3b2ce16aa5ab83a48b3f862c9e50369bece35033a6",
			platforms: []string{
				"sha256:b58453d2da4b40e21f1978011d7ac7eb18ac4fda2e5973eca74e8d49bbb1827f",
				"sha256:bd549925ab3da587b6796149d2a4b17ca302ad2736a5b6c644fbdcebaf7ad0b3",
			},
			skipIfGone: true,
		},
	}

	for _, tt := range tests {
		t.Run(string(tt.fixture), func(t *testing.T) {
			client := NewClient()
			info, err := client.InspectImage(tt.ref)
			if err != nil {
				var terr *transport.Error
				if tt.skipIfGone && errors.As(err, &terr) && terr.StatusCode == http.StatusNotFound {
					t.Skipf("pinned fixture %s no longer exists in the registry: %v", tt.ref, err)
				}
				t.Fatalf("InspectImage(%s): %v", tt.ref, err)
			}

			for run := 0; run < runs; run++ {
				if run > 0 {
					client.PopulateReferrers(info)
				}

				sbomByPlatform := make(map[string]Referrer)
				provenanceByPlatform := make(map[string]bool)
				present := make(map[expectedRow]bool)
				for _, r := range info.Referrers {
					present[expectedRow{refType: r.Type, artifactType: r.ArtifactType}] = true
					if r.ArtifactType == dockerAttestationManifestType {
						t.Errorf("run %d: generic attestation-manifest row %s survived", run, truncateDigest(r.Digest))
					}
					platform := r.Annotations[dockerReferenceDigestAnnotation]
					switch {
					case r.Type == "sbom":
						sbomByPlatform[platform] = r
					case r.Type == "attestation" && r.ArtifactType == slsaProvenanceV1PredicateType:
						provenanceByPlatform[platform] = true
					}
				}
				for _, p := range tt.platforms {
					if _, ok := sbomByPlatform[p]; !ok {
						t.Errorf("run %d: SBOM missing for platform %s", run, truncateDigest(p))
					}
					if !provenanceByPlatform[p] {
						t.Errorf("run %d: provenance missing for platform %s", run, truncateDigest(p))
					}
				}
				if len(sbomByPlatform) != len(tt.platforms) {
					t.Errorf("run %d: got SBOMs for %d platforms, want %d", run, len(sbomByPlatform), len(tt.platforms))
				}
				for _, e := range tt.extra {
					if !present[e] {
						t.Errorf("run %d: expected %s row (%s) alongside BuildKit rows", run, e.refType, e.artifactType)
					}
				}

				// Fetch and parse the SBOMs once to exercise the full pipeline.
				if run > 0 {
					continue
				}
				for _, p := range tt.platforms {
					r, ok := sbomByPlatform[p]
					if !ok {
						continue
					}
					content, _, err := client.FetchSBOMContent(info.Repository, r.Digest)
					if err != nil {
						t.Fatalf("FetchSBOMContent(%s): %v", truncateDigest(r.Digest), err)
					}
					var doc struct {
						SPDXVersion string            `json:"spdxVersion"`
						Packages    []json.RawMessage `json:"packages"`
					}
					if err := json.Unmarshal(content, &doc); err != nil {
						t.Fatalf("SBOM for %s is not valid JSON: %v", truncateDigest(p), err)
					}
					if doc.SPDXVersion == "" || len(doc.Packages) == 0 {
						t.Errorf("SBOM for %s: spdxVersion=%q packages=%d, want SPDX document with packages",
							truncateDigest(p), doc.SPDXVersion, len(doc.Packages))
					}
				}
			}
		})
	}
}
