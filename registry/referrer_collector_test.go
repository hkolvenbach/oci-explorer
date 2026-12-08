package registry

import (
	"encoding/json"
	"testing"
)

// referrerSource names the discovery path that reports a referrer row, so the
// collector tests can feed the same attestation manifest through both paths.
type referrerSource string

const (
	sourcePlatformReferrersAPI referrerSource = "platform-referrers-api"
	sourceBuildKitExpansion    referrerSource = "buildkit-expansion"
)

const (
	testAttestationManifestDigest = "sha256:601863ab3a147a34727b88788842b0d16f5f20998e295b60558d0162ba015071"
	testPlatformDigest            = "sha256:b58453d2da4b40e21f1978011d7ac7eb18ac4fda2e5973eca74e8d49bbb1827f"
	dockerAttestationManifestType = "application/vnd.docker.attestation.manifest.v1+json"
	spdxPredicateType             = "https://spdx.dev/Document"
	slsaProvenanceV1PredicateType = "https://slsa.dev/provenance/v1"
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

// TestBuildKitSBOMAndProvenanceStable runs the full pipeline (discover →
// fetch → parse) against a multi-arch BuildKit image whose index carries an
// attestation manifest (SPDX SBOM + SLSA provenance) per platform. Before
// #282 was fixed, the amd64 SBOM was lost most of the time and the provenance
// rows always, depending on goroutine timing, so the discovery is repeated.
func TestBuildKitSBOMAndProvenanceStable(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	const (
		imageRef       = "index.docker.io/grepular/pdns-recursor-trimmed@sha256:3dbf7e59936568abe8562e3b2ce16aa5ab83a48b3f862c9e50369bece35033a6"
		amd64Digest    = "sha256:b58453d2da4b40e21f1978011d7ac7eb18ac4fda2e5973eca74e8d49bbb1827f"
		arm64Digest    = "sha256:bd549925ab3da587b6796149d2a4b17ca302ad2736a5b6c644fbdcebaf7ad0b3"
		runs           = 10
		platformsCount = 2
	)
	platforms := []string{amd64Digest, arm64Digest}

	client := NewClient()
	info, err := client.InspectImage(imageRef)
	if err != nil {
		t.Fatalf("InspectImage(%s): %v", imageRef, err)
	}

	for run := 0; run < runs; run++ {
		if run > 0 {
			client.PopulateReferrers(info)
		}

		sbomByPlatform := make(map[string]Referrer)
		provenanceByPlatform := make(map[string]bool)
		for _, r := range info.Referrers {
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
		for _, p := range platforms {
			if _, ok := sbomByPlatform[p]; !ok {
				t.Errorf("run %d: SBOM missing for platform %s", run, truncateDigest(p))
			}
			if !provenanceByPlatform[p] {
				t.Errorf("run %d: provenance missing for platform %s", run, truncateDigest(p))
			}
		}
		if len(sbomByPlatform) != platformsCount {
			t.Errorf("run %d: got SBOMs for %d platforms, want %d", run, len(sbomByPlatform), platformsCount)
		}

		// Fetch and parse the SBOMs once to exercise the full pipeline.
		if run == 0 {
			for _, p := range platforms {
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
	}
}
