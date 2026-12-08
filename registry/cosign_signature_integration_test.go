package registry_test

import (
	"errors"
	"net/http"
	"regexp"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"

	"github.com/hkolvenbach/oci-explorer/registry"
	"github.com/hkolvenbach/oci-explorer/score"
)

// Signer identity of the fixtures published (and signed keyless) by
// .github/workflows/testdata-images.yml.
var testdataWorkflowIdentity = regexp.MustCompile(`^https://github\.com/hkolvenbach/oci-explorer/\.github/workflows/testdata-images\.yml@`)

const githubActionsIssuer = "https://token.actions.githubusercontent.com"

// TestCosignSignatureDiscovery exercises signature + VEX discovery end to end
// (discover → classify → extract signer identity → score) for each way cosign
// attaches artifacts. Regression test for issue #281: cosign v3 Sigstore
// bundle signatures were classified as attestations, so the image scored unsigned.
//
// The VEXDiscoveryMethod of each case applies to both the signature and the
// VEX artifact, which are attached through the same mechanism.
func TestCosignSignatureDiscovery(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode (requires network)")
	}

	tests := []struct {
		name            string
		image           string
		discovery       registry.VEXDiscoveryMethod
		wantSigDigest   string
		wantVEXDigest   string
		identityPattern *regexp.Regexp
		wantIssuer      string
		skipIfImageGone bool // third-party image we do not control
	}{
		{
			name:            "cosign v3 bundles via referrers tag schema (GHCR fixture)",
			image:           "ghcr.io/hkolvenbach/oci-explorer/testdata@sha256:5036dc1b1a39ddb151ad36a0514b9fd0116913a9c4ed626397a2861c4bb04f53",
			discovery:       registry.VEXViaReferrersTagSchema,
			wantSigDigest:   "sha256:61f400c9af22a36655f2ec16869c9127fd7ca788d65cd1ab4bf80d8240dc36c8",
			wantVEXDigest:   "sha256:a7ee879f04a6d5a14455563b3f5f728d87ac3e3a3b7d7c405954c8a9447c3b8d",
			identityPattern: testdataWorkflowIdentity,
			wantIssuer:      githubActionsIssuer,
		},
		{
			name:          "legacy cosign .sig/.att tags (GHCR fixture)",
			image:         "ghcr.io/hkolvenbach/oci-explorer/testdata@sha256:96db8bae2683ccbaadf62ecfeab74ebb28849cc116dd694b595c1f58d7011381",
			discovery:     registry.VEXViaCosignTag,
			wantSigDigest: "sha256:9fdf0e02077b766a3229db0597209d1829407c68293c4f3873dc1be9e2ef5730",
			// .att attestations are reported per DSSE layer, not by the .att manifest digest
			wantVEXDigest:   "sha256:f9e8c873ec36036ececb817e2242ba25ea56fe3846893b0a34598d6272430acc",
			identityPattern: testdataWorkflowIdentity,
			wantIssuer:      githubActionsIssuer,
		},
		{
			name:            "cosign v3 bundles via OCI Referrers API (Docker Hub)",
			image:           "index.docker.io/grepular/pdns-recursor-trimmed@sha256:3dbf7e59936568abe8562e3b2ce16aa5ab83a48b3f862c9e50369bece35033a6",
			discovery:       registry.VEXViaOCIReferrers,
			wantSigDigest:   "sha256:f63edac7e5330e09ed741ee561138d12d8b050b8b58a75610664913862f107a3",
			wantVEXDigest:   "sha256:5fe226aa89197e5a72702a9e7f0cea0754783be0400adb19a71219296d679346",
			identityPattern: regexp.MustCompile(`^https://gitlab\.com/grepular/pdns-recursor-trimmed//\.gitlab-ci\.yml@refs/heads/main$`),
			wantIssuer:      "https://gitlab.com",
			skipIfImageGone: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Logf("discovery method: %s", tt.discovery)

			if tt.skipIfImageGone {
				ref, err := name.ParseReference(tt.image)
				if err != nil {
					t.Fatalf("invalid image reference: %v", err)
				}
				if _, err := remote.Head(ref); err != nil {
					var terr *transport.Error
					if errors.As(err, &terr) && terr.StatusCode == http.StatusNotFound {
						t.Skipf("pinned third-party image %s is no longer available (404); update the fixture", tt.image)
					}
					t.Fatalf("HEAD %s failed: %v", tt.image, err)
				}
			}

			info, err := registry.NewClient().InspectImage(tt.image)
			if err != nil {
				t.Fatalf("InspectImage(%s) failed: %v", tt.image, err)
			}

			var sig, vex *registry.Referrer
			for i, r := range info.Referrers {
				t.Logf("referrer %s type=%s artifactType=%s", r.Digest, r.Type, r.ArtifactType)
				switch r.Digest {
				case tt.wantSigDigest:
					sig = &info.Referrers[i]
				case tt.wantVEXDigest:
					vex = &info.Referrers[i]
				}
			}

			if sig == nil {
				t.Fatalf("signature %s not discovered via %s", tt.wantSigDigest, tt.discovery)
			}
			if sig.Type != "signature" {
				t.Errorf("signature %s classified as %q, want %q", tt.wantSigDigest, sig.Type, "signature")
			}
			if sig.SignatureInfo == nil {
				t.Errorf("signature %s has no signer identity", tt.wantSigDigest)
			} else {
				if !tt.identityPattern.MatchString(sig.SignatureInfo.Identity) {
					t.Errorf("identity %q does not match %s", sig.SignatureInfo.Identity, tt.identityPattern)
				}
				if sig.SignatureInfo.Issuer != tt.wantIssuer {
					t.Errorf("issuer = %q, want %q", sig.SignatureInfo.Issuer, tt.wantIssuer)
				}
			}

			if vex == nil {
				t.Errorf("VEX %s not discovered via %s", tt.wantVEXDigest, tt.discovery)
			} else if vex.Type != "vex" {
				t.Errorf("VEX %s classified as %q, want %q", tt.wantVEXDigest, vex.Type, "vex")
			}

			result := score.Compute(info.Referrers, info.Manifest, info.Config)
			sigCriterionFound := false
			for _, c := range result.Criteria {
				if c.Key == "signature" {
					sigCriterionFound = true
					if !c.Present {
						t.Errorf("Signature criterion not present (score %v)", result.Score)
					}
				}
			}
			if !sigCriterionFound {
				t.Error("Signature criterion missing from score result")
			}
		})
	}
}
