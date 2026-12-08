package registry

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"golang.org/x/sync/errgroup"
)

var (
	registryFetchDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "oci_registry_fetch_duration_seconds",
		Help:    "Time to fetch an image descriptor from a container registry.",
		Buckets: []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30},
	}, []string{"registry"})

	inspectDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "oci_inspect_duration_seconds",
		Help:    "Total time to inspect an image (fetch, processing, and referrers).",
		Buckets: []float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30},
	}, []string{"registry"})

	imageSizeBytes = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "oci_image_size_bytes",
		Help:    "Total image size in bytes (config + layers).",
		Buckets: []float64{1e6, 5e6, 10e6, 50e6, 100e6, 250e6, 500e6, 1e9, 2e9, 5e9},
	}, []string{"registry"})
)

// verbose controls whether verbose logging is enabled
var verbose bool

// defaultKeychain is the authentication keychain used for all registry operations.
// It defaults to authn.DefaultKeychain (reads ~/.docker/config.json) and can be
// extended with ConfigureDockerHubAuth to add Docker Hub credentials.
var defaultKeychain authn.Keychain = authn.DefaultKeychain

// SetVerbose enables or disables verbose logging
func SetVerbose(v bool) {
	verbose = v
}

// ConfigureDockerHubAuth adds Docker Hub authentication using a username and
// access token. This raises the rate limit from 100 pulls/6h (anonymous) to
// 200 pulls/6h (free) or unlimited (paid). The credentials are chained with
// the default keychain so other registries still work via ~/.docker/config.json.
func ConfigureDockerHubAuth(username, token string) {
	dockerHubAuth := authn.FromConfig(authn.AuthConfig{
		Username: username,
		Password: token,
	})
	defaultKeychain = authn.NewMultiKeychain(
		&staticKeychain{
			host: "index.docker.io",
			auth: dockerHubAuth,
		},
		authn.DefaultKeychain,
	)
	logVerbose("Docker Hub authentication configured for user %q", username)
}

// staticKeychain provides fixed credentials for a single registry host.
type staticKeychain struct {
	host string
	auth authn.Authenticator
}

func (k *staticKeychain) Resolve(res authn.Resource) (authn.Authenticator, error) {
	if res.RegistryStr() == k.host {
		return k.auth, nil
	}
	return authn.Anonymous, nil
}

// Keychain returns the configured authentication keychain for use by callers
// that interact with registries directly (outside of Client methods).
func Keychain() authn.Keychain {
	return defaultKeychain
}

// logVerbose prints a message only if verbose mode is enabled
func logVerbose(format string, args ...interface{}) {
	if verbose {
		log.Printf("[VERBOSE] [registry] "+format, args...)
	}
}

// ImageInfo represents the full OCI image structure
type ImageInfo struct {
	Repository   string       `json:"repository"`
	Tag          string       `json:"tag"`
	Digest       string       `json:"digest"`
	Created      string       `json:"created"`
	Architecture string       `json:"architecture"`
	OS           string       `json:"os"`
	ImageIndex   *ImageIndex  `json:"imageIndex,omitempty"`
	Manifest     *Manifest    `json:"manifest"`
	Config       *ImageConfig `json:"config"`
	Tags         []string     `json:"tags"`
	Referrers    []Referrer   `json:"referrers"`
	// PlatformDigest is the digest of the resolved platform manifest (may differ from Digest for multi-platform images)
	PlatformDigest string `json:"platformDigest,omitempty"`
}

type ImageIndex struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	Manifests     []IndexManifest   `json:"manifests"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

type IndexManifest struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	Platform     *Platform         `json:"platform,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Config       *ImageConfig      `json:"config,omitempty"`
}

type Platform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
}

type Manifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	Config        Descriptor        `json:"config"`
	Layers        []Descriptor      `json:"layers"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

type Descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Platform    *Platform         `json:"platform,omitempty"`
}

type ImageConfig struct {
	Created      string           `json:"created"`
	Author       string           `json:"author,omitempty"`
	Architecture string           `json:"architecture"`
	OS           string           `json:"os"`
	Config       *ContainerConfig `json:"config,omitempty"`
	RootFS       *RootFS          `json:"rootfs,omitempty"`
	History      []HistoryEntry   `json:"history,omitempty"`
}

type ContainerConfig struct {
	User         string              `json:"User,omitempty"`
	ExposedPorts map[string]struct{} `json:"ExposedPorts,omitempty"`
	Env          []string            `json:"Env,omitempty"`
	Entrypoint   []string            `json:"Entrypoint,omitempty"`
	Cmd          []string            `json:"Cmd,omitempty"`
	WorkingDir   string              `json:"WorkingDir,omitempty"`
	Labels       map[string]string   `json:"Labels,omitempty"`
}

type RootFS struct {
	Type    string   `json:"type"`
	DiffIDs []string `json:"diff_ids"`
}

type HistoryEntry struct {
	Created    string `json:"created"`
	CreatedBy  string `json:"created_by"`
	EmptyLayer bool   `json:"empty_layer,omitempty"`
	Comment    string `json:"comment,omitempty"`
}

type Referrer struct {
	Type          string            `json:"type"`
	MediaType     string            `json:"mediaType"`
	Digest        string            `json:"digest"`
	Size          int64             `json:"size"`
	ArtifactType  string            `json:"artifactType"`
	Annotations   map[string]string `json:"annotations,omitempty"`
	SignatureInfo *SignatureInfo     `json:"signatureInfo,omitempty"`
}

// SignatureInfo contains cosign signature verification details.
type SignatureInfo struct {
	Issuer   string `json:"issuer"`
	Identity string `json:"identity"`
}

// Client handles OCI registry operations
type Client struct {
	keychain authn.Keychain
}

// NewClient creates a new registry client
func NewClient() *Client {
	logVerbose("Creating new registry client")
	return &Client{
		keychain: defaultKeychain,
	}
}

// ResolveDigest resolves an image reference to its content digest.
// For digest references (image@sha256:...), returns the digest without any HTTP call.
// For tag references, makes a single HEAD request (falling back to GET if HEAD fails).
func ResolveDigest(imageRef string) (string, error) {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return "", fmt.Errorf("invalid image reference: %w", err)
	}
	// Digest references: no HTTP call needed
	if d, ok := ref.(name.Digest); ok {
		logVerbose("ResolveDigest: digest reference, no HTTP call needed: %s", d.DigestStr())
		return d.DigestStr(), nil
	}
	// Tag references: HEAD to resolve
	logVerbose("ResolveDigest: resolving tag %s via HEAD request", imageRef)
	desc, err := remote.Head(ref, remote.WithAuthFromKeychain(defaultKeychain))
	if err != nil {
		// Fallback: some registries don't support HEAD reliably
		logVerbose("ResolveDigest: HEAD failed (%v), falling back to GET", err)
		descFull, err2 := remote.Get(ref, remote.WithAuthFromKeychain(defaultKeychain))
		if err2 != nil {
			return "", fmt.Errorf("failed to resolve digest: %w", err)
		}
		logVerbose("ResolveDigest: resolved via GET to %s", descFull.Digest.String())
		return descFull.Digest.String(), nil
	}
	logVerbose("ResolveDigest: resolved via HEAD to %s", desc.Digest.String())
	return desc.Digest.String(), nil
}

// InspectImage fetches and parses image information from a registry
func (c *Client) InspectImage(imageRef string) (*ImageInfo, error) {
	inspectStart := time.Now()
	logVerbose("Parsing image reference: %s", imageRef)
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		logVerbose("Failed to parse reference: %v", err)
		return nil, fmt.Errorf("invalid image reference: %w", err)
	}
	reg := ref.Context().Registry.Name()
	logVerbose("Parsed reference - Registry: %s, Repository: %s", reg, ref.Context().RepositoryStr())

	logVerbose("Fetching image descriptor from registry...")
	fetchStart := time.Now()
	desc, err := remote.Get(ref, remote.WithAuthFromKeychain(c.keychain))
	registryFetchDuration.WithLabelValues(reg).Observe(time.Since(fetchStart).Seconds())
	if err != nil {
		logVerbose("Failed to fetch descriptor: %v", err)
		return nil, fmt.Errorf("failed to fetch image: %w", err)
	}
	logVerbose("Received descriptor - MediaType: %s, Digest: %s", desc.MediaType, desc.Digest.String())

	info := &ImageInfo{
		Repository: ref.Context().String(),
		Digest:     desc.Digest.String(),
		Tags:       []string{},
		Referrers:  []Referrer{},
	}

	if tag, ok := ref.(name.Tag); ok {
		info.Tag = tag.TagStr()
		info.Tags = append(info.Tags, tag.TagStr())
		logVerbose("Image tag: %s", tag.TagStr())
	}

	logVerbose("Processing manifest based on media type: %s", desc.MediaType)
	switch desc.MediaType {
	case "application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.index.v1+json":
		logVerbose("Detected multi-platform image index")
		if err := c.populateFromIndex(info, desc); err != nil {
			return nil, err
		}
	case "application/vnd.docker.distribution.manifest.v2+json",
		"application/vnd.oci.image.manifest.v1+json":
		logVerbose("Detected single-platform image manifest")
		if err := c.populateFromImage(info, desc); err != nil {
			return nil, err
		}
	default:
		logVerbose("Unknown media type: %s", desc.MediaType)
	}

	// Fetch referrers and attach them to the info struct
	c.PopulateReferrers(info)

	// Only show the tag that was requested, not all tags in the repository
	// (fetching all tags is expensive and usually not what users want)
	logVerbose("Using requested tag: %s", info.Tag)

	inspectDuration.WithLabelValues(reg).Observe(time.Since(inspectStart).Seconds())
	if info.Manifest != nil {
		var totalSize int64
		for _, layer := range info.Manifest.Layers {
			totalSize += layer.Size
		}
		totalSize += info.Manifest.Config.Size
		imageSizeBytes.WithLabelValues(reg).Observe(float64(totalSize))
	}

	logVerbose("Image inspection complete")
	return info, nil
}

// PopulateReferrers fetches all referrers (OCI 1.1 artifacts, cosign tags) for
// the image described by info and sets info.Referrers. It can be called
// independently of InspectImage to refresh referrers without re-fetching the
// manifest, config, and layers.
func (c *Client) PopulateReferrers(info *ImageInfo) {
	logVerbose("Fetching referrers (OCI 1.1 artifacts)...")

	ref, err := name.ParseReference(info.Repository + "@" + info.Digest)
	if err != nil {
		logVerbose("Failed to parse reference for referrers: %v", err)
		return
	}

	var (
		referrersMu     sync.Mutex
		referrers       []Referrer
		existingDigests = make(map[string]bool)
	)

	addReferrers := func(newReferrers []Referrer) {
		referrersMu.Lock()
		defer referrersMu.Unlock()
		for _, r := range newReferrers {
			if !existingDigests[r.Digest] {
				existingDigests[r.Digest] = true
				referrers = append(referrers, r)
			}
		}
	}

	addReferrer := func(r Referrer) {
		referrersMu.Lock()
		defer referrersMu.Unlock()
		if !existingDigests[r.Digest] {
			existingDigests[r.Digest] = true
			referrers = append(referrers, r)
		}
	}

	g, _ := errgroup.WithContext(context.Background())

	// Fetch referrers for the main digest (index for multi-platform images) in parallel
	g.Go(func() error {
		indexReferrers, _ := c.fetchReferrers(ref, info.Digest)
		logVerbose("Found %d referrers for index digest %s", len(indexReferrers), truncateDigest(info.Digest))
		addReferrers(indexReferrers)
		return nil
	})

	// Check all platform manifest digests for referrers in parallel
	// SBOMs and attestations are often attached to specific platform manifests
	if info.ImageIndex != nil {
		for _, m := range info.ImageIndex.Manifests {
			m := m // capture loop variable

			// Check if this manifest entry itself is an artifact (has artifactType but no platform)
			// This is local processing, no network call needed
			if m.ArtifactType != "" && m.Platform == nil {
				refType := classifyArtifactType(m.ArtifactType, m.Annotations)
				addReferrer(Referrer{
					Type:         refType,
					MediaType:    m.MediaType,
					Digest:       m.Digest,
					Size:         m.Size,
					ArtifactType: m.ArtifactType,
					Annotations:  m.Annotations,
				})
				logVerbose("  Found artifact in index: type=%s, artifactType=%s, digest=%s",
					refType, m.ArtifactType, truncateDigest(m.Digest))
			}

			// Check for Docker BuildKit attestation manifests (used by Kairos and other images)
			// These have annotation vnd.docker.reference.type: attestation-manifest
			if refType, ok := m.Annotations["vnd.docker.reference.type"]; ok && refType == "attestation-manifest" {
				// Get the platform digest this attestation is linked to
				platformDigest := m.Annotations["vnd.docker.reference.digest"]
				if platformDigest == "" {
					logVerbose("Attestation manifest %s missing vnd.docker.reference.digest annotation", truncateDigest(m.Digest))
				} else {
					logVerbose("Found BuildKit attestation manifest: %s (linked to platform %s)",
						truncateDigest(m.Digest), truncateDigest(platformDigest))
				}

				g.Go(func() error {
					attestationDigest := m.Digest           // capture attestation digest
					attestationAnnotations := m.Annotations // capture annotations

					referrersMu.Lock()
					alreadyAdded := existingDigests[attestationDigest]
					referrersMu.Unlock()

					if !alreadyAdded {
						// Fetch the attestation manifest to inspect its layers for SBOM info
						attestationReferrers, err := c.extractAttestationInfo(ref, attestationDigest, m.Size, attestationAnnotations)
						if err != nil {
							logVerbose("Failed to extract attestation info: %v", err)
							return nil // Non-fatal
						}
						for _, r := range attestationReferrers {
							// Ensure the platform reference digest annotation is preserved
							if r.Annotations == nil {
								r.Annotations = make(map[string]string)
							}
							// Explicitly set the reference digest if it's in the attestation annotations
							if refDigest, ok := attestationAnnotations["vnd.docker.reference.digest"]; ok {
								r.Annotations["vnd.docker.reference.digest"] = refDigest
							}
							addReferrer(r)
							logVerbose("  Found attestation referrer: type=%s, digest=%s, platform=%s",
								r.Type, truncateDigest(r.Digest), truncateDigest(r.Annotations["vnd.docker.reference.digest"]))
						}
					}
					return nil
				})
			}

			// Check referrers API for this manifest (only for actual platform manifests)
			if m.Digest != info.Digest && m.Digest != "" && m.Platform != nil {
				// Skip attestation manifests - they don't have referrers of their own
				if _, isAttestation := m.Annotations["vnd.docker.reference.type"]; isAttestation {
					continue
				}

				g.Go(func() error {
					platformDigest := m.Digest // capture platform digest
					logVerbose("Checking referrers for platform manifest: %s (%s/%s)",
						truncateDigest(platformDigest), m.Platform.OS, m.Platform.Architecture)

					platformReferrers, _ := c.fetchReferrers(ref, platformDigest)
					for _, r := range platformReferrers {
						// Ensure referrers have the platform digest annotation for proper filtering
						if r.Annotations == nil {
							r.Annotations = make(map[string]string)
						}
						// Set the reference digest annotation to link this referrer to the platform manifest
						r.Annotations["vnd.docker.reference.digest"] = platformDigest
						addReferrer(r)
						logVerbose("  Found new referrer: type=%s, digest=%s, linked to platform %s",
							r.Type, truncateDigest(r.Digest), truncateDigest(platformDigest))
					}
					return nil
				})
			}
		}
	}

	// Wait for all referrer fetches to complete
	if err := g.Wait(); err != nil {
		logVerbose("Error fetching referrers: %v", err)
		// Continue anyway, some referrers may have been fetched successfully
	}

	// Discover cosign-tagged artifacts (.sig and .att tags)
	cosignDigests := []string{info.Digest}
	if info.ImageIndex != nil {
		for _, m := range info.ImageIndex.Manifests {
			// Only check real platform manifests, not attestation manifests (unknown/unknown)
			if m.Platform != nil && m.Annotations["vnd.docker.reference.type"] == "" {
				cosignDigests = append(cosignDigests, m.Digest)
			}
		}
	}
	for _, d := range cosignDigests {
		cosignRefs, err := c.fetchCosignTagArtifacts(ref, d)
		if err != nil {
			logVerbose("Error fetching cosign tag artifacts for %s: %v", truncateDigest(d), err)
			continue
		}
		for _, r := range cosignRefs {
			addReferrer(r)
		}
	}

	// Enrich signature referrers with certificate info
	for i := range referrers {
		if referrers[i].Type == "signature" {
			sigInfo, err := c.extractSignatureInfo(ref, referrers[i].Digest)
			if err != nil {
				logVerbose("Failed to extract signature info for %s: %v", truncateDigest(referrers[i].Digest), err)
				continue
			}
			referrers[i].SignatureInfo = sigInfo
		}
	}

	info.Referrers = referrers
	logVerbose("Total referrers found: %d", len(referrers))
}

// MatchingTagsResult holds tags that share the same digest as the queried image.
type MatchingTagsResult struct {
	Repository string   `json:"repository"`
	Digest     string   `json:"digest"`
	Tags       []string `json:"tags"`
	Note       string   `json:"note,omitempty"`
}

func registryHost(ref name.Reference) string {
	return ref.Context().Registry.Name()
}

func isDockerHub(host string) bool {
	return host == "index.docker.io" || host == "registry-1.docker.io"
}

func isGCR(host string) bool {
	return host == "gcr.io" || strings.HasSuffix(host, ".gcr.io") ||
		strings.HasSuffix(host, "-docker.pkg.dev")
}

// GetMatchingTags returns all tags in the repository that point to the same
// digest as the given image reference. It uses registry-specific APIs where
// available and returns an explanatory note for unsupported registries.
//
// Example usage:
//   Docker Hub:  GetMatchingTags("alpine:latest")          → ["latest","3.23.3","3.23","3"]
//   GCR:         GetMatchingTags("gcr.io/google-containers/pause:3.2") → ["3.2","deprecated-public-image-..."]
//   GHCR:        GetMatchingTags("ghcr.io/owner/repo:v1")  → [] + note (unsupported)
func (c *Client) GetMatchingTags(imageRef string) (*MatchingTagsResult, error) {
	logVerbose("GetMatchingTags: parsing reference %s", imageRef)
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return nil, fmt.Errorf("invalid image reference: %w", err)
	}

	desc, err := remote.Get(ref, remote.WithAuthFromKeychain(c.keychain))
	if err != nil {
		return nil, fmt.Errorf("failed to fetch image: %w", err)
	}

	digest := desc.Digest.String()
	host := registryHost(ref)
	logVerbose("GetMatchingTags: resolved digest %s on host %s", truncateDigest(digest), host)

	result := &MatchingTagsResult{
		Repository: ref.Context().String(),
		Digest:     digest,
		Tags:       []string{},
	}

	switch {
	case isDockerHub(host):
		tags, err := c.getMatchingTagsDockerHub(ref, digest)
		if err != nil {
			return nil, fmt.Errorf("Docker Hub tag lookup failed: %w", err)
		}
		result.Tags = tags
	case isGCR(host):
		tags, err := c.getMatchingTagsGCR(ref, digest)
		if err != nil {
			return nil, fmt.Errorf("GCR tag lookup failed: %w", err)
		}
		result.Tags = tags
	default:
		result.Note = fmt.Sprintf(
			"Registry %q does not support efficient digest-to-tag lookup. "+
				"Only Docker Hub and GCR/Artifact Registry are supported.",
			host,
		)
		logVerbose("GetMatchingTags: unsupported registry %s", host)
	}

	return result, nil
}

// Docker Hub tag list API response types.
type dockerHubTagsResponse struct {
	Next    string         `json:"next"`
	Results []dockerHubTag `json:"results"`
}

type dockerHubTag struct {
	Name   string               `json:"name"`
	Digest string               `json:"digest"`
	Images []dockerHubTagImage  `json:"images"`
}

type dockerHubTagImage struct {
	Digest string `json:"digest"`
}

func (c *Client) getMatchingTagsDockerHub(ref name.Reference, targetDigest string) ([]string, error) {
	// Resolve namespace/repo — go-containerregistry returns "library/alpine" for official images.
	repoPath := ref.Context().RepositoryStr()
	logVerbose("getMatchingTagsDockerHub: repo=%s, target=%s", repoPath, truncateDigest(targetDigest))

	var tags []string
	url := fmt.Sprintf("https://hub.docker.com/v2/repositories/%s/tags?page_size=100", repoPath)

	for url != "" {
		logVerbose("getMatchingTagsDockerHub: fetching %s", url)
		resp, err := http.Get(url) //nolint:gosec // URL is constructed from trusted registry path
		if err != nil {
			return nil, fmt.Errorf("request failed: %w", err)
		}

		var page dockerHubTagsResponse
		decErr := json.NewDecoder(resp.Body).Decode(&page)
		resp.Body.Close()
		if decErr != nil {
			return nil, fmt.Errorf("failed to decode response: %w", decErr)
		}

		for _, t := range page.Results {
			if t.Digest == targetDigest {
				tags = append(tags, t.Name)
				continue
			}
			for _, img := range t.Images {
				if img.Digest == targetDigest {
					tags = append(tags, t.Name)
					break
				}
			}
		}

		url = page.Next
	}

	logVerbose("getMatchingTagsDockerHub: found %d matching tags", len(tags))
	return tags, nil
}

// GCR extended tags/list response types.
type gcrTagsResponse struct {
	Tags     []string                    `json:"tags"`
	Manifest map[string]gcrManifestEntry `json:"manifest"`
}

type gcrManifestEntry struct {
	Tag []string `json:"tag"`
}

func (c *Client) getMatchingTagsGCR(ref name.Reference, targetDigest string) ([]string, error) {
	repo := ref.Context()
	logVerbose("getMatchingTagsGCR: repo=%s, target=%s", repo.String(), truncateDigest(targetDigest))

	authr, err := c.keychain.Resolve(repo)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve auth: %w", err)
	}

	scopes := []string{repo.Scope(transport.PullScope)}
	tr, err := transport.New(repo.Registry, authr, http.DefaultTransport, scopes)
	if err != nil {
		return nil, fmt.Errorf("failed to create transport: %w", err)
	}

	tagsURL := fmt.Sprintf("%s://%s/v2/%s/tags/list",
		repo.Registry.Scheme(), repo.Registry.Name(), repo.RepositoryStr())
	logVerbose("getMatchingTagsGCR: fetching %s", tagsURL)

	req, err := http.NewRequest("GET", tagsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	var gcrResp gcrTagsResponse
	if err := json.NewDecoder(resp.Body).Decode(&gcrResp); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	entry, ok := gcrResp.Manifest[targetDigest]
	if !ok {
		logVerbose("getMatchingTagsGCR: digest not found in manifest map")
		return []string{}, nil
	}

	logVerbose("getMatchingTagsGCR: found %d matching tags", len(entry.Tag))
	return entry.Tag, nil
}

func (c *Client) populateFromIndex(info *ImageInfo, desc *remote.Descriptor) error {
	logVerbose("Parsing image index...")
	idx, err := desc.ImageIndex()
	if err != nil {
		logVerbose("Failed to get image index: %v", err)
		return fmt.Errorf("failed to get image index: %w", err)
	}

	indexManifest, err := idx.IndexManifest()
	if err != nil {
		logVerbose("Failed to get index manifest: %v", err)
		return fmt.Errorf("failed to get index manifest: %w", err)
	}
	logVerbose("Image index contains %d platform manifests", len(indexManifest.Manifests))

	info.ImageIndex = &ImageIndex{
		SchemaVersion: int(indexManifest.SchemaVersion),
		MediaType:     string(indexManifest.MediaType),
		Manifests:     make([]IndexManifest, 0, len(indexManifest.Manifests)),
		Annotations:   indexManifest.Annotations,
	}

	for i, m := range indexManifest.Manifests {
		im := IndexManifest{
			MediaType:    string(m.MediaType),
			Digest:       m.Digest.String(),
			Size:         m.Size,
			Annotations:  m.Annotations,
			ArtifactType: string(m.ArtifactType),
		}
		if m.Platform != nil {
			im.Platform = &Platform{
				Architecture: m.Platform.Architecture,
				OS:           m.Platform.OS,
				Variant:      m.Platform.Variant,
			}
			logVerbose("  Platform %d: %s/%s%s (digest: %s)",
				i, m.Platform.OS, m.Platform.Architecture,
				func() string {
					if m.Platform.Variant != "" {
						return "/" + m.Platform.Variant
					}
					return ""
				}(),
				truncateDigest(m.Digest.String()))
		} else if m.ArtifactType != "" {
			// This is an artifact manifest (e.g., SBOM, attestation) embedded in the index
			logVerbose("  Artifact %d: artifactType=%s (digest: %s)", i, m.ArtifactType, truncateDigest(m.Digest.String()))
		} else {
			logVerbose("  Manifest %d: unknown platform (digest: %s)", i, truncateDigest(m.Digest.String()))
		}
		info.ImageIndex.Manifests = append(info.ImageIndex.Manifests, im)
	}

	// Fetch config for all valid platforms in parallel (excluding unknown/unknown attestation manifests)
	var (
		firstValidPlatformIdx = -1
		firstValidPlatformMu  sync.Mutex
	)

	// Collect valid platform indices first
	type platformTask struct {
		index    int
		manifest v1.Descriptor
	}
	var validPlatforms []platformTask
	for i, m := range indexManifest.Manifests {
		// Skip manifests without platform info (artifacts) or with unknown/unknown platform (attestations)
		if m.Platform == nil {
			logVerbose("Skipping manifest %d: no platform info (artifact)", i)
			continue
		}
		if m.Platform.OS == "unknown" && m.Platform.Architecture == "unknown" {
			logVerbose("Skipping manifest %d: unknown/unknown platform (attestation)", i)
			continue
		}
		validPlatforms = append(validPlatforms, platformTask{index: i, manifest: m})
	}

	// Fetch configs in parallel
	g, _ := errgroup.WithContext(context.Background())
	for _, task := range validPlatforms {
		task := task // capture loop variable
		g.Go(func() error {
			i := task.index
			m := task.manifest

			logVerbose("Fetching config for platform %d: %s/%s%s (digest: %s)",
				i, m.Platform.OS, m.Platform.Architecture,
				func() string {
					if m.Platform.Variant != "" {
						return "/" + m.Platform.Variant
					}
					return ""
				}(),
				truncateDigest(m.Digest.String()))

			img, err := idx.Image(m.Digest)
			if err != nil {
				logVerbose("Failed to get image for platform %d: %v", i, err)
				return nil // Non-fatal, continue with other platforms
			}

			configFile, err := img.ConfigFile()
			if err != nil {
				logVerbose("Failed to get config file for platform %d: %v", i, err)
				return nil // Non-fatal, continue with other platforms
			}

			// Build the config for this platform
			platformConfig := &ImageConfig{
				Created:      configFile.Created.Time.Format("2006-01-02T15:04:05Z"),
				Author:       configFile.Author,
				Architecture: configFile.Architecture,
				OS:           configFile.OS,
				Config: &ContainerConfig{
					User:         configFile.Config.User,
					ExposedPorts: configFile.Config.ExposedPorts,
					Env:          configFile.Config.Env,
					Entrypoint:   configFile.Config.Entrypoint,
					Cmd:          configFile.Config.Cmd,
					WorkingDir:   configFile.Config.WorkingDir,
					Labels:       configFile.Config.Labels,
				},
				RootFS: &RootFS{
					Type:    configFile.RootFS.Type,
					DiffIDs: make([]string, 0, len(configFile.RootFS.DiffIDs)),
				},
				History: make([]HistoryEntry, 0, len(configFile.History)),
			}

			for _, diffID := range configFile.RootFS.DiffIDs {
				platformConfig.RootFS.DiffIDs = append(platformConfig.RootFS.DiffIDs, diffID.String())
			}

			for _, h := range configFile.History {
				platformConfig.History = append(platformConfig.History, HistoryEntry{
					Created:    h.Created.Time.Format("2006-01-02T15:04:05Z"),
					CreatedBy:  h.CreatedBy,
					EmptyLayer: h.EmptyLayer,
					Comment:    h.Comment,
				})
			}

			// Store the config in the IndexManifest (thread-safe since each goroutine writes to different index)
			info.ImageIndex.Manifests[i].Config = platformConfig
			logVerbose("Stored config for platform %s/%s: %d history entries",
				configFile.OS, configFile.Architecture, len(configFile.History))

			// Track the first valid platform for default display (thread-safe)
			firstValidPlatformMu.Lock()
			if firstValidPlatformIdx == -1 {
				firstValidPlatformIdx = i
			}
			firstValidPlatformMu.Unlock()

			return nil
		})
	}

	// Wait for all config fetches to complete
	if err := g.Wait(); err != nil {
		logVerbose("Error fetching platform configs: %v", err)
		// Continue anyway, some configs may have been fetched successfully
	}

	// Use the first valid platform's details for the top-level ImageInfo fields
	if firstValidPlatformIdx >= 0 {
		firstManifest := indexManifest.Manifests[firstValidPlatformIdx]
		logVerbose("Using first valid platform manifest for default display: %s", truncateDigest(firstManifest.Digest.String()))

		// Store the platform digest for referrer lookup
		info.PlatformDigest = firstManifest.Digest.String()

		img, err := idx.Image(firstManifest.Digest)
		if err != nil {
			logVerbose("Failed to get image for first valid platform: %v", err)
			return nil // Non-fatal
		}

		manifest, err := img.Manifest()
		if err != nil {
			logVerbose("Failed to get manifest: %v", err)
			return nil
		}
		logVerbose("Manifest has %d layers", len(manifest.Layers))

		info.Manifest = &Manifest{
			SchemaVersion: int(manifest.SchemaVersion),
			MediaType:     string(manifest.MediaType),
			Config: Descriptor{
				MediaType: string(manifest.Config.MediaType),
				Digest:    manifest.Config.Digest.String(),
				Size:      manifest.Config.Size,
			},
			Layers:      make([]Descriptor, 0, len(manifest.Layers)),
			Annotations: manifest.Annotations,
		}

		for layerIdx, layer := range manifest.Layers {
			logVerbose("  Layer %d: %s (%d bytes)", layerIdx, truncateDigest(layer.Digest.String()), layer.Size)
			info.Manifest.Layers = append(info.Manifest.Layers, Descriptor{
				MediaType:   string(layer.MediaType),
				Digest:      layer.Digest.String(),
				Size:        layer.Size,
				Annotations: layer.Annotations,
			})
		}

		// Use the stored config for the first valid platform
		if info.ImageIndex.Manifests[firstValidPlatformIdx].Config != nil {
			info.Config = info.ImageIndex.Manifests[firstValidPlatformIdx].Config
			info.Created = info.Config.Created
			info.Architecture = info.Config.Architecture
			info.OS = info.Config.OS
			logVerbose("Image config - OS: %s, Arch: %s, Created: %s", info.OS, info.Architecture, info.Created)
		}
	}

	return nil
}

func (c *Client) populateFromImage(info *ImageInfo, desc *remote.Descriptor) error {
	logVerbose("Parsing single-platform image...")
	img, err := desc.Image()
	if err != nil {
		logVerbose("Failed to get image: %v", err)
		return fmt.Errorf("failed to get image: %w", err)
	}

	manifest, err := img.Manifest()
	if err != nil {
		logVerbose("Failed to get manifest: %v", err)
		return fmt.Errorf("failed to get manifest: %w", err)
	}
	logVerbose("Manifest has %d layers", len(manifest.Layers))

	info.Manifest = &Manifest{
		SchemaVersion: int(manifest.SchemaVersion),
		MediaType:     string(manifest.MediaType),
		Config: Descriptor{
			MediaType: string(manifest.Config.MediaType),
			Digest:    manifest.Config.Digest.String(),
			Size:      manifest.Config.Size,
		},
		Layers:      make([]Descriptor, 0, len(manifest.Layers)),
		Annotations: manifest.Annotations,
	}

	for i, layer := range manifest.Layers {
		logVerbose("  Layer %d: %s (%d bytes)", i, truncateDigest(layer.Digest.String()), layer.Size)
		info.Manifest.Layers = append(info.Manifest.Layers, Descriptor{
			MediaType:   string(layer.MediaType),
			Digest:      layer.Digest.String(),
			Size:        layer.Size,
			Annotations: layer.Annotations,
		})
	}

	logVerbose("Fetching image configuration...")
	configFile, err := img.ConfigFile()
	if err != nil {
		logVerbose("Failed to get config file: %v", err)
		return fmt.Errorf("failed to get config: %w", err)
	}

	info.Created = configFile.Created.Time.Format("2006-01-02T15:04:05Z")
	info.Architecture = configFile.Architecture
	info.OS = configFile.OS
	logVerbose("Image config - OS: %s, Arch: %s, Created: %s", configFile.OS, configFile.Architecture, info.Created)

	info.Config = &ImageConfig{
		Created:      configFile.Created.Time.Format("2006-01-02T15:04:05Z"),
		Author:       configFile.Author,
		Architecture: configFile.Architecture,
		OS:           configFile.OS,
		Config: &ContainerConfig{
			User:         configFile.Config.User,
			ExposedPorts: configFile.Config.ExposedPorts,
			Env:          configFile.Config.Env,
			Entrypoint:   configFile.Config.Entrypoint,
			Cmd:          configFile.Config.Cmd,
			WorkingDir:   configFile.Config.WorkingDir,
			Labels:       configFile.Config.Labels,
		},
		RootFS: &RootFS{
			Type:    configFile.RootFS.Type,
			DiffIDs: make([]string, 0, len(configFile.RootFS.DiffIDs)),
		},
		History: make([]HistoryEntry, 0, len(configFile.History)),
	}

	for _, diffID := range configFile.RootFS.DiffIDs {
		info.Config.RootFS.DiffIDs = append(info.Config.RootFS.DiffIDs, diffID.String())
	}

	logVerbose("Build history has %d entries", len(configFile.History))
	for _, h := range configFile.History {
		info.Config.History = append(info.Config.History, HistoryEntry{
			Created:    h.Created.Time.Format("2006-01-02T15:04:05Z"),
			CreatedBy:  h.CreatedBy,
			EmptyLayer: h.EmptyLayer,
			Comment:    h.Comment,
		})
	}

	return nil
}

func (c *Client) fetchReferrers(ref name.Reference, digest string) ([]Referrer, error) {
	var referrers []Referrer

	d, err := name.NewDigest(fmt.Sprintf("%s@%s", ref.Context().String(), digest))
	if err != nil {
		logVerbose("Invalid digest for referrers lookup: %s: %v", digest, err)
		return referrers, nil
	}

	// remote.Referrers handles both the OCI 1.1 Referrers API and the tag-schema fallback
	logVerbose("Fetching referrers for %s", truncateDigest(digest))
	idx, err := remote.Referrers(d, remote.WithAuthFromKeychain(c.keychain))
	if err != nil {
		logVerbose("Failed to fetch referrers for %s: %v", truncateDigest(digest), err)
		return referrers, nil
	}

	indexManifest, err := idx.IndexManifest()
	if err != nil {
		logVerbose("Failed to get referrers index manifest: %v", err)
		return referrers, nil
	}
	logVerbose("Found %d referrers for %s", len(indexManifest.Manifests), truncateDigest(digest))

	for i, m := range indexManifest.Manifests {
		refType := classifyArtifactType(string(m.ArtifactType), m.Annotations)
		logVerbose("  Referrer %d: type=%s, artifactType=%s, digest=%s, size=%d",
			i, refType, m.ArtifactType, truncateDigest(m.Digest.String()), m.Size)

		referrers = append(referrers, Referrer{
			Type:         refType,
			MediaType:    string(m.MediaType),
			Digest:       m.Digest.String(),
			Size:         m.Size,
			ArtifactType: string(m.ArtifactType),
			Annotations:  m.Annotations,
		})
	}

	return referrers, nil
}

// fetchCosignTagArtifacts discovers cosign-style tagged artifacts (.sig and .att suffixes).
// Cosign uses a tag naming convention: sha256-<hex>.sig for signatures, sha256-<hex>.att for attestations.
func (c *Client) fetchCosignTagArtifacts(ref name.Reference, digest string) ([]Referrer, error) {
	var allReferrers []Referrer
	repo := ref.Context()

	digestParts := strings.Split(digest, ":")
	if len(digestParts) != 2 {
		return nil, nil
	}

	// Check for cosign signature tag (.sig)
	sigTag := fmt.Sprintf("sha256-%s.sig", digestParts[1])
	logVerbose("Checking for cosign signature tag: %s:%s", repo.String(), sigTag)

	sigTagRef, err := name.NewTag(fmt.Sprintf("%s:%s", repo.String(), sigTag))
	if err == nil {
		sigDesc, err := remote.Get(sigTagRef, remote.WithAuthFromKeychain(c.keychain))
		if err == nil {
			logVerbose("Found cosign signature manifest at tag %s", sigTag)
			allReferrers = append(allReferrers, Referrer{
				Type:         "signature",
				MediaType:    string(sigDesc.MediaType),
				Digest:       sigDesc.Digest.String(),
				Size:         sigDesc.Size,
				ArtifactType: "application/vnd.dev.cosign.simplesigning.v1+json",
				Annotations: map[string]string{
					"vnd.docker.reference.digest": digest,
				},
			})
		} else {
			logVerbose("No cosign signature tag found (this is normal)")
		}
	}

	// Check for cosign attestation tag (.att)
	attTag := fmt.Sprintf("sha256-%s.att", digestParts[1])
	logVerbose("Checking for cosign attestation tag: %s:%s", repo.String(), attTag)

	attTagRef, err := name.NewTag(fmt.Sprintf("%s:%s", repo.String(), attTag))
	if err == nil {
		attDesc, err := remote.Get(attTagRef, remote.WithAuthFromKeychain(c.keychain))
		if err == nil {
			logVerbose("Found cosign attestation manifest at tag %s", attTag)
			// Extract individual attestation layers (may contain VEX, provenance, etc.)
			attReferrers, err := c.extractAttestationInfo(ref, attDesc.Digest.String(), attDesc.Size, map[string]string{
				"vnd.docker.reference.digest": digest,
			})
			if err != nil {
				logVerbose("Failed to extract cosign attestation info: %v", err)
			} else {
				allReferrers = append(allReferrers, attReferrers...)
			}
		} else {
			logVerbose("No cosign attestation tag found (this is normal)")
		}
	}

	return allReferrers, nil
}

// InTotoAttestation represents an in-toto attestation envelope, covering both
// standard in-toto statements and DSSE envelopes.
type InTotoAttestation struct {
	Type          string          `json:"_type"`
	Subject       json.RawMessage `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
	// DSSE envelope fields
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
}

// findLayerByPredicate returns the first layer descriptor whose predicate type matches any keyword.
func findLayerByPredicate(layers []v1.Descriptor, keywords ...string) *v1.Descriptor {
	for i, layer := range layers {
		if containsAny(getPredicateType(layer.Annotations), keywords...) {
			return &layers[i]
		}
	}
	return nil
}

// FetchSBOMContent retrieves the actual SBOM content from an attestation manifest
func (c *Client) FetchSBOMContent(repository string, digest string) ([]byte, string, error) {
	logVerbose("Fetching SBOM content from %s@%s", repository, digest)

	// Create reference to the attestation manifest
	manifestRef, err := name.NewDigest(fmt.Sprintf("%s@%s", repository, digest))
	if err != nil {
		return nil, "", fmt.Errorf("invalid manifest reference: %w", err)
	}

	// Fetch the attestation manifest
	desc, err := remote.Get(manifestRef, remote.WithAuthFromKeychain(c.keychain))
	if err != nil {
		return nil, "", fmt.Errorf("failed to fetch attestation manifest: %w", err)
	}

	img, err := desc.Image()
	if err != nil {
		return nil, "", fmt.Errorf("failed to parse attestation: %w", err)
	}

	manifest, err := img.Manifest()
	if err != nil {
		return nil, "", fmt.Errorf("failed to get manifest: %w", err)
	}

	logVerbose("Searching for SBOM layer in %d layers", len(manifest.Layers))

	layer := findLayerByPredicate(manifest.Layers, "spdx", "cyclonedx", "sbom", "syft")
	if layer == nil {
		return nil, "", fmt.Errorf("no SBOM layer found in attestation manifest")
	}

	logVerbose("Found SBOM layer: %s (predicate: %s)", truncateDigest(layer.Digest.String()), getPredicateType(layer.Annotations))

	// Fetch the layer blob using the image we already have
	blob, err := img.LayerByDigest(layer.Digest)
	if err != nil {
		return nil, "", fmt.Errorf("failed to fetch layer: %w", err)
	}

	reader, err := blob.Compressed()
	if err != nil {
		return nil, "", fmt.Errorf("failed to read layer: %w", err)
	}
	defer reader.Close()

	attestationData, err := io.ReadAll(reader)
	if err != nil {
		return nil, "", fmt.Errorf("failed to read attestation data: %w", err)
	}

	logVerbose("Read %d bytes from SBOM layer", len(attestationData))

	// Try to parse as in-toto attestation and extract the predicate
	var attestation InTotoAttestation
	if err := json.Unmarshal(attestationData, &attestation); err == nil && len(attestation.Predicate) > 0 {
		logVerbose("Extracted SBOM predicate from in-toto attestation")
		var prettyJSON bytes.Buffer
		if err := json.Indent(&prettyJSON, attestation.Predicate, "", "  "); err == nil {
			return prettyJSON.Bytes(), "application/json", nil
		}
		return attestation.Predicate, "application/json", nil
	}

	// Return raw data if not in-toto format
	return attestationData, "application/json", nil
}

// VEXDocument represents a parsed OpenVEX document.
// See https://github.com/openvex/spec for the full specification.
type VEXDocument struct {
	Context     string         `json:"@context"`
	ID          string         `json:"@id"`
	Author      string         `json:"author"`
	Role        string         `json:"role,omitempty"`
	Timestamp   string         `json:"timestamp"`
	LastUpdated string         `json:"last_updated,omitempty"`
	Version     int            `json:"version,omitempty"`
	Tooling     string         `json:"tooling,omitempty"`
	Statements  []VEXStatement `json:"statements"`
}

// VEXStatement represents a single VEX statement.
type VEXStatement struct {
	ID                       string           `json:"@id,omitempty"`
	Version                  int              `json:"version,omitempty"`
	Vulnerability            VEXVulnerability `json:"vulnerability"`
	Timestamp                string           `json:"timestamp,omitempty"`
	LastUpdated              string           `json:"last_updated,omitempty"`
	Products                 []VEXProduct     `json:"products,omitempty"`
	Status                   string           `json:"status"`
	Supplier                 string           `json:"supplier,omitempty"`
	StatusNotes              string           `json:"status_notes,omitempty"`
	Justification            string           `json:"justification,omitempty"`
	ImpactStatement          string           `json:"impact_statement,omitempty"`
	ActionStatement          string           `json:"action_statement,omitempty"`
	ActionStatementTimestamp string           `json:"action_statement_timestamp,omitempty"`
}

// VEXVulnerability identifies the vulnerability in a VEX statement.
type VEXVulnerability struct {
	ID          string   `json:"@id,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
}

// VEXProduct identifies a product (component) in a VEX statement.
type VEXProduct struct {
	ID          string          `json:"@id,omitempty"`
	Identifiers *VEXIdentifiers `json:"identifiers,omitempty"`
	Hashes      map[string]string `json:"hashes,omitempty"`
}

// VEXIdentifiers contains software identifiers for a VEX product.
type VEXIdentifiers struct {
	PURL  string `json:"purl,omitempty"`
	CPE22 string `json:"cpe22,omitempty"`
	CPE23 string `json:"cpe23,omitempty"`
}

// FetchVEXContent retrieves and parses VEX content from an attestation manifest.
func (c *Client) FetchVEXContent(repository string, digest string) (*VEXDocument, error) {
	logVerbose("Fetching VEX content from %s@%s", repository, digest)

	ref, err := name.NewDigest(fmt.Sprintf("%s@%s", repository, digest))
	if err != nil {
		return nil, fmt.Errorf("invalid reference: %w", err)
	}

	// First, try fetching as a manifest (the digest might point to an attestation manifest)
	desc, err := remote.Get(ref, remote.WithAuthFromKeychain(c.keychain))
	if err == nil {
		img, imgErr := desc.Image()
		if imgErr == nil {
			manifest, manErr := img.Manifest()
			if manErr == nil {
				logVerbose("Searching for VEX layer in %d layers", len(manifest.Layers))
				if layer := findLayerByPredicate(manifest.Layers, "vex", "openvex"); layer != nil {
					logVerbose("Found VEX layer: %s (predicate: %s)", truncateDigest(layer.Digest.String()), getPredicateType(layer.Annotations))
					return c.fetchAndParseVEXBlob(ref.Context(), layer.Digest.String())
				}
			}
		}
	}

	// If manifest fetch failed or no VEX layer found, try as a blob directly.
	// This handles the case where the digest is a layer blob (from extractAttestationInfo).
	logVerbose("Trying to fetch VEX as blob at %s", truncateDigest(digest))
	return c.fetchAndParseVEXBlob(ref.Context(), digest)
}

// fetchAndParseVEXBlob fetches a blob by digest and parses it as a VEX document,
// handling both raw VEX JSON and in-toto/DSSE wrapped attestations.
func (c *Client) fetchAndParseVEXBlob(repo name.Repository, digest string) (*VEXDocument, error) {
	blobRef, err := name.NewDigest(fmt.Sprintf("%s@%s", repo.String(), digest))
	if err != nil {
		return nil, fmt.Errorf("invalid blob reference: %w", err)
	}

	blob, err := remote.Layer(blobRef, remote.WithAuthFromKeychain(c.keychain))
	if err != nil {
		return nil, fmt.Errorf("failed to fetch VEX blob: %w", err)
	}

	reader, err := blob.Compressed()
	if err != nil {
		return nil, fmt.Errorf("failed to read VEX blob: %w", err)
	}
	defer reader.Close()

	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("failed to read VEX data: %w", err)
	}

	logVerbose("Read %d bytes from VEX blob", len(data))

	// Try to parse as in-toto/DSSE attestation and extract the predicate
	var attestation InTotoAttestation
	var vexData []byte
	if err := json.Unmarshal(data, &attestation); err == nil {
		if len(attestation.Predicate) > 0 {
			// Standard in-toto format with direct predicate
			logVerbose("Extracted VEX from in-toto attestation predicate")
			vexData = attestation.Predicate
		} else if attestation.Payload != "" {
			// DSSE envelope — payload is base64-encoded in-toto statement
			logVerbose("Detected DSSE envelope, decoding payload")
			decoded, decErr := base64.StdEncoding.DecodeString(attestation.Payload)
			if decErr != nil {
				return nil, fmt.Errorf("failed to decode DSSE payload: %w", decErr)
			}
			// Parse the inner in-toto statement
			var inner struct {
				Predicate json.RawMessage `json:"predicate"`
			}
			if err := json.Unmarshal(decoded, &inner); err == nil && len(inner.Predicate) > 0 {
				vexData = inner.Predicate
			} else {
				vexData = decoded
			}
		} else {
			// Try raw data as VEX document
			vexData = data
		}
	} else {
		vexData = data
	}

	var vexDoc VEXDocument
	if err := json.Unmarshal(vexData, &vexDoc); err != nil {
		return nil, fmt.Errorf("failed to parse VEX document: %w", err)
	}

	logVerbose("Parsed VEX document: %d statements", len(vexDoc.Statements))
	return &vexDoc, nil
}

// extractAttestationInfo fetches a Docker BuildKit attestation manifest and extracts SBOM/attestation info
func (c *Client) extractAttestationInfo(ref name.Reference, digest string, size int64, indexAnnotations map[string]string) ([]Referrer, error) {
	var referrers []Referrer

	// Create a reference to the attestation manifest
	repo := ref.Context()
	manifestRef, err := name.NewDigest(fmt.Sprintf("%s@%s", repo.String(), digest))
	if err != nil {
		return nil, fmt.Errorf("invalid manifest digest: %w", err)
	}

	logVerbose("Fetching attestation manifest: %s", truncateDigest(digest))

	// Fetch the manifest
	desc, err := remote.Get(manifestRef, remote.WithAuthFromKeychain(c.keychain))
	if err != nil {
		return nil, fmt.Errorf("failed to fetch attestation manifest: %w", err)
	}

	// Parse the manifest to get its layers
	img, err := desc.Image()
	if err != nil {
		return nil, fmt.Errorf("failed to parse attestation as image: %w", err)
	}

	manifest, err := img.Manifest()
	if err != nil {
		return nil, fmt.Errorf("failed to get attestation manifest: %w", err)
	}

	logVerbose("Attestation manifest has %d layers", len(manifest.Layers))

	referrers = buildReferrersFromAttestationLayers(manifest, digest, size, indexAnnotations)

	return referrers, nil
}

// buildReferrersFromAttestationLayers processes layers from a BuildKit attestation manifest
// and creates Referrer entries for SBOM and provenance layers.
// The attestationDigest must be the digest of the attestation manifest itself (not a layer digest),
// because FetchSBOMContent needs to fetch the manifest by digest to find SBOM layers within it.
func buildReferrersFromAttestationLayers(manifest *v1.Manifest, attestationDigest string, manifestSize int64, indexAnnotations map[string]string) []Referrer {
	var referrers []Referrer

	for _, layer := range manifest.Layers {
		predicateType := getPredicateType(layer.Annotations)
		if predicateType != "" {
			logVerbose("  Layer %s has predicate-type: %s", truncateDigest(layer.Digest.String()), predicateType)
		}

		// Check for SBOM predicate types
		if containsAny(predicateType, "spdx", "cyclonedx", "sbom", "syft") {
			annotations := make(map[string]string)
			for k, v := range indexAnnotations {
				annotations[k] = v
			}
			annotations["in-toto.io/predicate-type"] = predicateType

			// Use the attestation manifest digest (not the layer digest) so that
			// FetchSBOMContent can fetch the manifest and find the SBOM layer within it.
			// Using the layer digest would cause MANIFEST_UNKNOWN errors because
			// layer blobs are not manifests.
			referrers = append(referrers, Referrer{
				Type:         "sbom",
				MediaType:    string(layer.MediaType),
				Digest:       attestationDigest,
				Size:         layer.Size,
				ArtifactType: predicateType,
				Annotations:  annotations,
			})
			logVerbose("  Found SBOM layer: predicate=%s, digest=%s, size=%d", predicateType, truncateDigest(attestationDigest), layer.Size)
		}

		// Check for VEX predicate types (must come before provenance/attestation)
		if containsAny(predicateType, "vex", "openvex") {
			annotations := make(map[string]string)
			for k, v := range indexAnnotations {
				annotations[k] = v
			}
			annotations["in-toto.io/predicate-type"] = predicateType

			referrers = append(referrers, Referrer{
				Type:         "vex",
				MediaType:    string(layer.MediaType),
				Digest:       layer.Digest.String(),
				Size:         layer.Size,
				ArtifactType: predicateType,
				Annotations:  annotations,
			})
			logVerbose("  Found VEX layer: predicate=%s, digest=%s, size=%d", predicateType, truncateDigest(layer.Digest.String()), layer.Size)
		}

		// Check for provenance/attestation predicate types
		if containsAny(predicateType, "provenance", "slsa") {
			annotations := make(map[string]string)
			for k, v := range indexAnnotations {
				annotations[k] = v
			}
			annotations["in-toto.io/predicate-type"] = predicateType

			// Use the attestation manifest digest for the same reason as above.
			referrers = append(referrers, Referrer{
				Type:         "attestation",
				MediaType:    string(layer.MediaType),
				Digest:       attestationDigest,
				Size:         layer.Size,
				ArtifactType: predicateType,
				Annotations:  annotations,
			})
			logVerbose("  Found provenance attestation layer: predicate=%s, digest=%s, size=%d", predicateType, truncateDigest(attestationDigest), layer.Size)
		}
	}

	// If no specific types found but this is an attestation manifest, add it as generic attestation
	if len(referrers) == 0 {
		logVerbose("No specific SBOM/provenance found in attestation, adding as generic attestation")
		referrers = append(referrers, Referrer{
			Type:         "attestation",
			MediaType:    string(manifest.MediaType),
			Digest:       attestationDigest,
			Size:         manifestSize,
			ArtifactType: "attestation",
			Annotations:  indexAnnotations,
		})
	}

	return referrers
}

// Sigstore OIDC issuer OIDs
var (
	oidSigstoreIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidSigstoreIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
)

// cosignSignPredicateTypePrefix identifies the in-toto predicate type that
// cosign v3 uses when `cosign sign` emits a Sigstore bundle: a DSSE envelope
// wrapping a statement with predicateType https://sigstore.dev/cosign/sign/v1.
// Such bundles are image signatures, not attestations.
const cosignSignPredicateTypePrefix = "https://sigstore.dev/cosign/sign/"

// maxSigstoreBundleSize caps how much of a Sigstore bundle blob is read when
// extracting the signing certificate. Real bundles are around 10 KiB.
const maxSigstoreBundleSize = 1 << 20

// sigstoreBundle is the subset of a Sigstore bundle (v0.1–v0.3) needed to
// recover the Fulcio signing certificate. v0.3 bundles carry a single leaf
// certificate; v0.1/v0.2 bundles carry a chain whose first entry is the leaf.
// Protobuf-JSON encodes bytes as standard base64, which []byte decodes.
type sigstoreBundle struct {
	VerificationMaterial struct {
		Certificate *struct {
			RawBytes []byte `json:"rawBytes"`
		} `json:"certificate"`
		X509CertificateChain *struct {
			Certificates []struct {
				RawBytes []byte `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"x509CertificateChain"`
	} `json:"verificationMaterial"`
}

// parseBundleCertificate extracts the leaf signing certificate from a Sigstore
// bundle JSON document. It returns (nil, nil) when the bundle has no
// certificate (e.g. key-based signing with a public key hint).
func parseBundleCertificate(data []byte) (*x509.Certificate, error) {
	var bundle sigstoreBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, fmt.Errorf("failed to parse sigstore bundle: %w", err)
	}

	var der []byte
	vm := bundle.VerificationMaterial
	if vm.Certificate != nil {
		der = vm.Certificate.RawBytes
	} else if vm.X509CertificateChain != nil && len(vm.X509CertificateChain.Certificates) > 0 {
		der = vm.X509CertificateChain.Certificates[0].RawBytes
	}
	if len(der) == 0 {
		return nil, nil
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("failed to parse bundle certificate: %w", err)
	}
	return cert, nil
}

// signatureInfoFromCert reads the signer identity (email or URI SAN) and the
// OIDC issuer (Fulcio extension) from a signing certificate. It returns nil
// when neither is present.
func signatureInfoFromCert(cert *x509.Certificate) *SignatureInfo {
	info := &SignatureInfo{}

	// Extract identity from SAN (email or URI)
	if len(cert.EmailAddresses) > 0 {
		info.Identity = cert.EmailAddresses[0]
	} else if len(cert.URIs) > 0 {
		info.Identity = cert.URIs[0].String()
	}

	// Extract OIDC issuer from Sigstore extension
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidSigstoreIssuerV1) || ext.Id.Equal(oidSigstoreIssuerV2) {
			// The value is an ASN.1 UTF8String
			var issuer string
			if _, err := asn1.Unmarshal(ext.Value, &issuer); err != nil {
				// Try as raw string
				info.Issuer = string(ext.Value)
			} else {
				info.Issuer = issuer
			}
			break
		}
	}

	if info.Identity == "" && info.Issuer == "" {
		return nil
	}
	return info
}

// extractSignatureInfo extracts signer details from a signature manifest.
// It supports the legacy cosign format (PEM certificate in the
// dev.sigstore.cosign/certificate layer annotation) and Sigstore bundles
// (certificate inside the bundle blob's verificationMaterial), as produced
// by cosign v3.
func (c *Client) extractSignatureInfo(ref name.Reference, digest string) (*SignatureInfo, error) {
	repo := ref.Context()
	manifestRef, err := name.NewDigest(fmt.Sprintf("%s@%s", repo.String(), digest))
	if err != nil {
		return nil, fmt.Errorf("invalid manifest reference: %w", err)
	}

	desc, err := remote.Get(manifestRef, remote.WithAuthFromKeychain(c.keychain))
	if err != nil {
		return nil, fmt.Errorf("failed to fetch signature manifest: %w", err)
	}

	// Parse manifest to get layers/annotations
	var manifestData struct {
		Layers []struct {
			MediaType   string            `json:"mediaType"`
			Digest      string            `json:"digest"`
			Annotations map[string]string `json:"annotations"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(desc.Manifest, &manifestData); err != nil {
		return nil, fmt.Errorf("failed to parse signature manifest: %w", err)
	}

	var cert *x509.Certificate
	for _, layer := range manifestData.Layers {
		// Legacy cosign format: PEM certificate in a layer annotation
		if certPEM, ok := layer.Annotations["dev.sigstore.cosign/certificate"]; ok {
			block, _ := pem.Decode([]byte(certPEM))
			if block == nil {
				return nil, fmt.Errorf("failed to decode PEM certificate")
			}
			cert, err = x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse certificate: %w", err)
			}
			break
		}

		// Sigstore bundle format: certificate inside the bundle blob
		if containsAny(layer.MediaType, "sigstore.bundle") {
			blobRef, err := name.NewDigest(fmt.Sprintf("%s@%s", repo.String(), layer.Digest))
			if err != nil {
				return nil, fmt.Errorf("invalid bundle blob reference: %w", err)
			}
			blob, err := remote.Layer(blobRef, remote.WithAuthFromKeychain(c.keychain))
			if err != nil {
				return nil, fmt.Errorf("failed to fetch sigstore bundle: %w", err)
			}
			reader, err := blob.Compressed()
			if err != nil {
				return nil, fmt.Errorf("failed to read sigstore bundle: %w", err)
			}
			data, err := io.ReadAll(io.LimitReader(reader, maxSigstoreBundleSize))
			_ = reader.Close() // read-only stream; a close error cannot affect the data already read
			if err != nil {
				return nil, fmt.Errorf("failed to read sigstore bundle: %w", err)
			}
			cert, err = parseBundleCertificate(data)
			if err != nil {
				return nil, err
			}
			break
		}
	}

	if cert == nil {
		logVerbose("No signing certificate found in signature manifest %s", truncateDigest(digest))
		return nil, nil
	}

	info := signatureInfoFromCert(cert)
	if info != nil {
		logVerbose("Extracted signature info: identity=%s, issuer=%s", info.Identity, info.Issuer)
	}
	return info, nil
}

// getPredicateType returns the predicate type from annotations, checking known keys
// in priority order: in-toto.io/predicate-type, dev.sigstore.bundle.predicateType, predicateType.
func getPredicateType(annotations map[string]string) string {
	if pt := annotations["in-toto.io/predicate-type"]; pt != "" {
		return pt
	}
	if pt := annotations["dev.sigstore.bundle.predicateType"]; pt != "" {
		return pt
	}
	return annotations["predicateType"]
}

// containsAny returns true if the lowercased string s contains any of the given substrings.
func containsAny(s string, substrs ...string) bool {
	lower := strings.ToLower(s)
	for _, sub := range substrs {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func classifyArtifactType(artifactType string, annotations map[string]string) string {
	if containsAny(artifactType, "signature", "notary", "cosign") {
		logVerbose("Classified artifact as 'signature' based on artifactType: %s", artifactType)
		return "signature"
	}
	if containsAny(artifactType, "sbom", "cyclonedx", "spdx") {
		logVerbose("Classified artifact as 'sbom' based on artifactType: %s", artifactType)
		return "sbom"
	}
	// VEX check must come before attestation to avoid classifying VEX as generic attestation
	if containsAny(artifactType, "vex", "openvex") {
		logVerbose("Classified artifact as 'vex' based on artifactType: %s", artifactType)
		return "vex"
	}
	if containsAny(artifactType, "vuln", "scan") {
		logVerbose("Classified artifact as 'vulnerability-scan' based on artifactType: %s", artifactType)
		return "vulnerability-scan"
	}

	// Check annotations for predicate type before generic envelope type checks.
	// In-toto/DSSE envelope types need annotation inspection to determine the specific type.
	predType := getPredicateType(annotations)
	if predType != "" {
		logVerbose("Checking predicate type annotation: %s", predType)
		if strings.HasPrefix(predType, cosignSignPredicateTypePrefix) {
			logVerbose("Classified artifact as 'signature' based on cosign sign predicate-type annotation")
			return "signature"
		}
		if containsAny(predType, "vex", "openvex") {
			logVerbose("Classified artifact as 'vex' based on predicate-type annotation")
			return "vex"
		}
		if containsAny(predType, "sbom", "cyclonedx", "spdx") {
			logVerbose("Classified artifact as 'sbom' based on predicate-type annotation")
			return "sbom"
		}
		if containsAny(predType, "provenance", "slsa") {
			logVerbose("Classified artifact as 'attestation' based on predicate-type annotation")
			return "attestation"
		}
		if containsAny(predType, "vuln") {
			logVerbose("Classified artifact as 'vulnerability-scan' based on predicate-type annotation")
			return "vulnerability-scan"
		}
	}

	// Sigstore bundle artifact type — classify based on content annotation
	if containsAny(artifactType, "sigstore.bundle") {
		if content, ok := annotations["dev.sigstore.bundle.content"]; ok && containsAny(content, "message-signature") {
			logVerbose("Classified Sigstore bundle as 'signature' based on content annotation")
			return "signature"
		}
		logVerbose("Classified Sigstore bundle as 'attestation' based on artifactType: %s", artifactType)
		return "attestation"
	}

	if containsAny(artifactType, "attestation", "in-toto", "provenance") {
		logVerbose("Classified artifact as 'attestation' based on artifactType: %s", artifactType)
		return "attestation"
	}

	logVerbose("Could not classify artifact type '%s', defaulting to 'artifact'", artifactType)
	return "artifact"
}

// truncateDigest shortens a digest for logging purposes
func truncateDigest(digest string) string {
	parts := strings.Split(digest, ":")
	if len(parts) == 2 && len(parts[1]) > 12 {
		return parts[0] + ":" + parts[1][:12] + "..."
	}
	return digest
}
