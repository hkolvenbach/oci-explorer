# OCI Image Explorer API Documentation

This document describes the REST API provided by OCI Image Explorer.

## Base URL

```
http://localhost:8080/api
```

The base URL depends on your deployment configuration. By default, the server runs on port 8080.

## Authentication

**No authentication required.** The API is designed for local use. Registry authentication is handled server-side using the Docker credential keychain.

## Endpoints

### GET /api/health

Health check endpoint to verify the server is running.

#### Request

```http
GET /api/health HTTP/1.1
Host: localhost:8080
```

#### Response

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "success": true,
  "data": {
    "status": "healthy",
    "platform": "darwin/arm64",
    "version": "dev"
  }
}
```

#### Response Fields

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | Always `true` for successful responses |
| `data.status` | string | Server status, always `"healthy"` |
| `data.platform` | string | Server platform (OS/architecture) |
| `data.version` | string | Application version |

---

### GET /api/inspect

Inspect a container image and retrieve its complete OCI structure.

#### Request

```http
GET /api/inspect?image=alpine:latest HTTP/1.1
Host: localhost:8080
```

#### Query Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `image` | Yes | Image reference (e.g., `alpine:latest`, `ghcr.io/org/repo:tag`, `registry.io/image@sha256:...`) |

#### Response (Success)

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "success": true,
  "data": {
    "repository": "index.docker.io/library/alpine",
    "tag": "latest",
    "digest": "sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b",
    "created": "2024-01-27T00:30:48Z",
    "architecture": "amd64",
    "os": "linux",
    "platformDigest": "sha256:6457d53fb065d6f250e1504b9bc42d5b6c65941d57532c072d929dd0628977d0",
    "imageIndex": {
      "schemaVersion": 2,
      "mediaType": "application/vnd.oci.image.index.v1+json",
      "manifests": [
        {
          "mediaType": "application/vnd.oci.image.manifest.v1+json",
          "digest": "sha256:6457d53fb065d6f250e1504b9bc42d5b6c65941d57532c072d929dd0628977d0",
          "size": 585,
          "platform": {
            "architecture": "amd64",
            "os": "linux"
          }
        },
        {
          "mediaType": "application/vnd.oci.image.manifest.v1+json",
          "digest": "sha256:b229a85166aadbde58e73e03ebf2a5c0f0a4e6c23e2f5d9db2e4a7e9e65f6f6f",
          "size": 585,
          "platform": {
            "architecture": "arm64",
            "os": "linux"
          }
        }
      ]
    },
    "manifest": {
      "schemaVersion": 2,
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "config": {
        "mediaType": "application/vnd.oci.image.config.v1+json",
        "digest": "sha256:05455a08881ea9cf0e752bc48e61bbd71a34c029bb13df01e40e3e70e0d007bd",
        "size": 581
      },
      "layers": [
        {
          "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
          "digest": "sha256:4abcf20661432fb2d719aaf90656f55c287f8ca915dc1c92ec14ff61e67fbaf8",
          "size": 3408729
        }
      ]
    },
    "config": {
      "created": "2024-01-27T00:30:48Z",
      "architecture": "amd64",
      "os": "linux",
      "config": {
        "Env": [
          "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        ],
        "Cmd": ["/bin/sh"]
      },
      "rootfs": {
        "type": "layers",
        "diff_ids": [
          "sha256:d4fc045c9e3a848011de66f34b81f052d4f2c15a17bb196d637e526349601820"
        ]
      },
      "history": [
        {
          "created": "2024-01-27T00:30:48Z",
          "created_by": "/bin/sh -c #(nop) ADD file:... in / "
        },
        {
          "created": "2024-01-27T00:30:48Z",
          "created_by": "/bin/sh -c #(nop)  CMD [\"/bin/sh\"]",
          "empty_layer": true
        }
      ]
    },
    "tags": ["latest"],
    "referrers": [
      {
        "type": "sbom",
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": "sha256:a1b2c3d4e5f6...",
        "size": 1234567,
        "artifactType": "https://spdx.dev/Document",
        "annotations": {
          "in-toto.io/predicate-type": "https://spdx.dev/Document",
          "vnd.docker.reference.digest": "sha256:6457d53fb065d6f250e1504b9bc42d5b6c65941d57532c072d929dd0628977d0",
          "vnd.docker.reference.type": "attestation-manifest"
        }
      }
    ],
    "score": {
      "score": 5,
      "maxScore": 10,
      "grade": "C",
      "criteria": [
        {"key": "signature", "label": "Signature", "desc": "Image is signed (Cosign/Notary)", "present": false},
        {"key": "sbom", "label": "SBOM", "desc": "Software Bill of Materials attached", "present": true},
        {"key": "minimalBase", "label": "Minimal Base", "desc": "Few layers, small size, non-root, no shell entrypoint", "present": true}
      ],
      "minimalBaseDetails": {
        "fewLayers": true,
        "smallSize": true,
        "nonRoot": false,
        "noShellEntrypoint": false
      }
    }
  }
}
```

#### Response Fields

| Field | Type | Description |
|-------|------|-------------|
| `repository` | string | Full repository name including registry |
| `tag` | string | Image tag (if provided in reference) |
| `digest` | string | Image digest (index digest for multi-platform) |
| `created` | string | ISO 8601 creation timestamp |
| `architecture` | string | Primary platform architecture |
| `os` | string | Primary platform OS |
| `platformDigest` | string | Digest of the resolved platform manifest |
| `imageIndex` | object | Image index (for multi-platform images) |
| `manifest` | object | Platform manifest |
| `config` | object | Image configuration |
| `tags` | array | List of tags |
| `referrers` | array | List of referrers (SBOMs, attestations, etc.) |
| `score` | object | Supply chain security score (see Score Object below) |

#### ImageIndex Object

| Field | Type | Description |
|-------|------|-------------|
| `schemaVersion` | integer | Schema version (always 2) |
| `mediaType` | string | Media type of the index |
| `manifests` | array | List of platform manifests |
| `annotations` | object | Optional annotations |

#### IndexManifest Object

| Field | Type | Description |
|-------|------|-------------|
| `mediaType` | string | Manifest media type |
| `digest` | string | Manifest digest |
| `size` | integer | Manifest size in bytes |
| `platform` | object | Platform specification |
| `annotations` | object | Optional annotations |
| `artifactType` | string | Artifact type (for OCI 1.1 artifacts) |

#### Platform Object

| Field | Type | Description |
|-------|------|-------------|
| `architecture` | string | CPU architecture (amd64, arm64, etc.) |
| `os` | string | Operating system (linux, windows, etc.) |
| `variant` | string | Optional variant (v7, v8, etc.) |

#### Manifest Object

| Field | Type | Description |
|-------|------|-------------|
| `schemaVersion` | integer | Schema version (always 2) |
| `mediaType` | string | Manifest media type |
| `config` | object | Config descriptor |
| `layers` | array | Layer descriptors |
| `annotations` | object | Optional annotations |

#### Descriptor Object

| Field | Type | Description |
|-------|------|-------------|
| `mediaType` | string | Content media type |
| `digest` | string | Content digest |
| `size` | integer | Content size in bytes |
| `annotations` | object | Optional annotations |

#### Config Object

| Field | Type | Description |
|-------|------|-------------|
| `created` | string | Creation timestamp |
| `author` | string | Image author |
| `architecture` | string | Target architecture |
| `os` | string | Target OS |
| `config` | object | Container configuration |
| `rootfs` | object | Root filesystem information |
| `history` | array | Build history entries |

#### ContainerConfig Object

| Field | Type | Description |
|-------|------|-------------|
| `User` | string | Default user |
| `ExposedPorts` | object | Exposed ports map |
| `Env` | array | Environment variables |
| `Entrypoint` | array | Container entrypoint |
| `Cmd` | array | Default command |
| `WorkingDir` | string | Working directory |
| `Labels` | object | Image labels |

#### Referrer Object

| Field | Type | Description |
|-------|------|-------------|
| `type` | string | Classified type: `sbom`, `signature`, `attestation`, `vex`, `vulnerability-scan`, `artifact` |
| `mediaType` | string | Artifact media type |
| `digest` | string | Artifact digest. For Docker BuildKit attestations this is the attestation manifest digest, so the SBOM and provenance rows of one platform share a digest (they differ in `type` and `artifactType`) |
| `size` | integer | Artifact size in bytes |
| `artifactType` | string | OCI artifact type URI |
| `annotations` | object | Artifact annotations |
| `signatureInfo` | object | Cosign signature details (only for signatures with Sigstore certificates) |

#### SignatureInfo Object

Present on signature referrers that have a Sigstore certificate.

| Field | Type | Description |
|-------|------|-------------|
| `issuer` | string | OIDC issuer from Sigstore certificate extension (e.g., `https://token.actions.githubusercontent.com`) |
| `identity` | string | Certificate identity — email or URI SAN (e.g., GitHub Actions workflow URL) |

#### Score Object

| Field | Type | Description |
|-------|------|-------------|
| `score` | number | Numeric score (0-10) |
| `maxScore` | number | Maximum possible score (always 10) |
| `grade` | string | Letter grade: `A+`, `A`, `B`, `C`, or `D` |
| `criteria` | array | Scoring criteria with pass/fail status |
| `minimalBaseDetails` | object | Minimal base image trait breakdown |

#### Criterion Object

| Field | Type | Description |
|-------|------|-------------|
| `key` | string | Criterion identifier: `signature`, `attestation`, `sbom`, `vex`, `minimalBase` |
| `label` | string | Human-readable label |
| `desc` | string | Description of what the criterion checks |
| `present` | boolean | Whether the criterion is met |

#### MinimalBaseDetails Object

| Field | Type | Description |
|-------|------|-------------|
| `fewLayers` | boolean | Image has 5 or fewer layers |
| `smallSize` | boolean | Total layer size is 50 MB or less |
| `nonRoot` | boolean | Container runs as non-root user |
| `noShellEntrypoint` | boolean | Entrypoint does not invoke a shell |

#### Error Response

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json

{
  "success": false,
  "error": "image parameter is required"
}
```

```http
HTTP/1.1 500 Internal Server Error
Content-Type: application/json

{
  "success": false,
  "error": "failed to fetch image: GET https://index.docker.io/v2/library/nonexistent/manifests/latest: MANIFEST_UNKNOWN: manifest unknown"
}
```

---

### GET /api/tags

List all tags in a repository.

#### Request

```http
GET /api/tags?repository=library/alpine HTTP/1.1
Host: localhost:8080
```

#### Query Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `repository` | Yes | Repository name (e.g., `library/alpine`, `ghcr.io/owner/repo`) |

#### Response (Success)

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "success": true,
  "data": [
    "3.14",
    "3.15",
    "3.16",
    "3.17",
    "3.18",
    "3.19",
    "edge",
    "latest"
  ]
}
```

#### Response Fields

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | `true` for successful responses |
| `data` | array | List of tag strings |

#### Error Response

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json

{
  "success": false,
  "error": "repository parameter is required"
}
```

```http
HTTP/1.1 500 Internal Server Error
Content-Type: application/json

{
  "success": false,
  "error": "NAME_UNKNOWN: repository name not known to registry"
}
```

---

### GET /api/matching-tags

Find all tags in a repository that resolve to the same digest as the given image reference. This is a reverse lookup: given `alpine:latest`, discover that it is also tagged `3.23.3`, `3.23`, `3`.

The lookup strategy depends on the registry:

| Registry | Strategy | Cost |
|---|---|---|
| Docker Hub (`docker.io`, `index.docker.io`) | Paginate Hub API, match digests client-side | ~5-10 requests |
| GCR / Artifact Registry (`gcr.io`, `*-docker.pkg.dev`) | Extended `tags/list` with manifest map | 1 request |
| Other registries (GHCR, Quay, ECR, etc.) | Returns empty list + explanatory note | 0 requests |

#### Request

```http
GET /api/matching-tags?image=alpine:latest HTTP/1.1
Host: localhost:8080
```

#### Query Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `image` | Yes | Image reference (e.g., `alpine:latest`, `gcr.io/google-containers/pause:3.2`) |

#### Response (Success — supported registry)

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "success": true,
  "data": {
    "repository": "index.docker.io/library/alpine",
    "digest": "sha256:25109184c71bdad752c8312a8623239686a9a2071e8825f20acb8f2198c3f659",
    "tags": [
      "latest",
      "3.23.3",
      "3.23",
      "3"
    ]
  }
}
```

#### Response (Unsupported registry)

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "success": true,
  "data": {
    "repository": "ghcr.io/hkolvenbach/oci-explorer",
    "digest": "sha256:bd36b7f02ffd...",
    "tags": [],
    "note": "Registry \"ghcr.io\" does not support efficient digest-to-tag lookup. Only Docker Hub and GCR/Artifact Registry are supported."
  }
}
```

#### Response Fields

| Field | Type | Description |
|-------|------|-------------|
| `repository` | string | Full repository name including registry |
| `digest` | string | Resolved image digest |
| `tags` | array | Tags pointing to the same digest (empty if unsupported) |
| `note` | string | Explanation when tags list is empty (unsupported registry) |

#### Test Examples

```bash
# Docker Hub — returns matching tags
curl "http://localhost:8080/api/matching-tags?image=alpine:latest"

# GCR — single-request lookup
curl "http://localhost:8080/api/matching-tags?image=gcr.io/google-containers/pause:3.2"

# GHCR — returns note (unsupported registry)
curl "http://localhost:8080/api/matching-tags?image=ghcr.io/hkolvenbach/oci-explorer:0.2.2"
```

#### Error Response

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json

{
  "success": false,
  "error": "image parameter is required"
}
```

---

### GET /api/sbom

Download SBOM content from an attestation manifest.

#### Request

```http
GET /api/sbom?repository=index.docker.io/library/alpine&digest=sha256:a1b2c3d4... HTTP/1.1
Host: localhost:8080
```

#### Query Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `repository` | Yes | Full repository name |
| `digest` | Yes | Digest of the attestation manifest containing the SBOM |

#### Response (Success)

The response is the raw SBOM content (typically JSON), not wrapped in the standard API response format.

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Disposition: attachment; filename="sbom-a1b2c3d4e5f6.json"

{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "alpine",
  "documentNamespace": "https://example.com/alpine",
  "packages": [
    {
      "SPDXID": "SPDXRef-Package-alpine-base",
      "name": "alpine-base",
      "versionInfo": "3.19.0-r0",
      ...
    }
  ],
  ...
}
```

#### Response Headers

| Header | Description |
|--------|-------------|
| `Content-Type` | `application/json` (or detected media type) |
| `Content-Disposition` | `attachment; filename="sbom-<digest-prefix>.json"` |

#### Processing Details

1. Fetches the attestation manifest at the specified digest
2. Searches layers for SBOM predicate types:
   - SPDX (`spdx`)
   - CycloneDX (`cyclonedx`)
   - Syft (`syft`, `sbom`)
3. Extracts the layer blob
4. If the blob is an in-toto attestation envelope, extracts the `predicate` field
5. Returns the SBOM content formatted as JSON

#### Error Response

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json

{
  "success": false,
  "error": "repository and digest parameters are required"
}
```

```http
HTTP/1.1 500 Internal Server Error
Content-Type: application/json

{
  "success": false,
  "error": "no SBOM layer found in attestation manifest"
}
```

---

### GET /api/vex

Fetch and parse a VEX (Vulnerability Exploitability eXchange) document from an attestation.

#### Request

```http
GET /api/vex?repository=ghcr.io/hkolvenbach/oci-explorer&digest=sha256:a1b2c3d4... HTTP/1.1
Host: localhost:8080
```

#### Query Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `repository` | Yes | Full repository name |
| `digest` | Yes | Digest of the attestation manifest containing the VEX document |

#### Response (Success)

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "success": true,
  "data": {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": "https://example.com/vex/2024-01-15/1",
    "author": "Example Security Team <security@example.com>",
    "timestamp": "2024-01-15T10:00:00Z",
    "last_updated": "2024-01-16T12:00:00Z",
    "version": 2,
    "statements": [
      {
        "vulnerability": {
          "name": "CVE-2023-44487"
        },
        "products": [{"@id": "pkg:oci/myimage@sha256:abc123"}],
        "status": "not_affected",
        "status_notes": "govulncheck confirms this code path is not reachable",
        "justification": "vulnerable_code_not_present",
        "impact_statement": "The HTTP/2 rapid reset vulnerability does not affect this image."
      }
    ]
  }
}
```

#### Response Fields

| Field | Type | Description |
|-------|------|-------------|
| `@context` | string | OpenVEX context URI |
| `@id` | string | Unique document identifier |
| `author` | string | Document author |
| `timestamp` | string | Document creation timestamp (ISO 8601) |
| `last_updated` | string | Document last updated timestamp |
| `version` | integer | Document version number |
| `statements` | array | VEX statements |

#### VEXStatement Object

| Field | Type | Description |
|-------|------|-------------|
| `vulnerability` | object | Contains `name` (CVE ID or vulnerability identifier) |
| `products` | array | Product identifiers, each with `@id` (typically a purl) |
| `status` | string | One of: `not_affected`, `affected`, `fixed`, `under_investigation` |
| `status_notes` | string | Additional notes about the status determination |
| `justification` | string | Justification when status is `not_affected` |
| `impact_statement` | string | Human-readable impact description |
| `timestamp` | string | Statement-level timestamp (if different from document) |

#### Processing Details

1. Fetches the attestation manifest at the specified digest
2. Searches layers for VEX/OpenVEX predicate types
3. Extracts the layer blob (handles DSSE envelope and in-toto attestation formats)
4. Parses the VEX document from the `predicate` field
5. Returns the structured VEX document

#### Error Response

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json

{
  "success": false,
  "error": "repository and digest parameters are required"
}
```

```http
HTTP/1.1 500 Internal Server Error
Content-Type: application/json

{
  "success": false,
  "error": "no VEX layer found in attestation manifest"
}
```

---

### GET /api/scan

Scan a container image for known vulnerabilities using Trivy.

**Requires [Trivy](https://trivy.dev) installed locally** (v0.69+). The scan runs as a subprocess and typically completes in 1-2 seconds.

#### Request

```http
GET /api/scan?image=nginx:latest HTTP/1.1
Host: localhost:8080
```

#### Query Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `image` | Yes | Image reference (e.g., `nginx:latest`, `alpine:3.19`) |

#### Response (Success)

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "success": true,
  "data": {
    "artifactName": "nginx:latest",
    "scanTime": "2024-03-01T12:00:00Z",
    "severityCounts": {
      "CRITICAL": 2,
      "HIGH": 5,
      "MEDIUM": 12
    },
    "totalCount": 19,
    "bySeverity": {
      "CRITICAL": [
        {
          "vulnerabilityID": "CVE-2024-0001",
          "pkgName": "openssl",
          "installedVersion": "3.0.13-1~deb12u1",
          "fixedVersion": "3.0.13-1~deb12u2",
          "severity": "CRITICAL",
          "title": "OpenSSL: Buffer overflow",
          "description": "A buffer overflow in OpenSSL...",
          "primaryURL": "https://avd.aquasec.com/nvd/cve-2024-0001",
          "references": [],
          "target": "nginx:latest (debian 12.5)"
        }
      ]
    },
    "targets": [
      {
        "target": "nginx:latest (debian 12.5)",
        "class": "os-pkgs",
        "type": "debian",
        "count": 19
      }
    ]
  }
}
```

#### Response Fields

| Field | Type | Description |
|-------|------|-------------|
| `artifactName` | string | Scanned image reference |
| `scanTime` | string | UTC timestamp of when the scan was performed |
| `severityCounts` | object | Map of severity level to count (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN) |
| `totalCount` | integer | Total number of vulnerabilities found |
| `bySeverity` | object | Vulnerabilities grouped by severity level |
| `targets` | array | Per-target scan metadata |

#### VulnSummary Object

| Field | Type | Description |
|-------|------|-------------|
| `vulnerabilityID` | string | CVE or vulnerability identifier |
| `pkgName` | string | Affected package name |
| `installedVersion` | string | Currently installed version |
| `fixedVersion` | string | Version with fix (empty if no fix available) |
| `severity` | string | CRITICAL, HIGH, MEDIUM, LOW, or UNKNOWN |
| `title` | string | Short vulnerability title |
| `description` | string | Full vulnerability description |
| `primaryURL` | string | Link to vulnerability details (typically Aqua AVD) |
| `references` | array | Additional reference URLs |
| `target` | string | Scan target this vulnerability belongs to |

#### Error Responses

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json

{
  "success": false,
  "error": "image parameter is required"
}
```

```http
HTTP/1.1 500 Internal Server Error
Content-Type: application/json

{
  "success": false,
  "error": "trivy is not installed or not in PATH: exec: \"trivy\": executable file not found in $PATH"
}
```

#### Examples

```bash
# Scan an image with vulnerabilities
curl "http://localhost:8080/api/scan?image=nginx:latest"

# Scan a minimal image (likely clean)
curl "http://localhost:8080/api/scan?image=alpine:latest"
```

---

### GET /badge/score.svg

Embeddable supply chain score badge as a self-rendered SVG. Returns a shields.io flat-style badge with the OCI Explorer icon and letter grade.

#### Request

```http
GET /badge/score.svg?image=alpine:latest HTTP/1.1
Host: localhost:8080
```

#### Query Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `image` | Yes | Image reference (e.g., `alpine:latest`, `ghcr.io/org/repo:tag`) |

#### Response (Success)

```http
HTTP/1.1 200 OK
Content-Type: image/svg+xml
Cache-Control: public, max-age=300
X-Badge-State: fresh
```

Returns an SVG badge image. Embed in Markdown:

```markdown
![supply chain score](https://ociexplorer.dev/badge/score.svg?image=ghcr.io/hkolvenbach/oci-explorer:latest&v=3)
```

The `v` parameter is ignored by the server; bump it to force GitHub's camo proxy to fetch a new copy.

#### Response (Pending)

If nothing is cached for the image and the score is not ready within 3 seconds, a gray `scanning...` badge is returned while the computation continues in the background. The next request after it completes gets the real score.

```http
HTTP/1.1 200 OK
Content-Type: image/svg+xml
Cache-Control: no-cache
X-Badge-State: pending
```

#### Response (Error)

Missing or invalid `image` parameter or unreachable image returns a gray error badge (never a broken image or HTTP error). A failure is remembered in memory for at most 1 minute and is never persisted:

```http
HTTP/1.1 200 OK
Content-Type: image/svg+xml
Cache-Control: no-cache
X-Badge-State: error
```

#### Caching

GitHub serves README images through its camo proxy, which gives up after about 4 seconds. A full score computation (resolve tag, fetch manifest and config, discover referrers) can take longer, so badge scores are cached. `/badge/score.svg` and `/badge/score.json` share the same cache entry and never disagree.

| What | Where | Lifetime |
|------|-------|----------|
| Tag to digest resolution | Memory (bounded LRU, 1000 entries) | 5 minutes (tags are mutable) |
| Score per `repo@digest` | Memory (bounded LRU, 1000 entries) and, when `CACHE_S3_BUCKET` is set, S3 key `badge/<repo>@<digest>` | Never expires (S3 TTL 100 years, effectively no expiry); revalidated when older than 10 minutes |
| Failure (e.g. image not found) | Memory only (bounded LRU) | 1 minute |

**Why the score is not cached forever by digest.** Manifest, config and layers are immutable for a digest, but the score's only inputs are its referrers (signatures, attestations, SBOMs, VEX), and those can be attached to an existing digest at any time, for example a VEX document published weeks after the image. So cached scores are always served immediately, and an entry older than 10 minutes triggers a background re-check of the referrers and score. The cached entry is replaced only if the re-check succeeds and is newer than what is cached; errors and timeouts never overwrite a good score. Pending and error badges are never stored in S3.

**Request flow:**

1. Resolve the tag to a digest (memoized for 5 minutes). If the memo has expired and re-resolving takes longer than 3 seconds, the previous digest's score is served.
2. Serve the score for `repo@digest` from memory, or from S3 after a restart (`X-Badge-State: fresh`, `stale` or `stored`). If it is older than 10 minutes, start a background revalidation.
3. Otherwise compute it, waiting at most 3 seconds (`computed`). If it is not done by then, return the pending badge (`pending`); the computation continues in the background.

Background work is deduplicated per image (singleflight) and limited to 16 concurrent registry jobs (tag resolution or score computation), at most 4 per registry host, so one slow or unresponsive registry cannot block badges for other registries. Above that limit, new images get the pending badge until capacity frees up. Scores already in memory or S3 are served without waiting for capacity. A failing revalidation is retried at most once per minute.

Time limits: tag resolution is cancelled after 2 minutes. Every registry HTTP request (badges and the interactive UI alike) has a 10 second connect and TLS handshake timeout, a 15 second timeout for response headers, and a 2 minute limit for the whole request including the body, so a registry that accepts connections but never answers cannot hold a job forever. S3 reads and writes each time out after 1 second; a slow S3 is treated as a cache miss.

| `X-Badge-State` | Meaning | `Cache-Control` |
|-----------------|---------|-----------------|
| `fresh` | Cached, less than 10 minutes old | `public, max-age=300` |
| `stale` | Cached, older than 10 minutes; background revalidation started | `public, max-age=300` |
| `stored` | Loaded from the S3 cache (e.g. after a restart) | `public, max-age=300` |
| `computed` | Computed within the 3 second budget | `public, max-age=300` |
| `pending` | Not ready yet; computation continues in background | `no-cache` |
| `error` | Invalid reference or image not found | `no-cache` |

The 5-minute `max-age` lets browsers and GitHub's camo proxy pick up a new release's score within minutes.

**Warm-up.** After each Fly.io deploy, the release workflow (`.github/workflows/release.yml`, `deploy-fly` job) requests the badge for `ghcr.io/hkolvenbach/oci-explorer:latest` until it returns a real score (up to 12 attempts, 10 seconds apart) and then checks that a second, cached request completes in under 2 seconds. The scheduled `.github/workflows/badge-warm.yml` workflow runs the same check every 4 hours (`17 */4 * * *`) and on manual dispatch, and fails loudly if the badge does not recover. Both use the composite action `.github/actions/warm-badge`.

---

### GET /badge/score.json

Supply chain score as a [shields.io endpoint badge](https://shields.io/badges/endpoint-badge) JSON response. Includes the OCI Explorer logo via `logoSvg`.

#### Request

```http
GET /badge/score.json?image=alpine:latest HTTP/1.1
Host: localhost:8080
```

#### Query Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `image` | Yes | Image reference |

#### Response (Success)

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: public, max-age=300
X-Badge-State: fresh

{
  "schemaVersion": 1,
  "label": "supply chain score",
  "message": "A",
  "color": "4ade80",
  "logoSvg": "<svg>...</svg>"
}
```

Embed via shields.io (supports style overrides like `&style=for-the-badge`):

```markdown
![supply chain score](https://img.shields.io/endpoint?url=https://ociexplorer.dev/badge/score.json?image=ghcr.io/hkolvenbach/oci-explorer:latest)
```

#### Response Fields

| Field | Type | Description |
|-------|------|-------------|
| `schemaVersion` | integer | Always `1` |
| `label` | string | Badge label (`"supply chain score"`) |
| `message` | string | Letter grade |
| `color` | string | Hex color without `#` prefix |
| `logoSvg` | string | OCI Explorer icon as inline SVG |
| `isError` | boolean | Present and `true` on error and pending responses |

Caching is identical to `/badge/score.svg` (same cache entry, same `Cache-Control` and `X-Badge-State` values); see [Caching](#caching). While pending, the response is `{"message": "scanning...", "color": "gray", "isError": true}` with `Cache-Control: no-cache`.

#### Response (Error)

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache

{
  "schemaVersion": 1,
  "label": "supply chain score",
  "message": "not found",
  "color": "gray",
  "isError": true
}
```

---

## Error Handling

All API responses follow a consistent format:

### Success Response

```json
{
  "success": true,
  "data": { ... }
}
```

### Error Response

```json
{
  "success": false,
  "error": "Error message describing what went wrong"
}
```

### HTTP Status Codes

| Status Code | Meaning |
|-------------|---------|
| `200 OK` | Request successful |
| `400 Bad Request` | Missing or invalid parameters |
| `500 Internal Server Error` | Server-side error (registry errors, parsing failures) |

### Common Error Messages

| Error | Cause |
|-------|-------|
| `image parameter is required` | Missing `image` query parameter |
| `repository parameter is required` | Missing `repository` query parameter |
| `repository and digest parameters are required` | Missing SBOM download parameters |
| `invalid image reference: ...` | Malformed image reference |
| `invalid repository: ...` | Malformed repository name |
| `failed to fetch image: ...` | Registry communication error |
| `Docker Hub tag lookup failed: ...` | Error during Docker Hub matching-tags pagination |
| `GCR tag lookup failed: ...` | Error during GCR matching-tags lookup |
| `no SBOM layer found in attestation manifest` | Attestation doesn't contain SBOM |
| `no VEX layer found in attestation manifest` | Attestation doesn't contain VEX |

---

## CORS

The API includes CORS headers for browser access:

```http
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, POST, OPTIONS
Access-Control-Allow-Headers: Content-Type
```

Preflight `OPTIONS` requests return `200 OK` with appropriate headers.

---

## Examples

### cURL Examples

**Health Check:**
```bash
curl http://localhost:8080/api/health
```

**Inspect Image:**
```bash
curl "http://localhost:8080/api/inspect?image=alpine:latest"
```

**List Tags:**
```bash
curl "http://localhost:8080/api/tags?repository=library/nginx"
```

**Find Matching Tags:**
```bash
# Docker Hub
curl "http://localhost:8080/api/matching-tags?image=alpine:latest"

# GCR
curl "http://localhost:8080/api/matching-tags?image=gcr.io/google-containers/pause:3.2"

# Unsupported registry (returns note)
curl "http://localhost:8080/api/matching-tags?image=ghcr.io/hkolvenbach/oci-explorer:0.2.2"
```

**Download SBOM:**
```bash
curl -o sbom.json "http://localhost:8080/api/sbom?repository=index.docker.io/library/alpine&digest=sha256:abc123..."
```

**Fetch VEX:**
```bash
curl "http://localhost:8080/api/vex?repository=ghcr.io/hkolvenbach/oci-explorer&digest=sha256:abc123..."
```

### JavaScript Examples

**Fetch Image Info:**
```javascript
async function inspectImage(imageRef) {
  const response = await fetch(
    `/api/inspect?image=${encodeURIComponent(imageRef)}`
  );
  const result = await response.json();

  if (!result.success) {
    throw new Error(result.error);
  }

  return result.data;
}

// Usage
const imageInfo = await inspectImage('nginx:latest');
console.log(`Image has ${imageInfo.manifest.layers.length} layers`);
```

**Download SBOM:**
```javascript
async function downloadSBOM(repository, digest) {
  const response = await fetch(
    `/api/sbom?repository=${encodeURIComponent(repository)}&digest=${encodeURIComponent(digest)}`
  );

  if (!response.ok) {
    const error = await response.json();
    throw new Error(error.error);
  }

  const blob = await response.blob();
  const url = URL.createObjectURL(blob);

  const a = document.createElement('a');
  a.href = url;
  a.download = `sbom-${digest.substring(7, 19)}.json`;
  a.click();

  URL.revokeObjectURL(url);
}
```
