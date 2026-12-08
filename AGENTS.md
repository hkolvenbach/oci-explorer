# Agent Development Guidelines

This document contains guidelines for AI coding agents working on this codebase.

## Project Mission

OCI Image Explorer aims to be the most comprehensive and technically correct way to inspect OCI images. This means:

- Understanding and adhering to OCI, in-toto, and OpenVEX standards
- Being compatible with ecosystem tools (Trivy, cosign, Notation, BuildKit)
- Being as complete and easy to use as possible

## Supply Chain Artifact Discovery

OCI Explorer discovers supply chain artifacts (signatures, SBOMs, attestations, VEX) through 4 mechanisms:

1. **OCI 1.1 Referrers API** (`VEXViaOCIReferrers`) — standard `GET /v2/<repo>/referrers/<digest>` endpoint
2. **OCI Referrers Tag Schema fallback** — `<alg>-<hex>.referrers` tag for registries that don't support the Referrers API
3. **Cosign tag scheme** (`VEXViaCosignTag`) — `.sig`, `.att` tag suffixes (e.g., `sha256-<hex>.att`)
4. **Docker BuildKit attestation manifests** (`VEXViaBuildKit`) — SBOM/provenance layers embedded in attestation manifests referenced via `vnd.docker.reference.type: attestation-manifest`

All mechanisms run unconditionally on every `InspectImage` call; results are deduplicated and merged.

## VEX Support

- **Format**: OpenVEX (`@context` = `https://openvex.dev/ns/v0.2.0`)
- **Envelopes**: raw OpenVEX JSON, in-toto statement wrapping OpenVEX predicate, DSSE envelope wrapping in-toto statement
- **Pipeline**: discover referrer → fetch attestation manifest or blob → unwrap envelope → parse OpenVEX document → return structured `VEXDocument`

## Testing Philosophy

- Integration tests must exercise the **full pipeline** (discover → fetch → parse), not just discovery
- Use **pinned tags** (e.g., `:3.21.1`, `:0.2.2`) so tests are deterministic
- Use **table-driven tests** with typed enums for discovery methods and image properties
- Never use free-form strings where a typed constant can avoid ambiguity
- Discovery method types are defined in `registry/client_test.go` as `VEXDiscoveryMethod`
- Supply-chain fixtures live at `ghcr.io/hkolvenbach/oci-explorer/testdata` (tags `cosign-v3-bundle`, `cosign-legacy`): a multi-arch FROM-scratch image with BuildKit SBOM + provenance, cosign keyless signature and OpenVEX attestation in the v3 bundle format (referrers tag-schema fallback) or legacy `.sig`/`.att` tags. They are published by the manually dispatched `.github/workflows/testdata-images.yml` from `testdata/fixture-image/`. Tests must **pin by digest** (from the workflow's job summary), never by tag, so a rerun never silently changes a test

## Coding Convention: Prefer Typed Constants Over Raw Strings

When a field has a known set of values (discovery methods, artifact types, VEX statuses), define a named type and constants:

```go
type VEXDiscoveryMethod string

const (
    VEXViaCosignTag    VEXDiscoveryMethod = "cosign-att-tag"
    VEXViaOCIReferrers VEXDiscoveryMethod = "oci-referrers-api"
    VEXViaBuildKit     VEXDiscoveryMethod = "buildkit-attestation"
    VEXNone            VEXDiscoveryMethod = "none"
)
```

Use human-readable const values (not opaque integers) so logs and test output are self-documenting.

## Coding Convention: Pin All Versions for Reproducible Builds

Always pin dependency and tool versions — never use `@latest`. This applies to:

- GitHub Actions (`uses: actions/checkout@<hash> # v4`)
- Go tool installs (`go install tool@v1.2.3`)
- Docker base images (`FROM golang:1.24.13-alpine`)
- Any external dependency in CI/CD workflows

When a commit hash is used (e.g., for GitHub Actions), add a trailing comment with the version tag:

```yaml
- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4
- uses: sigstore/cosign-installer@c56c2d3e59e4281cc41dea2217323ba5694b171e # v3.8.0
```

## Key References

- [OCI Distribution Spec 1.1](https://github.com/opencontainers/distribution-spec/blob/main/spec.md) — Referrers API
- [OpenVEX Spec](https://github.com/openvex/spec) — VEX document format
- [in-toto Attestation Framework](https://github.com/in-toto/attestation/tree/main/spec) — statement/predicate envelope
- [Sigstore docs](https://docs.sigstore.dev/) — cosign signing, attestation, verification
- [Docker BuildKit attestation docs](https://docs.docker.com/build/attestations/) — SBOM and provenance in BuildKit

## Pull Request Requirements

When creating a pull request, always ensure the following are updated as part of the PR:

- **Screenshots**: If UI changes were made, capture new screenshots and update `docs/screenshots/`. The README references `welcome.png`, `details.png`, and `graph.png`.
- **README.md**: Update feature lists, API endpoint docs, project structure, and any affected sections.
- **docs/api.md**: Update endpoint documentation, request/response examples, and field tables for any API changes.
- **docs/openapi.yaml**: Update the OpenAPI spec for any new or modified endpoints, schemas, or parameters.
- **BLOG.md**: Internal notes file (git-ignored) for drafting blog-style write-ups. If the change is significant, update or note it there.

Do not consider a PR complete until documentation and screenshots reflect the current state of the code.

## Standards and Conventions

Follow established standards and conventions. When in doubt, look up the relevant specification or industry practice rather than guessing.

### API Design

- REST API endpoints live under `/api/`
- OpenAPI spec is served at `/api/openapi.yaml` (standard location for API consumers)
- The spec source file lives in `docs/openapi.yaml` and is embedded into the binary
- When adding or modifying API endpoints, update both the handler code and `docs/openapi.yaml`
- Response format: `{"success": bool, "data": ..., "error": "..."}` (except raw content endpoints like SBOM download)

### File and Directory Conventions

- Embedded static assets use Go's `//go:embed` directives
- `web/` — frontend files embedded and served at `/`
- `docs/` — documentation files embedded and served at `/docs/`
- API spec served at its standard path `/api/openapi.yaml`, not under `/docs/`
- Keep documentation in sync with code: if you change an endpoint, update the spec

### Commit Messages

- Use [Conventional Commits](https://www.conventionalcommits.org/) format: `type(scope): description`
- Common types: `feat`, `fix`, `docs`, `ci`, `build`, `refactor`, `test`, `chore`
- Scope is optional but encouraged (e.g., `ci(release)`, `build(docker)`)
- Keep the subject line under 72 characters
- Use the body for additional context when needed

### Release Versioning

Releases are automated by `paulhatch/semantic-version` in `.github/workflows/release.yml`. The action scans **commit message bodies** (not PR titles or PR bodies) for version bump signals:

- **Patch bump** (default): every commit without a signal bumps patch (e.g., v0.5.0 → v0.5.1)
- **Minor bump**: include the literal text `MINOR` in the **commit body** (e.g., v0.5.x → v0.6.0)
- **Major bump**: include the literal text `MAJOR` in the **commit body** (e.g., v0.x.y → v1.0.0)

**Where to put the keyword matters:**

- `MINOR` in a **PR body** does NOT work — GitHub squash-merge discards the PR body
- `MINOR` in a **commit message body** DOES work — the action reads the final commit on main

**Correct example** (squash merge commit that triggers minor bump):

```
feat: add response cache (#38)

MINOR

Co-Authored-By: ...
```

**When using squash-merge PRs**, configure GitHub to use the PR title as commit subject and PR description as commit body, OR create a separate commit with the keyword:

```bash
git commit --allow-empty -m "$(cat <<'EOF'
chore: bump minor version for v0.6.0

MINOR
EOF
)"
```

The release workflow runs on every push to main. It computes the next version by scanning all commits since the last tag.
It also runs daily on a schedule, because Dependabot PRs are auto-merged with `GITHUB_TOKEN` and those merges do not trigger `push` workflows; the scheduled run is a no-op when `HEAD` already carries a `v*` tag.

### Dependabot and Code Scanning

- Dependabot PRs (gomod, npm `/web`, GitHub Actions incl. composite actions, Docker) are auto-merged by `.github/workflows/dependabot-automerge.yml` once the required checks in the `main` ruleset pass: `test`, `lint`, `vulncheck` (CI) and `Analyze (*)` (CodeQL). A failing check leaves the PR open.
- CodeQL runs as an advanced setup in `.github/workflows/codeql.yml`. The repository's CodeQL "default setup" must stay disabled, otherwise SARIF uploads from the workflow are rejected.
- The Go version is pinned in two places that must match: the `toolchain` line in `go.mod` (workflows use `go-version-file: go.mod`, which reads it) and the `golang:` image in the `Dockerfile` (the image sets `GOTOOLCHAIN=local`, so it builds with its own Go). The `go` line is the language minimum (`1.27.0`), not the build version.
- The CI `lint` job fails if the two differ. Dependabot keeps bumping the `golang` image; its PR fails that check (so it is not auto-merged) until you push `go mod edit -toolchain=go<version>` onto it.

### Go Conventions

- Module path: `github.com/hkolvenbach/oci-explorer`
- Follow standard Go project layout conventions
- Use `go vet` and fix all warnings before committing

## Developer Guide

Read `DEVELOPER.md` for the full developer workflow — devcontainer setup, VS Code debugger configuration, local/Docker development, and project architecture.

### Dependency Upgrades

Run `make upgrade` regularly when adding features. It updates Go modules, npm packages, and the pinned Trivy version in a single command. Always review the diff and run `make test` afterwards.

## Build Verification

**CRITICAL**: After making any code changes, verify that the code compiles successfully.

### Required Build Checks

1. **Standard Build** (current platform):
   ```bash
   make build
   ```

2. **All Platforms** (before releases):
   ```bash
   make build-all
   ```

3. **Tests** (should always pass):
   ```bash
   make test
   ```

### Pre-Commit Checklist

- [ ] `make build` succeeds
- [ ] No unused imports or variables
- [ ] `make test` succeeds
- [ ] `go vet ./...` passes
- [ ] OpenAPI spec updated (if API was changed)

## Common Build Errors

1. **Unused Imports** — `"package" imported and not used` → Remove the import
2. **Unused Variables** — `declared and not used` → Use the variable or replace with `_`
3. **Type Mismatches** — `cannot use X (type Y) as type Z` → Correct the type or add conversion
4. **Missing Dependencies** — `package not found` → Run `go mod tidy`

## Code Quality

### Simplicity

- Write code that is as simple and readable as possible
- Only introduce abstractions (helpers, utilities, shared functions) when at least two occurrences of similar code exist
- Prefer inline, straightforward code over premature generalization

### DRY / Package Reuse

- Always review existing project dependencies (`go.mod`) for functionality before writing custom code
- Search public packages (e.g. Go standard library, well-maintained open-source libraries) for established solutions
- Prefer using library APIs over reimplementing functionality — even if the library API requires a slight adaptation
- Only write custom code when no suitable library exists or the library would add disproportionate complexity/dependencies
- When adding a new dependency, prefer libraries with zero/minimal transitive dependencies

### Imports

- Remove unused imports immediately
- Group imports: stdlib, third-party, local

### Error Handling

- Always handle errors explicitly
- Use `_` for intentionally ignored errors only with a comment
- Return errors from functions, don't just log them

### CI/CD Error Handling

**Never suppress errors in CI workflows.** These patterns are banned:

- `command || true` — masks real failures. If a command can legitimately fail, handle the exit code explicitly (e.g., `command; rc=$?; if [ "$rc" -ne 0 ] && [ "$rc" -ne 3 ]; then exit 1; fi`)
- `command 2>/dev/null` — hides diagnostic output that is critical for debugging CI failures
- `if command -v tool &>/dev/null` — if a tool is required, install it explicitly and let the step fail if installation fails

**Correct patterns:**
- `grep pattern || true` is only acceptable inside `{ grep pattern || true; }` (subshell) when the result is piped and empty output is a valid outcome
- `govulncheck` exits 3 when it finds vulnerabilities — handle this specific exit code, not all errors
- Every CI step should fail loudly on unexpected errors. Use `set -euo pipefail` at the top of multi-line run blocks
- Validate outputs: if a step generates a file that downstream steps depend on, verify the file exists and has expected content before proceeding

**Badge warm-up:** the README supply chain score badge is primed by the `.github/actions/warm-badge` composite action, used after `flyctl deploy` in `release.yml` and every 4 hours by `badge-warm.yml`. A red `badge-warm.yml` run means the live badge is not returning a real score (it is not a required check). See "Caching" under `/badge/score.svg` in `docs/api.md`.

### Testing

- Write tests for new functionality
- Use table-driven tests for multiple cases
- Test both success and error paths

## Directory Guidelines

### `registry/`

- Core OCI registry client logic
- Must work in both server and WASM contexts
- Test with real registries (Docker Hub, GHCR, Quay)

### `web/`

- Svelte 5 + TypeScript + Tailwind CSS frontend (built with Vite)
- Production output (`web/dist/*`) is embedded into the Go binary via `//go:embed`
- See `DEVELOPER.md` for frontend dev server and debugging instructions

### `docs/`

- Human-readable documentation (Markdown, API reference)
- `openapi.yaml` source file lives here but is served at `/api/openapi.yaml`
- Embedded into the binary via `//go:embed docs/*`

### `tools/`

- Standalone helper utilities (each has its own `go.mod`)

## Favicon

The favicon is an SVG (`web/public/favicon.svg`) with a solid orange background showing the OCI cube icon. No `.ico` file is needed — modern browsers all support SVG favicons.

To regenerate the `.ico` if ever needed (requires ImageMagick 7 with SVG support):
```bash
magick -background none -density 256 web/public/favicon.svg -resize 32x32 PNG32:/tmp/fav32.png
magick /tmp/fav32.png web/public/favicon.ico
```

## Troubleshooting

### Go Installation Issues

If you see `package encoding/pem is not in std`, reinstall Go or run `go clean -cache -modcache`.

### Dependency Issues

Run `go mod tidy` then `go mod download`. Ensure `go.mod` and `go.sum` are committed.
