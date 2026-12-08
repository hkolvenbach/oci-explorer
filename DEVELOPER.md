# Developer Guide

## Dev Container Setup

The project includes a [Dev Container](https://containers.dev/) configuration that provides a fully configured development environment with Go, Node.js, and Trivy pre-installed.

### Using with VS Code

1. Install the [Dev Containers extension](https://marketplace.visualstudio.com/items?itemName=ms-vscode-remote.remote-containers)
2. Open the project folder in VS Code
3. Press `Ctrl+Shift+P` (or `Cmd+Shift+P` on macOS) and select **Dev Containers: Reopen in Container**
4. Wait for the container to build and the post-create script to finish

The container automatically installs:
- Go 1.25 with toolchain
- Node.js 22
- Trivy (pinned version — see `TRIVY_VERSION` in `.devcontainer/post-create.sh`)
- Go and frontend dependencies

### Using with GitHub Codespaces

Click **Code > Codespaces > New codespace** on the repository page. The devcontainer configuration is picked up automatically.

### Forwarded Ports

| Port | Service |
|------|---------|
| 8080 | Go backend (OCI Explorer) |
| 5173 | Vite dev server (frontend hot reload) |
| 2345 | Delve debugger (remote attach) |
| 9000 | MinIO S3 API (local cache testing) |
| 9001 | MinIO web console |

## Running Locally

### Backend only (Go)

```bash
# Build frontend first (required — Go embeds web/dist/*)
cd web && npm ci && npm run build && cd ..

# Run with verbose logging
go run . -v
```

### Frontend hot reload (Vite dev server)

In a separate terminal:

```bash
cd web
npm run dev
```

Vite proxies `/api` and `/docs` requests to `localhost:8080` (configured in `web/vite.config.ts`), so you need the Go backend running simultaneously.

### Docker (full stack with Trivy)

```bash
make run
```

This builds the Docker image (frontend + backend + Trivy) and runs it on port 8080.

### With S3 cache (Docker Compose)

`docker-compose.dev.yml` runs the full stack: app (built from Dockerfile with Trivy) + MinIO (S3-compatible cache) + automatic bucket creation.

```bash
# Start everything
docker compose -f docker-compose.dev.yml up --build
```

> **Important:** always use `--build` after code changes. Without it, Docker Compose
> reuses the previously built image and your changes won't take effect.

| Service | URL | Description |
|---------|-----|-------------|
| App | http://localhost:8080 | OCI Explorer with caching enabled |
| MinIO API | http://localhost:9000 | S3-compatible endpoint |
| MinIO Console | http://localhost:9001 | Web UI (login: `minioadmin` / `minioadmin`) |
| Delve | localhost:2345 | Remote debugger attach port (see [Debugging](#debugging-with-vs-code)) |
| Metrics | http://localhost:8080/api/metrics | Prometheus metrics (`oci_cache_*`) |

Verify caching:

```bash
# First request — cache MISS
curl -sD - 'http://localhost:8080/api/inspect?image=alpine:latest' -o /dev/null | grep X-Cache
# X-Cache: MISS

# Second request — cache HIT
curl -sD - 'http://localhost:8080/api/inspect?image=alpine:latest' -o /dev/null | grep X-Cache
# X-Cache: HIT

# Prometheus cache metrics
curl -s http://localhost:8080/api/metrics | grep oci_cache
```

#### Integration tests

The test script validates cache MISS/HIT for inspect and scan, digest-based lookups, `?force=1` bypass, `X-Cached-At` header, and Prometheus metric counters:

```bash
# Requires the stack to be running
./scripts/test-cache.sh
```

#### Stop and clean up

```bash
docker compose -f docker-compose.dev.yml down       # stop, keep MinIO data
docker compose -f docker-compose.dev.yml down -v     # stop + delete MinIO data
```

#### Without Docker (native Go + MinIO)

If you prefer `go run` for faster iteration (no image rebuild on code changes), start only MinIO in Docker:

```bash
# Start MinIO + create bucket
docker compose -f docker-compose.dev.yml up minio minio-setup -d

# Run the app natively with cache pointed at local MinIO
AWS_ENDPOINT_URL_S3=http://localhost:9000 \
AWS_ACCESS_KEY_ID=minioadmin \
AWS_SECRET_ACCESS_KEY=minioadmin \
AWS_REGION=us-east-1 \
CACHE_S3_BUCKET=oci-cache \
  go run . -v
```

> **Note:** in this mode, Trivy must be installed locally for scan endpoints to work.
> Without Trivy, inspect and other endpoints still function normally.

#### Metrics port

By default, Prometheus metrics are served at `/api/metrics` on the main port. To serve them on a separate port (as the Fly.io deployment does to keep them off the public endpoint):

```bash
METRICS_PORT=9090 go run . -v
# Metrics at http://localhost:9090/metrics instead of /api/metrics
```

## Debugging with VS Code

The project ships with `.vscode/launch.json` configurations for debugging both the Go backend and tests.

### Prerequisites

- The [Go extension](https://marketplace.visualstudio.com/items?itemName=golang.go) for VS Code
- [Delve](https://github.com/go-delve/delve) debugger (installed automatically by the Go extension, or `go install github.com/go-delve/delve/cmd/dlv@latest`)

### Launch Configurations

Open the **Run and Debug** panel (`Ctrl+Shift+D` / `Cmd+Shift+D`) and select a configuration:

| Configuration | Description |
|--------------|-------------|
| **Launch Server** | Build and run the server under the debugger with `-v` (verbose). Breakpoints work in all Go files. |
| **Launch Server (with Trivy)** | Same as above, but ensures `/usr/local/bin` is in PATH so Trivy is discoverable. Use this in the devcontainer. |
| **Attach to Server** | Attach to a running Delve headless server on port 2345 (see below). |
| **Test Current Package** | Debug the test file you have open. Set breakpoints, then press F5. |

### Step-by-step: Debug the Go backend

1. Build the frontend (the Go binary embeds `web/dist/*`):
   ```bash
   cd web && npm ci && npm run build && cd ..
   ```
2. Set a breakpoint in any handler (e.g., `main.go:handleInspect`)
3. Select **Launch Server** from the Run and Debug dropdown
4. Press **F5** to start debugging
5. Open `http://localhost:8080` in your browser and trigger the endpoint
6. VS Code pauses at your breakpoint with full variable inspection

### Step-by-step: Remote attach with Delve

Useful when you want to start the server manually (e.g., with specific flags or environment variables):

1. Build with debug symbols:
   ```bash
   go build -gcflags="all=-N -l" -o build/oci-explorer .
   ```
2. Start the Delve headless server:
   ```bash
   dlv exec ./build/oci-explorer --headless --listen=:2345 --api-version=2 --accept-multiclient -- -v
   ```
3. In VS Code, select **Attach to Server** and press **F5**
4. Set breakpoints and interact with the app normally

### Debugging tests

1. Open a test file (e.g., `scanner/scanner_test.go`)
2. Set breakpoints in the test function you want to debug
3. Select **Test Current Package** and press **F5**
4. Or: click the **Debug Test** code lens above any `func Test*` function

### Debugging the Svelte frontend

The Vite dev server includes source maps. Use Chrome/Firefox DevTools:

1. Start the backend: `go run . -v`
2. Start the frontend: `cd web && npm run dev`
3. Open `http://localhost:5173` in your browser
4. Open DevTools (`F12`) > Sources tab
5. Find your `.svelte` files under `src/` and set breakpoints

## Upgrading Dependencies

Run `make upgrade` to update all dependencies in one shot:

```bash
make upgrade
```

This does three things:

1. **Go modules** — runs `go get -u ./...` then `go mod tidy`
2. **npm packages** — runs `npm update` in `web/`
3. **Trivy** — queries the GitHub API for the latest release and updates every pinned copy listed below

The Trivy version is pinned in five places (kept in sync by `make upgrade`):

| File | Variable |
|------|----------|
| `Makefile` | `TRIVY_VERSION ?= x.y.z` — passed as `--build-arg` to Docker |
| `.devcontainer/post-create.sh` | `TRIVY_VERSION=x.y.z` — used during devcontainer setup |
| `Dockerfile` | `ARG TRIVY_VERSION=x.y.z` — default, overridden by the Makefile build-arg |
| `.github/actions/setup-trivy/action.yml` | `default: 'x.y.z'` — Trivy used in CI and release |
| `docker-compose.dev.yml` | `TRIVY_VERSION: "x.y.z"` — local Docker dev build |

After running `make upgrade`, review the changes with `git diff`, run `make test`, and commit.

## Testing

```bash
# Run all tests (short mode — skips integration tests)
go test -short ./...

# Run all tests including integration (requires network + Trivy)
go test -v ./...

# Run a specific test
go test -v -run TestProcessReport ./scanner/

# Frontend type checking
cd web && npx svelte-check --tsconfig ./tsconfig.json
```

## Project Architecture

```
Browser ──→ Vite (dev) or Go embed (prod) ──→ Svelte 5 SPA
                                                   │
                                                   ▼
                                              /api/* routes
                                                   │
                                         ┌─── cache/ (S3) ───┐
                                         │   HIT → return     │
                                         │   MISS ↓           │
                                    ┌────┴─────────┼──────────┴──┐
                                    ▼              ▼              ▼
                              registry/       scanner/       docshandler/
                           (OCI client)    (Trivy subprocess)  (markdown → HTML)
```

- **`main.go`** — HTTP server, route registration, CORS middleware, handlers
- **`cache/`** — S3-compatible response cache with singleflight, gzip, Prometheus metrics
- **`registry/`** — OCI registry client (inspect, referrers, SBOM, VEX, matching tags)
- **`scanner/`** — Trivy subprocess wrapper, JSON parsing, severity grouping
- **`docshandler/`** — Serves `/docs/` markdown files as HTML
- **`web/src/`** — Svelte 5 frontend with TypeScript and Tailwind CSS
