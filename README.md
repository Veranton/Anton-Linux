# Anton Linux

Anton Linux runs Anton’s report-only scanner on Linux servers and test benches. It packages a command-line scanner and an HTTPS dashboard in Docker for 64-bit ARM (`linux/arm64`, also called AArch64) and 64-bit x86 (`linux/amd64`, also called x86-64).

The Linux containers run on-demand file and directory scans with bundled diagnostic definitions. The dashboard shows scanner status, live directory scan progress, cancellation, recent findings, and persistent scan history. Anton runs in report-only mode. Continuous monitoring, remediation, and ZIP member inspection are outside the current Linux release.

See the [Linux reference](docs/linux-reference.md) for scan limits, result meanings, API routes, native CLI settings, and offline signed-definition activation. This Linux version started from Anton revision `eb293816d379ae498cb8d5317e5352f408a0cc58`.

## Start the stack

Have Docker Engine, Docker Compose, and a certificate valid for the dashboard’s network hostname. The full certificate chain and key use PEM format. Create a bcrypt password file with `htpasswd` from the distribution’s Apache utilities package. Run these commands on the Docker host, replacing the certificate paths with your own.

```sh
sudo install -d -o root -g 10001 -m 0750 /etc/anton-dashboard
sudo install -o root -g 10001 -m 0640 /path/to/fullchain.pem /etc/anton-dashboard/fullchain.pem
sudo install -o root -g 10001 -m 0640 /path/to/privkey.pem /etc/anton-dashboard/privkey.pem
sudo htpasswd -cB /etc/anton-dashboard/htpasswd operator
sudo chown root:10001 /etc/anton-dashboard/htpasswd
sudo chmod 0640 /etc/anton-dashboard/htpasswd
cp .env.example .env
```

Use `htpasswd -B` without `-c` to change a password or add another operator. The dashboard reads credentials as UID and GID `10001`. The ownership commands above assume a standard Docker Engine installation. If your engine remaps IDs, grant access to the corresponding mapped identity. Keep the key and password file in a directory outside the source checkout.

Set `ANTON_DASHBOARD_ORIGIN` in `.env` to the exact browser origin, including the port when it differs from 443. Compose publishes port 8443 by default. Set `ANTON_BIND_ADDRESS` to a management interface address when appropriate. The configured hostname must resolve from the operator’s browser.

```sh
docker compose up --build --wait
docker compose ps
docker compose exec -T scanner anton scan diagnostic.txt
docker compose exec -T scanner anton scan --full
```

Open the configured HTTPS origin and sign in. In the dashboard, scan `diagnostic.txt` to see a diagnostic match, or scan `sample.txt` for a complete scan with no matches. CLI and dashboard file paths are relative to the scan directory.

## Configure the Linux deployment

| Compose variable | Default | Purpose |
| --- | --- | --- |
| `ANTON_DASHBOARD_ORIGIN` | Required | Exact HTTPS origin, including a nondefault port. Use a DNS name or IPv4 address without a path. |
| `ANTON_DASHBOARD_CREDENTIALS` | Required | Host directory containing `fullchain.pem`, `privkey.pem`, and `htpasswd`. |
| `ANTON_SCAN_DIR` | `./bench/fixtures` | Host directory mounted read-only at `/scan`. |
| `ANTON_BIND_ADDRESS` | `0.0.0.0` | Host interface on which to publish HTTPS. |
| `ANTON_HTTPS_PORT` | `8443` | Published HTTPS port. |
| `ANTON_SCANNER_IMAGE` | `anton-linux-scanner:local` | Scanner image to build or run. |
| `ANTON_DASHBOARD_IMAGE` | `anton-linux-dashboard:local` | Dashboard image to build or run. |

Set `ANTON_SCAN_DIR` in `.env` to the absolute path of the host directory to inspect. Grant the scanner’s UID or GID `10001` read permission on the files and read and traverse permission on directories, including any host paths needed for the bind mount. On SELinux hosts, allow container access through the host’s labeling policy for the chosen directory. Use a dedicated scan directory and restrict the dashboard port to your operator network.

Both containers run as UID and GID `10001` with read-only root filesystems, dropped capabilities, and no new privileges. The scanner has no network access and serves its API over a private Unix socket. The dashboard can reach that socket through a read-only mount. Only the scanner mounts the input directory and SQLite history. NGINX serves the dashboard over TLS 1.2 or 1.3, verifies HTTP Basic credentials, and checks the configured host and origin for scan and cancellation requests.

## Operate the stack

```sh
docker compose up --wait
docker compose logs scanner dashboard
docker compose down
```

The `history` Docker volume retains recent summaries across restarts and container recreation. Anton expires records after seven days and caps retained history at 1,000 scans. Back up the volume if needed before removing it with `docker compose down --volumes`. After rotating TLS credentials, restart the dashboard with `docker compose restart dashboard`.

| Symptom | Check |
| --- | --- |
| Scanner stays unhealthy | Verify that the scan directory exists and UID or GID `10001` can read and traverse it. The dashboard waits for scanner readiness on startup. |
| Dashboard fails to start | Check `docker compose logs dashboard` for a missing credential file, permission failure, or invalid HTTPS origin. |
| Browser shows an authentication prompt | Sign in with an account from the configured `htpasswd` file. An unauthenticated request receives HTTP 401. |
| HTTP 421 or 403 | Verify that the browser address matches `ANTON_DASHBOARD_ORIGIN`. Requests that start or cancel scans must send that origin. |
| HTTP 429 during a scan | Wait for the existing scan to finish or cancel the active directory scan. |

## Build and verify

Compose builds for the Docker Engine host by default. For a multi-platform build without publishing, use a Buildx builder that supports both targets and export an OCI archive for each image. Native builders are preferred for Rust compilation.

```sh
docker buildx create --name anton-multi --driver docker-container
docker buildx build --builder anton-multi --platform linux/arm64,linux/amd64 \
  -f containers/Containerfile.rust --output type=oci,dest=anton-scanner.oci.tar .
docker buildx build --builder anton-multi --platform linux/arm64,linux/amd64 \
  -f containers/Containerfile.web --output type=oci,dest=anton-dashboard.oci.tar .
```

For an image registry you control, use `--push` with a registry-qualified image tag in place of `--output`. Set `ANTON_SCANNER_IMAGE` and `ANTON_DASHBOARD_IMAGE` to the resulting tags and use `docker compose pull` and `docker compose up --no-build --wait`.

For local development, use the pinned Rust toolchain, a C compiler, and Node.js 24. The smoke test creates its own Compose project, fixtures, volumes, and short-lived HTTPS credentials on the Docker host. It requires Bash, OpenSSL, `htpasswd`, curl, and jq.

```sh
cargo test --locked --workspace
npm --prefix web ci
npm --prefix web test
npm --prefix web run build
bash scripts/smoke-compose.sh --build
```

To include browser checks, install Chromium with `(cd web && npx playwright install --with-deps chromium)`, then run `ANTON_SMOKE_BROWSER=1 bash scripts/smoke-compose.sh --build` from the repository root. The smoke test binds to loopback on port 18443 by default. Set `ANTON_SMOKE_PORT` if that port is in use. The [Linux CI workflow](.github/workflows/linux.yml) runs the Rust, frontend, container, and browser checks on native ARM64 and x86-64 runners.

Keep `.env`, credentials, generated build files, database state, and exported image archives local. Git ignores these files. The tracked [configuration template](.env.example) contains sample settings only.

## Future Shirudo integration

Shirudo is a separate host runtime from OpenAI and Cisco. For later integration, use a dedicated Linux host or VM and qualify each architecture against the upstream kernel, BTF, signed-loader ABI, and boot requirements. Record the qualified kernel build separately from the Anton image version. Anton’s Docker baseline works independently of Shirudo and requires no eBPF capabilities or host kernel mounts. [OpenAI and Cisco introduction](https://openai.com/index/introducing-shirudo/) · [Shirudo system requirements](https://docs.shirudo.dev/operate/plan/system-requirements.html)
