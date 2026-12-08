# Anton Linux reference

## Scan behavior

Anton accepts one active file or directory scan at a time. It opens regular files relative to the enrolled directory and passes read-only file descriptors to a separate worker. Directory scans exclude symlinks and special files. A file that changes during inspection is reported as unavailable for a reliable result. Scans never write to the input.

The bundled diagnostic pack uses SHA-256 and byte-pattern matching. A file scan returns a verdict, coverage flag, bytes inspected, rule IDs, engine and definition versions, an optional reason, and a scan ID. The verdicts are `match`, `no_match`, and `unknown`. A match can accompany incomplete coverage. A completed scan with no rule match means only that the active rules found nothing. Linux reports incomplete coverage for ZIP contents and recognized foreign executable structures that it does not inspect.

| Limit | Behavior |
| --- | --- |
| 64 MiB per file | Larger inputs are inspected up to the limit and reported as incomplete. |
| 500,000 directory entries, 64 levels, 30 minutes | Traversal stops or skips deeper branches when the corresponding limit is reached. |
| One scan at a time | Concurrent scan requests receive HTTP 429. |
| One directory job record in memory | The current or most recent job is available until replaced by another directory scan or until the service restarts. |

Directory jobs report `running`, `complete`, `partial`, or `cancelled`. Progress includes files inspected, matches, incomplete items, excluded entries, and the first error when available. Cancellation is cooperative and can take effect after the current file. A successful cancellation request acknowledges receipt. Poll the job for its final state.

The recent findings feed keeps up to 100 matches in memory for up to seven days. It includes root-relative paths and clears when the service restarts. SQLite history retains up to 1,000 scan summaries for seven days across restarts. History includes verdicts, coverage, timestamps, and evidence. It stores no source paths or file contents.

## Native Linux CLI and configuration

The container includes `anton`, `anton_api`, and `anton_worker`. The native workspace also builds `anton_defs`, the optional administrator command for activating signed definitions. To build and run the scanner directly on Linux, use the Rust toolchain pinned in [rust-toolchain.toml](../rust-toolchain.toml) and install a C compiler and linker for the bundled SQLite dependency.

```sh
cargo build --locked --release
ANTON_SCAN_ROOT="$PWD/bench/fixtures" ./target/release/anton_api
```

From another terminal under the same Linux user, run `./target/release/anton scan diagnostic.txt` or `./target/release/anton scan --full`. To enable `anton scan --quick`, set `ANTON_QUICK_ROOT` to a subdirectory relative to `ANTON_SCAN_ROOT` when starting the service. The default Compose deployment leaves quick scans unavailable. CLI directory scans wait for a terminal result, return a nonzero status for partial or cancelled coverage, and request cancellation on Ctrl+C.

| Setting | Native behavior |
| --- | --- |
| `ANTON_SCAN_ROOT` | Directory to enroll for scanning. With no root, the broker can report status and history. |
| `ANTON_QUICK_ROOT` | Root-relative directory used by quick scans. |
| `ANTON_RUNTIME_DIR` | Defaults to `~/.anton-runtime`. The service and CLI use `anton.sock` in this directory. |
| `ANTON_HISTORY_DIR` | Defaults to the runtime directory. Stores `anton.history.sqlite` and its related state files. |

Use absolute paths for the runtime and history directories. They must be owned by the service user and allow access only to that user. Run `anton_api` without root privileges. The service uses the connecting process’s Linux UID to restrict socket access to the same user.

## API access

The dashboard exposes selected same-origin HTTPS routes through NGINX. The first six rows in the table are available through both HTTPS and the Unix socket. The final two routes require direct socket access as the service user. HTTPS requests that write state require the configured origin as an `Origin` header and valid HTTP Basic credentials.

| Method and path | Response or action |
| --- | --- |
| `GET /api/status` | Service mode, definition mode, enrollment status, and monitoring availability. |
| `GET /api/detections` | Recent findings with rule IDs and root-relative paths. |
| `GET /api/scans` | Persistent scan summaries. |
| `POST /api/scan/file` | Scan a regular file. JSON body `{"path":"relative/file"}`. |
| `POST /api/scan/full` | Start a directory scan. Returns HTTP 202 and a job ID. |
| `GET /api/scan/jobs/{id}` or `DELETE /api/scan/jobs/{id}` | Read progress or request cancellation. |
| `POST /api/scan/quick` | Start a scan of the configured quick root. |
| `DELETE /api/scans` | Clear persisted history and the current findings feed. |

## Signed definitions for native builds

The stock Docker images use diagnostic definitions. A native Linux build can pin an offline trust root by setting `ANTON_DEFINITION_ROOT_PEM` to the contents of a PEM-encoded public key before compilation. Build the broker, worker, and installer together with the same pin. Keep signing keys offline and outside the checkout.

```sh
ANTON_DEFINITION_ROOT_PEM="$(cat /path/to/trusted-root-public.pem)" cargo build --locked --release
sudo ./target/release/anton_defs /path/to/signed-update.json
```

The administrator installer writes a verified update to `/var/lib/anton/definitions/<root-fingerprint>/active.json`. The fingerprint is the SHA-256 of the pinned PEM text. Updates contain a root-signed policy and an optional release signed by a policy-authorized key. The verifier checks expirations, monotonic policy epochs and release sequence numbers, and revocation. The broker and worker reject missing or invalid active definitions in a pinned build.
