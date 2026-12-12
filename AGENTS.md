# Repository Guidelines

## Project Structure

Anton Linux is a report-only scanner for Linux ARM64 and x86-64. The Rust CLI, broker, and worker live in `src/`. Scan rules and bounded file inspection live in `engine/`. The HTTPS dashboard lives in `web/src/`. Rust integration tests live in `tests/`, frontend tests in `web/test/`, and harmless scan fixtures in `bench/fixtures/`. Deployment uses `compose.yaml` and `containers/`. Anton Watch, the Falco rules and alert rater, is a separate Rust crate in `watch/`; see `watch/README.md`. See `README.md` for setup and `docs/linux-reference.md` for scan behavior and the API.

## Build, Test, and Development

Use the Rust toolchain pinned in `rust-toolchain.toml`, a C compiler for bundled SQLite, and Node.js 24.

### Local OrbStack workflow for CJ

On macOS, when running as `cj` in `/Users/cj/Documents/dev/Veranton/Anton-Linux`, run project commands from the repository root through the OrbStack Ubuntu machine `dev`. Prefix dependency installs, builds, formatting, linting, tests, and project runtime commands with `orb -m dev`. For example, use `orb -m dev cargo build --locked --release`, `orb -m dev npm --prefix web test`, or `orb -m dev bash scripts/smoke-compose.sh --build`.

If `dev` is unavailable, report the blocker for commands that need Linux. Git operations, source inspection, and edits can run on the host. On Linux, in CI, and on other contributors' systems, use the commands below directly in the project's Linux development environment. Use OrbStack on another system only if that contributor explicitly requests it.

### Standard commands

- `cargo build --locked --release` builds the native Linux tools.
- `cargo test --locked --workspace` runs Rust unit and integration tests. Use an unprivileged user for the broker integration test.
- `cargo test --locked --manifest-path watch/Cargo.toml` tests the separate Anton Watch crate. For live alert and report checks, run `bash watch/run-local.sh --test` with the prerequisites in the Watch README.
- `npm --prefix web ci` installs frontend dependencies. Run `npm --prefix web test` and `npm --prefix web run build` for unit tests and the production bundle.
- `docker compose up --build --wait` starts the stack after configuring HTTPS credentials and `.env` as described in the README.
- `bash scripts/smoke-compose.sh --build` checks the container stack with isolated fixtures and temporary credentials. Set `ANTON_SMOKE_BROWSER=1` after installing Playwright Chromium to include browser checks.

## Style and Testing

Format Rust with `cargo fmt --all`. Use four-space indentation and `snake_case` for Rust functions and tests. Use two-space indentation in JavaScript, `PascalCase` for React components, and `*.test.js` for Node unit tests. Name tests after the behavior they verify. Add targeted regression coverage for behavior changes. CI checks both Linux architectures. Keep local credentials and runtime data out of Git.

## Commits and Pull Requests

Git history begins with one descriptive initial commit, so a formal message convention has yet to emerge. Use a short, specific subject. Explain the Linux behavior affected, list the checks run, and link the relevant issue when available. Include screenshots for visible dashboard changes.
