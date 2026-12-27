# Contributing to agbr-kit

Thank you for contributing to **agbr-kit**!

## Core Principles

1. **100% Project-Agnostic:** Never introduce company names, internal domains, private IP ranges from real environments, hardcoded home directories, or credentials into code, tests, fixtures, or documentation.
2. **Non-Negotiable Security Invariants:** Preserve `agbr-internal` (`internal: true`) isolation, loopback-locked `agbr-gateway`, fail-closed SSRF / `--local-ports` / Loopback Split-TLS / Mode B merging, Go 1.24 `os.OpenRoot` upload jailing, and `ignoreDefaultArgs: ["--disable-dev-shm-usage"]`. See [AGENTS.md](AGENTS.md) and [docs/architecture.md](docs/architecture.md) for the complete list.
3. **Playwright Lockstep Parity:** `server/package-lock.json` `playwright-core` version must match `deploy/Dockerfile.browser`.
4. **Keep Documentation & README Synchronized:** Any change that adds, renames, or alters CLI flags, MCP tools, env vars, defaults, security behavior, or architecture **must** update [README.md](README.md) (including its Mermaid diagram when the architecture changes, and the light and dark screenshots in `docs/assets/` when Live View changes) plus the relevant guide (`docs/`, `skills/agbr-kit-mcp/`, `skills/agbr-kit-setup/`).

## Local Development Setup

Prerequisites: **Go 1.24+**, **Node.js 22+**, and **Docker Engine + Compose v2**.

```bash
# 1. Go static analysis, linter, race tests, and 5-platform cross-compile
go vet ./...
golangci-lint run ./...
CGO_ENABLED=1 go test -race -count=1 ./...
for pair in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os="${pair%/*}"; arch="${pair#*/}"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -o /dev/null ./cmd/agbr
done

# 2. Shell & JS syntax checks
sh -n scripts/install.sh
bash -n scripts/install-vps.sh
find server/src server/test e2e bench packages/mcp-launcher -name '*.mjs' -exec node --check {} +

# 3. Node.js agbr-browser unit & Code Mode tests
cd server && npm ci && npm test

# 4. Two-container Compose E2E suite (from repo root)
mkdir -p .run/keys && chmod 700 .run/keys
go run ./cmd/agbr keys create --state-dir .run --label dev
AGBR_GATEWAY_UID="$(id -u)" docker compose up -d --build --wait
node --test e2e/e2e.test.mjs
node --test e2e/live-ui.test.mjs e2e/live-ui-studio.test.mjs
```

## Pull Request Guidelines

- Keep commits and PR titles focused with Conventional Commit prefixes (`feat:`, `fix:`, `docs:`, `ci:`, `test:`, `refactor:`, `chore:`, `build:`, `perf:`, `style:`, `revert:`).
- Include the Apache-2.0 SPDX copyright header (`Copyright 2026 Khai Trinh` + `SPDX-License-Identifier: Apache-2.0`) at the top of any new `.go`, `.mjs`, or `.sh` source file (below `#!` when a shebang is present).
- By submitting a pull request, you agree that your contribution is licensed under the [Apache License, Version 2.0](LICENSE).
- Add or update unit/integration tests for behavior changes.
- Verify no secrets, `.env*`, `.run/`, `keys.json`, or personal paths appear in your diff.
- Complete the checklist in the pull request template before requesting review.

## Code of Conduct

Participation in this project is governed by our [Code of Conduct](CODE_OF_CONDUCT.md).
