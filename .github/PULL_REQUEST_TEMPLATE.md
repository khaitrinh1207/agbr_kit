## Summary

- What changed and why?

## Verification

- [ ] Go checks pass (`go vet ./...`, `golangci-lint run ./...`, `CGO_ENABLED=1 go test -race -count=1 ./...`)
- [ ] Node.js & syntax checks pass (`cd server && npm test`, `node --check` on `.mjs` files)
- [ ] E2E or targeted integration tests pass for behavioral changes

## Hygiene & Documentation Sync

- [ ] Zero secrets, `.env*`, `.run/`, `keys.json`, personal paths, or company-specific references added
- [ ] New `.go` / `.mjs` / `.sh` source files include the Apache-2.0 SPDX copyright header and preserve `LICENSE` / `NOTICE`
- [ ] Security invariants preserved (`agbr-internal`, loopback gateway, fail-closed SSRF/`--local-ports`/Mode B, `os.OpenRoot`, Playwright lockstep parity)
- [ ] Updated [README.md](README.md) (and `docs/assets/` diagrams if architecture or flows changed) plus relevant guides (`docs/`, `skills/`) to stay in sync
