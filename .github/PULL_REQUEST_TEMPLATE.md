<!-- Thanks for contributing to checkmate! Please fill in the checklist. -->

## What and why

<!-- What does this change do, and why? Link any related issue (Fixes #123). -->

## Type of change

- [ ] New plugin
- [ ] Change to an existing plugin / detection rule
- [ ] Engine / runtime / sandbox
- [ ] API
- [ ] Documentation only
- [ ] Other:

## Checklist

- [ ] `make test` and `go vet ./...` pass locally
- [ ] Code is `gofmt`-clean and matches the surrounding style
- [ ] Source files stay small and split by domain (≈200 lines)
- [ ] I added/updated tests for the change
- [ ] I updated the docs (a new plugin has a page under `docs/plugins/`; a new
      API route is documented in `docs/openapi.yaml`)
- [ ] I have read and signed the [CLA](../CLA.md)

## For a plugin, also confirm

- [ ] `Manifest().APIVersion == plugincontract.APIVersion`
- [ ] Logs go to `stderr`, not `stdout`
- [ ] The plugin validates its own config
- [ ] Builds statically (`CGO_ENABLED=0`)
- [ ] **Effects are declared honestly** in the manifest; a WebAssembly plugin
      declares `effects: ["none"]`
- [ ] Outbound HTTP to user-chosen destinations goes through `plugins/netguard`
- [ ] Errors never leak secrets or full target URLs

## Notes for reviewers

<!-- Anything that needs attention: trade-offs, follow-ups, things left out. -->
