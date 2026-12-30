# How to run a security review

checkmate executes third-party code and network scans on behalf of whoever
uses the API: a security mistake here becomes traffic toward hosts that no
one authorized, or a secret that leaks out. This is the procedure for
reviewing a change and for the periodic review of the whole system. The
results go in [SECURITY.md](SECURITY.md).

## When

- **Every change** that touches one of the surfaces below: the surface's
  checklist, plus `make security`.
- **Every new feature** that selects targets, carries secrets, or lets in
  data from outside: an independent review (see below) before the merge,
  with the results in a section of SECURITY.md.
- **Every quarter** and before a release: the full review, updating the
  status table in SECURITY.md with the reference commit.

## 1. Automated checks: `make security`

| Check | What it finds |
|---|---|
| `go vet` | common mistakes, lost contexts |
| `govulncheck` (pinned version) | known vulnerabilities in Go dependencies **reached by the code**, not merely present in go.mod |
| `gosec` | risky patterns in Go: hand-built SQL, `exec` with input, file permissions, TLS without verification. Many false positives in scanners (which *must* open connections): every exception must be justified with `#nosec G… — reason` |
| `npm audit --omit=dev` | known vulnerabilities in the console's dependencies that end up in the bundle |
| fuzzing (`FUZZTIME`, default 30s) | `FuzzSostituisciParametri` (a parameter value does not add keys to the config), `FuzzHostScoperti` (discovery does not produce empty, duplicate, or over-the-cap hosts) |

CI already runs `go vet`, the tests, and `govulncheck`. The rest is run by
hand or in a nightly job, because fuzzing has no fixed duration.

On the Docker image: `trivy image checkmate:dev` (the same trivy as the
plugins) for the base system packages, including nmap, nuclei, and ZAP.

## 2. checkmate on itself

The scanner already knows how to check what it is. A parameterized
"Self-check" workflow, kept scheduled on a test instance:

- `container-scan` on the published image;
- `iac-scan` on the repository (Dockerfile, docker-compose, manifests);
- `zap-baseline`, `http-headers`, and `tls-check` on the console of a test
  instance, with SSO or the test token;
- `js-secrets` on the `web/dist` bundle.

The findings land in its inventory like those of any other asset, with SLA
and history.

## 3. Checklist by surface

For every surface, the question is always the same: **who controls this
data, and what happens if it is hostile?**

**API and roles** (`middleware/`, `controller/`)
- The new route is in the OpenAPI spec (a test verifies it) and under the
  right role: writes are not the viewer's, and administration of plugins,
  settings, and backup is the admin's.
- The response does not carry database errors, tokens, or secrets
  (`internalError`).
- A body or a list has a cap; a list that grows has a page.
- Every write lands in the audit log; whoever makes it is in `attoreDi`.

**Targets** (parameters, inventory, triggers)
- A host can enter a trigger's targets only if a person confirmed it, or if
  a source declared as inventory (`confirm: true`) knows it. A plugin, a
  finding, or an HTTP response is not enough.
- A run over many targets can be stopped, and it rechecks before every run.
- A value arriving from outside does not change the shape of a node's config
  (only values, never keys or types).

**Secrets** (`plugins/segreti`, settings)
- A secret travels by variable name, never by value, in workflows, exports,
  runs, and logs.
- A plugin that sends a secret to a host chosen in the workflow goes through
  `segreti.Legato`.

**Plugins and sandbox** (`pluginhost/`)
- A new plugin declares network, state, and capabilities in the manifest,
  and the rootfs contains only what is needed.
- The data it receives from a target is hostile: size caps, defensive
  parsing, no path from the target without `filepath.Rel`.
- Connections go through netguard (link-local and cloud metadata always
  blocked).

**Console** (`web/ui`)
- No `dangerouslySetInnerHTML` nor `window.open` with a URL from the data.
- An imported file (playbook) is validated on the server, not only in the
  browser.

**Multiple instances and state**
- A new periodic job is idempotent or takes a turn (like the triggers): with
  two instances it must not perform twice an action with effects outside,
  for example a notification or a ticket.

## 4. Independent review

For a new feature, a second reading that **does not start from the
conclusions of whoever wrote it**: it receives the diff and the threat
model, not the explanation of why it is safe. It can be a person or an agent
(Claude Code with a read-only subagent) with this mandate:

1. list the attack hypotheses for the surface (the checklist above);
2. verify each one by reading the code: `file:line`, concrete scenario,
   fix;
3. report separately the hypotheses that were discarded and why: they tell
   what was looked at.

The confirmed hypotheses become fixes with a test that replays them; the
discarded ones go in SECURITY.md among the verified ones, so the next review
does not redo them from scratch.

## 5. Recording the result

In SECURITY.md:

- a section for the feature: choices, caps, what remains open;
- the status table updated (open, mitigated, closed) with the commit;
- the open points with an owner, or in the roadmap.
