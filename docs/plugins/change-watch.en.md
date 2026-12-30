# change-watch

Category `diff`, binary `change-watch` (`plugins/changewatch`), subprocess
runtime. Requires no system commands: a base rootfs is enough. For `dns`
objects without a `resolver` in the configuration, the rootfs needs
`/etc/resolv.conf`; for `https` pages the system root certificates are
required.

## What it does

It computes an SHA-256 fingerprint of objects that should not change without
notice and compares it against the expected ones:

- **`tls`**: the leaf certificate presented by a TLS service
  (`fingerprint_of: certificate`, default) or just its public key
  (`public-key`, the SPKI). The latter stays the same across renewals that do
  not change the key, the former changes at every renewal;
- **`dns`**: the set of A, AAAA, CNAME, MX, NS and TXT records (all of them, or
  those in `records`) of a name, as asked of the resolver. The fingerprint
  depends neither on the order of the answers nor on the TTLs;
- **`http`**: the status and content of a page (GET, at most
  `max_body_bytes`), after removing the matches of the regular expressions in
  `ignore`: CSRF tokens, timestamps, nonces, counters, everything that changes
  on every request without the page really having changed.

### Where the state lives

A plugin remembers nothing between one run and the next. change-watch leaves
its state in two places, with two different uses.

**The expected fingerprints (pins)** go in `expected`, for each object, or
else arrive from an upstream node on the `expected` port (this applies to the
objects that have none in the configuration). If the observed fingerprint is
not among the expected ones, the plugin emits on `changed`, and **only then**,
just as [baseline-diff](baseline-diff.md) does with `drift`: an `alert` or a
`notify` connected to `changed` fire only when something has changed. When
everything matches it emits `ok`. This is the model to use for an alarm.

The fingerprints to paste into `expected` can be read in
`result.watches[].fingerprint` after the first run. Up to ten can be given per
object: for example the old and the new certificate during a renewal, or the
certificates of the different servers behind a load balancer.

**The finding history** gives the second view, without pins. For each observed
object the plugin emits a `change-watch` finding with the object in the Key and
the first 16 digits of the fingerprint in the title. The host records a
"changed" event when a finding's title changes (not when only the evidence
changes): this way, even without `expected`, every change of the object appears
in the finding's history and in its event list. The title stays the same until
the object changes, so a run identical to the previous one generates no events.
This channel is seen at the end of the run, in the console and in the reports:
it does not reach the downstream nodes of the same run, for which there is
`changed`.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `watches` | list | — | The objects to watch, from 1 to 50. Required |
| `resolver` | string | system resolver | `ip:port` or just `ip` (port 53) for `dns` objects. Hostnames are not allowed |
| `drift_severity` | string | `medium` | Severity of the finding of an object whose fingerprint is not among the expected ones |
| `max_body_bytes` | integer | 1048576 | Bytes read of a page; beyond that, the fingerprint is of the beginning only (`truncated`). Maximum 8 MiB |
| `watch_timeout_ms` | integer | 10000 | Timeout of each observation. Maximum 60000 |
| `timeout_ms` | integer | 60000 | Timeout of the whole node. Maximum 120000 |

Each entry of `watches`:

| Field | Type | For | Description |
|---|---|---|---|
| `type` | string | all | `tls`, `dns` or `http`. Required |
| `target` | string | all | `tls`: `host`, `host:port` or URL; `dns`: the name; `http`: the `http://` or `https://` URL, without credentials. Required |
| `id` | string | all | The finding Key and the name in the outputs. Empty = derived (see Finding). Letters, digits and `. _ : / @ , + = -`, at most 200 characters, unique |
| `expected` | list | all | Up to 10 SHA-256 fingerprints in hexadecimal: 64 digits, uppercase or lowercase, with or without `:` and `sha256:` prefix |
| `port` | integer | `tls` | Port. Empty = that of the target, otherwise 443 |
| `sni` | string | `tls` | Name presented to the server. Empty = the host, if it is not an IP |
| `fingerprint_of` | string | `tls` | `certificate` (default) or `public-key` |
| `records` | list | `dns` | Among `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`. Empty = all |
| `ignore` | list | `http` | Up to 20 RE2 regular expressions (Go syntax), of at most 500 characters each, applied in order |
| `insecure_tls` | boolean | `http` | Accepts an invalid certificate on the https page |

A field of another type (for example `ignore` on a `dns` object) is a
validation error, it is not ignored.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `expected` | `any` | Optional. An object `{"<id>": "<fingerprint>" \| ["<fingerprint>", ...]}` or a list of `{"id", "expected"}`, for example from [constant](../PLUGINS.md) or from a file read with `http` |
| output `result` | `changewatchresult` | Outcome of each object, always emitted |
| output `changed` | `alert` | `{"changes": [...], "count", "summary"}`. Only if at least one object has changed |
| output `ok` | `status` | `true`. Only if all objects were observed and none changed |
| output `findings` | `findings` | `change-watch` findings, one per object |

`result.watches` has one entry per object with `id`, `type`, `target`,
`expected`, `status` (`unpinned`, `match`, `changed` or `error`),
`fingerprint` and possibly `error`, plus the type-specific details:

- `tls`: `subject`, `issuer`, `serial`, `not_after`, `dns_names` (at most
  10), `certificate_sha256`, `fingerprint_of`;
- `dns`: `records` (the sorted `TYPE data` lines, at most 50) and `count`;
- `http`: `status`, `bytes`, `truncated`, `content_type`, `final_url` (without
  query), `ignore_rules`.

Each entry of `changed.changes` has `id`, `type`, `target`, `asset`,
`expected` and `current`.

If an object could not be observed (host down, failed handshake, DNS error,
time exhausted) its status is `error`, `result.complete` is `false` and the
`findings` output **does not emit**: that object's finding would disappear and
the host would consider it resolved. It does not emit `ok` either. A change
observed on another object is instead certain, and `changed` fires anyway.

The UI is a table with the columns `id`, `status`, `fingerprint`, `detail`.

## Finding

Kind always `change-watch`, one finding per observed object.

| Type | Asset | Derived Key | Key example |
|---|---|---|---|
| `tls` | the host | `tls/<host>:<port>`, with `/public-key` for `fingerprint_of: public-key` | `tls/www.example.com:443/public-key` |
| `dns` | the name | `dns/<name>/<comma-separated types>` | `dns/example.com/A,MX` |
| `http` | `scheme://host[:port]` | `http/<scheme>://<host>[:port]<path>`; with a query, `?` and the first 8 digits of its SHA-256 | `http/https://www.example.com/login` |

With `id`, the Key is `id`. A URL's query never ends up in the Key or in the
evidence: it may contain a token.

| Status | Severity | Title |
|---|---|---|
| without `expected` | `info` | `Fingerprint of <object>: <16 digits>` |
| matches | `info` | `<object> matches the expected fingerprint (<16 digits>)` |
| changed | `drift_severity` (default `medium`) | `<object> changed: fingerprint <16 digits> differs from the expected ones` |

In evidence: `fingerprint` (complete), `type`, the type-specific details as in
`result` and, for a changed object, `expected`. Never the page content.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Certificate and DNS of the main site

```json
{
  "watches": [
    {"type": "tls", "target": "www.example.com", "fingerprint_of": "public-key",
     "expected": ["5f1b2c0e4a7d9e8f6a3b1c2d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071"]},
    {"type": "dns", "target": "example.com", "records": ["A", "MX"],
     "expected": ["0d4f6b8a2c1e3f5a7b9c0d2e4f6a8b1c3d5e7f9a0b2c4d6e8f1a3b5c7d9e0f21"]}
  ],
  "drift_severity": "high"
}
```

The public key of `www.example.com` and the domain's A and MX records, tied to
the known fingerprints (the ones in the example are placeholders: copy them
from `result` after the first run). With `public-key`, a renewal that keeps the
key is not a change. If one of the fingerprints does not match, `changed`
carries the list to [alert](alert.md) and [notify](notify.md) delivers it.

```
change-watch ──changed──▶ alert ──alert──▶ notify
```

### Login page without dynamic parts

```json
{"watches": [{"type": "http", "target": "https://www.example.com/login",
  "ignore": ["name=\"csrf_token\" value=\"[^\"]*\"", "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z?"]}]}
```

The content of the login page, without the CSRF token and the timestamps that
change on every request. A change of the fingerprint may mean an unauthorized
modification: defacement, an injected skimming script, a form pointing
elsewhere. Without `expected` the change is seen as a "changed" finding in the
history, and [markdown-report](markdown-report.md) reports it.

To find the right rules it is worth doing a first pass without `expected`: if
the finding turns out changed on every run without the page changing, there is
still a dynamic part to remove.

```
change-watch ──findings──▶ markdown-report ──report──▶ notify
```

### Delegated nameservers of several domains

```json
{"watches": [{"type": "dns", "target": "example.com", "records": ["NS"]},
             {"type": "dns", "target": "example.org", "records": ["NS"]}],
 "resolver": "192.0.2.53:53", "watch_timeout_ms": 5000}
```

The NS record of each of the company's domains, queried on the indicated
resolver. An unplanned change of delegation is one of the first signs of a
hijacked domain. Connecting `notify` to the `findings` port with
`min_severity: info` gives you the list on every run; with the fingerprints in
`expected` and `notify` connected to `changed`, only when the delegation
changes.

```
change-watch ──findings──▶ notify
```

## Limits

- The plugin saves nothing: without `expected` (in the configuration or in the
  input) there is no immediate alarm, only the finding history.
- `tls`: only the leaf certificate of the first handshake is examined, without
  verifying its chain (that is done by [tls-check](tls-check.md)). Behind a
  load balancer with different certificates the fingerprint may change from one
  run to another: give all the fingerprints in `expected`, or use `public-key`
  if the key is the same.
- `dns`: the records are taken from the resolver, without DNSSEC validation.
  For A and AAAA, the records of the requested type along the whole CNAME chain
  count. A name served by a pool that answers each time with a different subset
  (CDN, DNS balancing) changes its fingerprint by itself.
- `http`: a single response is read, with at most 5 redirects followed. The
  content beyond `max_body_bytes` does not enter the fingerprint. JavaScript is
  not executed: a page generated in the browser is seen as the HTML skeleton
  the server sends. The `ignore` rules work on the text, not on the DOM.
- A page's fingerprint includes the HTTP status: a 503 maintenance page is a
  change.
- At most four concurrent observations: with 50 slow objects a higher
  `timeout_ms` may be needed.

## Security

- All connections (TLS, HTTP, the resolver indicated in the configuration) go
  through `netguard`: cloud and link-local metadata are always refused, private
  networks with `NETGUARD_BLOCK_PRIVATE=1`, even after a redirect. The system
  resolver is not: the operator chooses it.
- `tls`: only the handshake is done, without sending data, and the chain is not
  verified because only the fingerprint is needed.
- `http`: only GET, without cookies or credentials. URLs with credentials
  (`https://user:password@...`) are refused; the query does not end up in the
  Key, the evidence, the results or the errors.
- The regular expressions are RE2: linear time, no catastrophic backtracking
  even with a hostile expression. Their number and length are limited.

## Related plugins

- [baseline-diff](baseline-diff.md): the same model (output only on the
  difference) for open ports.
- [tls-check](tls-check.md): expiry, chain and algorithms of the watched
  certificate.
- [dns-audit](dns-audit.md): the configuration of the domain's nameservers.
- [alert](alert.md) and [notify](notify.md): the alarm downstream of `changed`.
