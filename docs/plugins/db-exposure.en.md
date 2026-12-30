# db-exposure

Category `scan`, binary `db-exposure` (`plugins/dbexposure`), subprocess
runtime. Requires no system commands or client libraries: the protocols are
implemented in the plugin, just enough for the probes. A base rootfs is enough.

Its purpose is to find out whether a database, a cache or an infrastructure
control panel accepts requests from anyone who can reach it, without a password:
it is one of the most serious and most common misconfigurations.

## What it checks

For each service it opens a connection to the host and sends only harmless
**read** commands, without credentials. It does not read application data (at
most database names, namespaces and counts) and never attempts writes.

| Service | Port | Probe | Exposed if |
|---|---|---|---|
| `redis` | 6379 | RESP: `PING`, then `INFO server` | `PING` replies `+PONG` |
| `memcached` | 11211 | text protocol: `stats` | the `STAT` lines arrive |
| `elasticsearch` | 9200 | HTTP `GET /` | 200 with `cluster_name`, `version.number` and the Elasticsearch tagline or `distribution: opensearch` |
| `mongodb` | 27017 | `OP_MSG`: `hello` (or `isMaster`), `buildInfo`, `listDatabases` with `nameOnly` | `listDatabases` succeeds |
| `couchdb` | 5984 | HTTP `GET /`, then `GET /_all_dbs` | `/_all_dbs` succeeds |
| `etcd` | 2379 | HTTP `GET /version`, then `POST /v3/kv/range` with `count_only` (or `GET /v2/keys/`) | the range (or the v2 list) succeeds |
| `docker` | 2375 | HTTP `GET /version` | 200 with `Version` and `ApiVersion` |
| `kubelet` | 10250 | HTTPS `GET /pods` | 200 with a `PodList` |

Notes on the probes:

- **MongoDB.** `hello` and `buildInfo` are allowed even without authentication
  when authentication is enabled: they report that the service is there and its
  version. What distinguishes an open MongoDB is `listDatabases`: with
  `nameOnly: true` it returns only the names, and with authentication enabled it
  fails with `Unauthorized` (code 13). On servers that do not know `hello`
  (before 4.4.2) it retries with `isMaster`. Servers older than 3.6, which do
  not speak `OP_MSG`, come out as `not-detected`.
- **etcd.** The range has `key` = `range_end` = `\0`, that is all keys, and
  `count_only: true`: etcd responds only with the count. It is a `POST` because
  the gRPC gateway of the v3 API accepts only that, but it is a read. If the v3
  gateway is not there, `GET /v2/keys/` is tried (the root only).
- **kubelet.** The probe uses https **without verifying the certificate**
  (`InsecureSkipVerify`): the kubelet almost always presents a self-signed
  certificate, and here what matters is whether it responds without
  credentials, not its identity. It is the only probe that does this; all the
  others are in cleartext.
- **Elasticsearch/OpenSearch** is tried only over http. A cluster with TLS
  (default from Elasticsearch 8) comes out as `not-detected`: with TLS enabled,
  authentication is usually enabled too.

The probes run in parallel, at most 4 at a time, each within `timeout_ms`. The
entire run does not exceed 2 minutes. The connections go through `netguard`:
the cloud metadata endpoints and link-local are blocked.

Caps on responses: lines of at most 1024 bytes and 500 lines (Redis,
Memcached), `INFO` of at most 64 KiB, MongoDB messages of at most 1 MiB with
BSON documents nested at most 16 levels, HTTP bodies of at most 1 MiB, HTTP
headers of at most 64 KiB. HTTP redirects are not followed.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `host` | string | — | IP or hostname. Empty = taken from the `host` port |
| `host_path` | string | — | Field to read the host from if an object arrives on input |
| `services` | list of strings | all | Subset of `redis`, `memcached`, `elasticsearch`, `mongodb`, `couchdb`, `etcd`, `docker`, `kubelet` |
| `ports` | object | — | Port other than the default for a service, e.g. `{"redis": 6380}`. One port per service |
| `timeout_ms` | integer | 5000 | Per probe (connection and dialogue), maximum 60000 |

Unknown fields, unknown services, ports outside 1–65535 and invalid hosts are
rejected with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `host` | `any` | Host to check (string or object, see `host_path`) |
| output `result` | `dbexposure` | `host`, `reachable`, `services` (for each one `service`, `port`, `status`, `version`, `detail`), `findings`, `error` |
| output `findings` | `findings` | `db-exposure` findings |

`status` can be:

| Status | Meaning | Finding |
|---|---|---|
| `exposed` | Responds without authentication | yes, the service's severity |
| `auth` | The service is there and asks to authenticate (including Redis in protected mode) | yes, `info` |
| `detected` | The service is there, but data access could not be verified (e.g. `listDatabases` refused for a reason other than authentication) | yes, `info` |
| `closed` | Connection refused | no |
| `filtered` | No response to the connection within the timeout | no |
| `not-detected` | The port is open but does not speak that protocol | no |
| `error` | Another error, including a netguard block | no |

**When the `findings` output is missing.** If no probe got a definite response
from the host (connection established or refused) — host down, everything
filtered, DNS error, netguard block — `reachable` is `false`, `result` reports
`error` and `findings` is not emitted: the previous run's findings stay open. If
instead the host responds on even a single port, the filtered ports count as
"not exposed".

The UI is a table with the columns `service`, `port`, `status`, `severity`,
`version`, `detail`.

## Findings

Kind always `db-exposure`. Asset: the host. Key: `<service>/<port>`
(`redis/6379`, `mongodb/27018`). `port` and `protocol` = `tcp`. The version is
in the title and in `evidence.version`, not in the Key: an upgrade makes the
finding "changed", not new.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `db-exposure` | `redis/<port>` | `critical` | `PING` without a password. With `CONFIG SET` an open Redis often leads to code execution. Evidence: `mode`, `os` |
| `db-exposure` | `mongodb/<port>` | `critical` | `listDatabases` without credentials. Evidence: `databases` (up to 20 names), `databases_total`, `replica_set`, `max_wire_version` |
| `db-exposure` | `couchdb/<port>` | `critical` | `/_all_dbs` without credentials: from CouchDB 3 it is reserved for administrators, so the server is in "admin party". Evidence: `databases`, `databases_total` |
| `db-exposure` | `etcd/<port>` | `critical` | Keys readable without credentials: in Kubernetes, all the Secrets. Evidence: `keys_total` (v3) or `root_entries` (v2), `api`, `cluster_version` |
| `db-exposure` | `docker/<port>` | `critical` | Docker API open: equivalent to root on the host. Evidence: `api_version`, `os`, `arch` |
| `db-exposure` | `kubelet/<port>` | `critical` | Anonymous `/pods`: the kubelet also allows running commands in the containers. Evidence: `pods_total`, `namespaces` (up to 20) |
| `db-exposure` | `memcached/<port>` | `high` | `stats` without authentication. Evidence: `items` |
| `db-exposure` | `elasticsearch/<port>` | `high` | `GET /` without credentials. Evidence: `cluster_name`, `distribution` |
| `db-exposure` | any | `info` | Status `auth` or `detected`: the service is reachable and asks for credentials, or access was not verified |

When an open service is protected the finding stays the same and moves to
`info` (changed); when the port is closed or filtered, it resolves.

## Examples

The same examples as in the manifest: in the console, the plugin detail lets
you apply its config to the node.

### All the services of an application server

```json
{"host": "192.0.2.20"}
```

The eight probes on the default ports of a single host. The table has one row
per service with the status (`exposed`, `auth`, `closed`, `filtered`…); open
services become `critical` or `high` findings, those that ask for credentials
`info`. [finding-filter](finding-filter.md) lets through only what is worth an
alert, `notify` delivers it.

```
db-exposure ──findings──▶ finding-filter ──kept──▶ notify
```

### Kubernetes node: kubelet, etcd and Docker

```json
{"host": "198.51.100.15", "services": ["kubelet", "etcd", "docker"], "timeout_ms": 8000}
```

On a cluster node what matters is the kubelet (10250, over https), etcd (2379,
with all the Secrets) and the Docker API (2375): anonymous access to any of the
three is equivalent to taking control of the node. The longer timeout gives the
kubelet's TLS handshake some margin. [risk-score](risk-score.md) puts the
findings at the top, [remediation-advisor](remediation-advisor.md) proposes the
remediation steps.

```
db-exposure ──findings──▶ risk-score ──prioritized──▶ remediation-advisor
```

### Redis and MongoDB on non-standard ports

```json
{"host": "db.example.com", "services": ["redis", "mongodb"], "ports": {"redis": 6380, "mongodb": 27018}}
```

`ports` replaces the default port, one per service; with `services` the other
probes do not start. The findings' Key carries the port number (`redis/6380`),
so it stays distinct from any Redis on 6379 checked by another node.

```
db-exposure ──findings──▶ markdown-report
```

### Caches and search engines exposed on subdomains

```json
{"services": ["redis", "memcached", "elasticsearch"], "timeout_ms": 3000}
```

[subdomain-enum](subdomain-enum.md) sends the subdomains one at a time
(`subdomain` port, string): `host` empty, so `db-exposure` takes the host from
the upstream node. The short timeout keeps the pass over unresponsive names
quick; `collect` gathers the findings and
[markdown-report](markdown-report.md) turns them into a single report.

```
subdomain-enum ──subdomain──▶ db-exposure ──findings──▶ collect ──▶ markdown-report
```

## Limits

- One port per service: a Redis on 6379 and one on 6380 require two nodes.
- Only the cleartext ports and protocols in the table, except the kubelet.
  Redis with TLS, MongoDB with mandatory TLS, Elasticsearch with TLS and the
  Docker API on 2376 (TLS) come out as `not-detected`.
- Memcached only over TCP and the text protocol: UDP exposure (used for
  amplification) is not checked. With SASL enabled the text protocol responds
  with an authentication error, reported as `auth`.
- MongoDB before 3.6 (without `OP_MSG`) is not recognized.
- The Redis probe considers the server exposed if `PING` succeeds: with ACLs
  the default user may have few commands; a denied `INFO` does not change the
  outcome.
- "Host reachable" is a heuristic: if even a single port refuses the
  connection, a port that times out due to a temporary problem counts as
  closed, and its finding resolves.

## Security

- Only read commands, without credentials: no writes, no `CONFIG`, `FLUSH`,
  `exec` or `POST` that changes anything (etcd's `POST` is a read-only range
  with `count_only`).
- From the services only versions, names (at most 20, truncated to 100
  characters) and counts are reported, never application data.
- Responses are treated as hostile: caps on lines, bytes, BSON depth and
  headers; HTTP redirects are not followed.
- Connections go through `netguard`: cloud metadata and link-local are always
  blocked, private networks with `NETGUARD_BLOCK_PRIVATE=1` (to be listed in
  `PLUGIN_ENV_ALLOW`). No other environment variable.

## Related plugins

- [port-scan](port-scan.md), [nmap-scan](nmap-scan.md): to discover first which
  ports are open.
- [shodan-host](shodan-host.md): to see whether the same services come out
  exposed on the Internet.
- [http-exposure](http-exposure.md): panels and files exposed on the web
  services.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [remediation-advisor](remediation-advisor.md): to order, filter and remediate
  the findings.
