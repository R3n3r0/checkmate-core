# DESIGN — Per-plugin network namespace: non-cooperative confinement

> Status: design proposal. **Not implemented.** Analysis-only document.
> Scope: give every plugin execution a network namespace whose only exit
> is the netguard proxy (or an equivalent), so that network confinement
> stops being cooperative and also covers `raw_network` plugins.
>
> This is the evolution of the sandbox already flagged as an open question in
> [DESIGN-POLICY.md §9, "Plugins outside netguard"](DESIGN-POLICY.md) and among
> the S4 fixes in [SECURITY.md](SECURITY.md) ("netns with controlled egress").

---

## 1. Current state

### 1.1 Subprocess sandbox (today)

A plugin with a dedicated rootfs (`Limits.RootDir`) runs chrooted into that
rootfs and in its own **mount, PID, IPC and UTS** namespaces:

- `pluginhost/namespace_linux.go:18-23` sets the cloneflags:
  `CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS`.
- `pluginhost/namespace_linux.go:14-17` explains the two deliberate omissions:
  - **no `CLONE_NEWUSER`**: it would require uid/gid mappings and make the
    chroot impossible from an unprivileged host (the current model does the
    chroot as real root, not from a mapped uid);
  - **no `CLONE_NEWNET`**: "scan plugins must be able to reach the network:
    isolating it would make a scanner useless".
- The rest of the confinement is in the trampoline (`pluginhost/exec_linux.go`):
  mounting `/proc` into the rootfs (`:100-112`), `chroot` (`:114-116`), dropping
  to `PLUGIN_UID`/`PLUGIN_GID` with `no_new_privs` (`dropPrivileges`, `:171-201`),
  restricting the bounding set and the granted capabilities
  (`pluginhost/capability_linux.go`), seccomp (`:150-154`).
- The seccomp filter (`pluginhost/seccomp_linux.go:30-57`, `:100-107`) denies the
  plugin `unshare`, `setns`, `mount`, `pivot_root`, `chroot` and `clone(2)`
  with namespace flags — **including `CLONE_NEWNET`** (`:56-57`). A key
  consequence for this design: **the plugin cannot create or enter a netns on
  its own**; any netns must be set up by the host *before* seccomp is installed.

So today a plugin shares the **network namespace of the host container**:
`127.0.0.1`, the interfaces and the routes are the same inside and outside the
rootfs.

### 1.2 Current network confinement — cooperative

Network control exists but depends on the plugin's cooperation:

- **`plugins/netguard` (SSRF guard).** `plugins/netguard/netguard.go` checks the
  *already-resolved* IP in the `Control` of the `net.Dialer` (`:104-144`): it
  always blocks cloud metadata (`:65-69`) and link-local (`:72-75`), and with
  `NETGUARD_BLOCK_PRIVATE=1` also loopback and private networks (`:77-101`). It
  works **only for plugins that use netguard's Dialer/Transport** (`http`,
  `notify`, `reach`, `llm-router`).

- **netguard proxy per execution** (`pluginhost/netproxy.go`,
  `plugins/netguard/proxy.go`). For a plugin that declares
  `Manifest.NetguardProxy` (`plugincontract/contract.go:170-176`), the host
  starts, for the duration of the call, an HTTP proxy on `127.0.0.1` with a
  random credential and passes its URL in `Input.Proxy`
  (`pluginhost/registry.go:259-266`). The plugin forwards it to the external
  tool via `HTTP_PROXY`/`HTTPS_PROXY` (`ProxyEnv`, `proxy.go:229-238`). It is
  **cooperative by construction** (`proxy.go:20-25`, `netproxy.go:12-24`):
  - the plugin **has no netns of its own**, so `127.0.0.1` is the same inside and
    outside the rootfs, and that is how the tool reaches the proxy;
  - a tool that ignores the proxy variables, or a **non-HTTP** connection (nuclei
    "network" templates, DNS, any UDP or raw socket), exits **without going
    through the proxy**;
  - connections to `localhost`/`127.0.0.1` never go through the proxy (it is a
    rule of Go's standard library).

- **Team scopes (policy, steps 6/6b).** With a team in `apply`, the host passes
  the authorized scopes in `Input.NetScope`
  (`plugincontract/contract.go:389-415`); the SDK applies them inside the Dialer
  and the proxy applies them to CONNECT/forward (`proxy.go:78-84`,
  `ProxyOptions.Scope`). This too lives inside netguard: a plugin that does
  networking outside netguard is not affected.

### 1.3 `raw_network` plugins do not go through netguard

Plugins that open sockets themselves are declared `RawNetwork`
(`plugincontract/contract.go:178-188`) and are **not covered** by netguard or by
the proxy. The execution's scopes do not apply to their connections:

- `nmap-scan` (`plugins/nmapscan/main.go:77,80,84`): `Requires: ["nmap"]`,
  `RawNetwork: true`. nmap opens the sockets itself and does not speak HTTP.
- `lan-discovery` (`plugins/landiscovery/main.go:93,105-116`): **UDP** probes to
  NBNS (137), mDNS (5353), SSDP (1900), WS-Discovery (3702) with `net.ListenUDP`;
  it requests `CAP_NET_BIND_SERVICE` for port 137. `RawNetwork: true`.
- `hello-scan` (`plugins/hello_scan/main.go:49-52`): direct `net.DialTimeout`,
  `RawNetwork: true`.
- `nuclei-scan`: uses the proxy, but the "network" templates still go out around
  it.

Today the policy covers them **only** with **preventive target checking**
(`services/policy/bersagli.go`, scopes of steps 6/6b): in `apply` the node
starts only if all declared targets are within the scopes, the collection is
complete and there are no ambiguous values; otherwise it is denied
(`pluginhost/registry.go:248-255`, rule `bersagli:fuori-da-netguard`). It is a
**static, pre-execution** check: it does not stop a redirect, a DNS that changes
its answer, a target decided at runtime inside the tool, or a malicious plugin
that ignores the targets. A known limitation, documented in
[DESIGN-POLICY.md §9](DESIGN-POLICY.md) and in [SECURITY.md](SECURITY.md) (S8).

### 1.4 How the host runs in Docker (real privileges)

`docker-compose.yml:56-78`: the server is **root in the container** but with
`cap_drop: ALL` and only `cap_add`:

| Capability | What it is for (`docker-compose.yml:58-63`) |
|---|---|
| `SYS_ADMIN` | mount/PID/IPC/UTS namespaces, mounting `/proc`, writable cgroup |
| `SYS_CHROOT` | `chroot` into the rootfs |
| `SETUID` / `SETGID` | switch to `PLUGIN_UID`/`PLUGIN_GID` (nobody) |
| `KILL` | terminate plugins, which run under a different uid |

- **`NET_ADMIN` and `NET_RAW` are NOT present** (`docker-compose.yml:67-68`, the
  two `cap_add` entries are commented out, to be enabled only if an administrator
  grants the capability to a plugin). `entrypoint.sh:174-187` checks at startup
  only `SETGID SETUID KILL SYS_CHROOT SYS_ADMIN`; it does not require
  `NET_ADMIN`.
- `security_opt: no-new-privileges:true`, `apparmor:unconfined`,
  `cgroup: private` (`docker-compose.yml:69-78`).
- `PLUGIN_*`: `PLUGIN_MEMORY_MB`/`PLUGIN_CPU_SECONDS`/`PLUGIN_FILE_SIZE_MB`,
  `PLUGIN_MAX_PIDS`, `PLUGIN_CGROUP_PARENT`, `PLUGIN_SECCOMP`
  (`pluginhost/sandbox.go:131-151`); `PLUGIN_NETGUARD_PROXY` turns the proxy off
  (`pluginhost/netproxy.go:30-39`); `PLUGIN_ALLOW_UNSANDBOXED` admits plugins
  without a rootfs (`services/plugins/service.go:96-119`, development only).
- **DNS in the container**: with `docker compose` the resolver is Docker's
  embedded `127.0.0.11`; `entrypoint.sh:253-268` copies `resolv.conf`/`hosts`
  into every rootfs at each startup. This address **lives in the container's
  netns**: in a separate netns it is not reachable (see §5).

> **Note for those working on macOS.** Namespaces, netns, veth, `nft`,
> `/dev/net/tun` and seccomp **do not exist / cannot be verified on macOS**:
> there the cloneflags are no-ops (`namespace_other.go`), and so are rlimit and
> seccomp. Every option in this design **must be tried on Linux/Docker** (CI or a
> Linux host), not on the development Mac.

---

## 2. Requirements and constraints

### 2.1 Required privileges

| Operation | Privilege | Does the host have it today? |
|---|---|---|
| Create a netns (`CLONE_NEWNET` or `unshare`) | `CAP_SYS_ADMIN` | **Yes** |
| Enter a netns (`setns`) | `CAP_SYS_ADMIN` | **Yes** |
| Bring `lo` UP in the netns, create/configure `veth`, assign IPs, routes | `CAP_NET_ADMIN` | **No** |
| Write `nft`/`iptables` rules (REDIRECT/TPROXY/NAT) in the netns | `CAP_NET_ADMIN` | **No** |
| `TPROXY` (`IP_TRANSPARENT`) | `CAP_NET_ADMIN` (+ `CAP_NET_RAW` for non-local bind) | **No** |
| `slirp4netns`/`pasta` tap | `/dev/net/tun` in the container | **No** (not exposed) |
| Raw sockets / SYN scan / nmap `-O` inside the netns | `CAP_NET_RAW` | **No** |

**Conclusion on privileges.** Any approach that gives connectivity to a separate
netns requires **`CAP_NET_ADMIN`** — even just bringing `lo` up needs
`CAP_NET_ADMIN`. The only way to have `CAP_NET_ADMIN` *inside the netns*
**without** a real privilege is to use a **user namespace** (`CLONE_NEWUSER`),
which however the current model deliberately avoids in order to be able to
chroot (`namespace_linux.go:14`). Hence the main fork (§4).

### 2.2 What the container needs and the impact on the "unprivileged host" model

- **Add `CAP_NET_ADMIN`** to the container's `cap_add`. Marginally the cost is
  contained: the container **already has `CAP_SYS_ADMIN`**, strictly more
  powerful; `NET_ADMIN` does not widen the surface beyond what `SYS_ADMIN`
  already allows. But it breaks the message "the server has only sandbox
  capabilities" and must be documented in `DOCKER.md`/`MESSA-IN-PRODUZIONE.md`.
- **`/dev/net/tun`** is needed only for the userspace options (slirp/pasta): it
  is an additional device to expose (`devices:` in compose) — a further
  exception.
- In both cases the model stays **no `--privileged`**: a targeted capability is
  added, not full privilege.

### 2.3 Impact on chroot and user namespace

- The netns must be set up **by the host before the plugin exec**, because
  seccomp (`seccomp_linux.go:56-57`) denies the plugin
  `CLONE_NEWNET`/`unshare`. The natural point is: `CLONE_NEWNET` in the
  cloneflags (`namespace_linux.go`) for the trampoline, then — *still as root, in
  the trampoline, before `dropPrivileges`* — configuring the netns
  (lo/veth/nft), and only afterward chroot, drop and seccomp as today
  (`exec_linux.go:114-154`).
- **If `CLONE_NEWUSER` were adopted** (to get `NET_ADMIN`-in-the-netns for free
  and run slirp/pasta "rootless"), **the current chroot breaks**: uid/gid maps
  and the move from `chroot` to `pivot_root` inside the user ns would be needed.
  It is a sandbox rewrite, not an addition — to be evaluated separately.
- The netns **must not interfere** with the existing mount/PID/IPC/UTS: it is
  orthogonal, only a flag and a setup phase are added.

### 2.4 Not verifiable on macOS

To reiterate: the entire feature is Linux-only and **must be tested on
Docker/Linux** (see §4.3). On macOS the current behavior remains (netns no-op).

---

## 3. Implementation options

For each one: how the exit is forced through the proxy alone, impact on
RAW/UDP, privileges, complexity, verifiability.

> **Preamble on the "RAW cost" for nmap.** `nmap-scan` runs as `nobody`
> **without `CAP_NET_RAW`**: already today nmap falls back to the **connect scan
> (`-sT`)**, does no SYN (`-sS`) and skips `-O`. So "confining nmap via proxy"
> **does not take away SYN scan — which nmap does not do today anyway**; if
> anything it takes away the **UDP scan (`-sU`)** and raw host discovery. The
> plugin that really loses everything with the proxy alone is **`lan-discovery`**
> (UDP is its reason to exist) and any future plugin with `CAP_NET_RAW`.

### Option (a) — veth pair + `nft` transparent proxy in the netns

For each execution the host creates a netns, a `veth` pair (one end in the
container's netns, one in the plugin's netns), assigns a /30, sets the default
route and installs in `nft` inside the netns: **REDIRECT/TPROXY of all TCP** to a
transparent listener the host keeps on the container-side veth end, which
recovers the original destination (`SO_ORIGINAL_DST`) and reopens it with
netguard's Dialer; **DNS UDP:53** to a controlled forwarder; **everything else
(other UDP, raw) DROP**.

- **Proxy-only exit**: guaranteed at the L3/L4 level — even a raw socket has
  nowhere to go (no route + `nft DROP`), and TCP is intercepted anyway.
  Non-cooperative.
- **RAW/UDP**: SYN scan and raw packets **dropped**; UDP scan **dropped**; TCP
  connect-scan **works** via transparent proxy. `nmap -sS/-sU/-O` KO,
  `nmap -sT` OK; `lan-discovery` (UDP) **KO**; `hello-scan` (TCP) OK;
  `nuclei-scan` HTTP OK, network templates KO.
- **Privileges**: `CAP_NET_ADMIN` (veth, nft, TPROXY). No `/dev/net/tun`.
- **Complexity**: **high** — netns+veth lifecycle per execution, `nft` rules, a
  new **L4 transparent listener** with `SO_ORIGINAL_DST` (new code, different
  from the existing HTTP proxy), DNS forwarder.
- **Verifiability**: Linux/Docker only.

### Option (b) — userspace networking (`slirp4netns` / `pasta`)

A netns with loopback only; the host launches `slirp4netns`/`pasta` attached to
the netns, which acts as a userspace TCP/IP stack and NATs to the outside through
a tap. To **force netguard**, slirp alone is not enough (it does egress, it does
not apply the rules): you point the netns default route at the IP where a
transparent proxy listens, or you combine it with `nft REDIRECT` as in (a).

- **Proxy-only exit**: slirp **does NOT guarantee it on its own** (it gives
  connectivity, not enforcement). It must be combined with interception → in
  effect (a) with a userspace stack instead of veth.
- **RAW/UDP**: slirp/pasta forward TCP and **UDP** (and emulate ICMP echo), but
  **not raw sockets**: `lan-discovery`'s UDP **might work** if it is not forced
  to HTTP, but SYN/raw stay KO. netguard enforcement on UDP is not native.
- **Privileges**: no real `CAP_NET_ADMIN` **only** inside a user namespace
  (otherwise it is still needed); requires **`/dev/net/tun`**.
- **Complexity**: **high** — an external dependency to package into the
  container, a supervisor process per execution, enforcement still to be added.
- **Verifiability**: Linux/Docker only; slirp's behavior must be validated.

### Option (c) — netns with loopback only + proxy bound to the plugin's netns

The host creates a netns with `lo` only (UP), **no route to the outside**. The
only exit is the **netguard proxy made to listen inside the plugin's netns**: the
host (it has `CAP_SYS_ADMIN`) does `setns` into the netns, opens the listener on
`127.0.0.1:<port>`, returns to its own netns; the listening fd stays bound to the
plugin's netns. The proxy accepts from the plugin's netns and **dials out from
the container's netns** (with netguard's Dialer). The plugin receives
`HTTP_PROXY=http://.../127.0.0.1:<port>` as today
(`Input.Proxy`/`ProxyEnv`). As an alternative to the TCP listener, a **unix
socket bind-mounted** into the plugin's mount ns (but few tools know how to use a
proxy over a unix socket).

- **Proxy-only exit**: **maximal** — no route exists; anything that is not the
  proxy has nowhere to go. Non-cooperative by construction.
- **RAW/UDP**: **everything that is not the proxy is dead** (no route): SYN, UDP,
  raw, ICMP → fail. Only HTTP/HTTPS via proxy (TCP connect). `nmap` only `-sT`
  via proxy; `lan-discovery` **KO**; `hello-scan` TCP only if routed to the
  proxy; network templates KO.
- **Privileges**: `CAP_SYS_ADMIN` (already present) for netns+`setns`+bind —
  **but bringing `lo` UP requires `CAP_NET_ADMIN`**. So: `CAP_NET_ADMIN` is
  needed at least once for `lo up`; no veth, no nft, no `/dev/net/tun`.
- **Complexity**: **medium** — netns + `setns` to bind the listener in the netns;
  no firewall rules; reuse of the existing HTTP proxy. DNS must be resolved via
  proxy (CONNECT with hostname) or with a forwarder on `lo`.
- **Verifiability**: Linux/Docker only.

### Option (d) — hybrid: proxy for non-raw, netns with per-scope `nft` for scanners

- **Non-`raw_network`** plugins (`http`, `notify`, `llm-router`, `reach`,
  `container-scan`, `nuclei-scan` HTTP): option **(c)** — netns with the proxy as
  the only exit. It is the strongest confinement and does not touch their
  capabilities (they are already HTTP).
- **Legitimate scanning `raw_network`** plugins (`nmap-scan`, `lan-discovery`):
  a netns **with real connectivity** (veth + NAT), but with `nft` rules that
  **allow only the authorized targets** — the **team scope translated into an
  `nft set`** (a named IP/port set derived from `services/policy/bersagli.go`),
  everything else DROP. This way nmap keeps SYN/UDP too (if granted
  `CAP_NET_RAW`) and `lan-discovery` keeps UDP, but **no connection can go
  outside the scope** — confinement becomes non-cooperative even **without going
  through the proxy**.

- **Scope-only exit**: L3/L4 enforcement via `nft`, the non-cooperative
  equivalent of preventive target checking (but applied to packets, not to the
  config).
- **RAW/UDP**: **preserved** for the scanners (SYN/UDP/raw ok toward the scopes);
  blocked out of scope. It is the only option that **does not degrade
  nmap/lan-discovery**.
- **Privileges**: `CAP_NET_ADMIN` (veth, nft, NAT); `CAP_NET_RAW` only for the
  plugins that already request it, unchanged from today.
- **Complexity**: **the highest** — two sandbox paths, scope→`nft set`
  translation, handling of DNS/names resolved at runtime (scopes are by name,
  `nft` works on IPs: see §5), rebuilding the set on every execution.
- **Verifiability**: Linux/Docker only.

### Summary comparison

| | Forced exit | nmap | lan-discovery (UDP) | Extra privileges | Complexity |
|---|---|---|---|---|---|
| (a) veth+nft→proxy | Yes (L3/L4) | `-sT` only | **KO** | `NET_ADMIN` | High |
| (b) slirp/pasta | Not on its own | `-sT` only\* | maybe via NAT\* | `/dev/net/tun`(+userns) | High |
| (c) lo-only + proxy | Yes (no route) | `-sT` only | **KO** | `NET_ADMIN` (lo up) | Medium |
| (d) hybrid (c)+nft-scope | Yes | full\*\* | **OK** (toward scope) | `NET_ADMIN` (+`NET_RAW` where already granted) | Max |

\* netguard enforcement not native. \*\* full only if granted `CAP_NET_RAW`;
otherwise it stays `-sT` as today, but confined to the scope.

---

## 4. Recommendation and phased plan

### 4.1 Recommendation

**Adopt hybrid (d), built on top of (c).**

- For **all non-`raw_network` plugins** the exit is the **proxy alone** in a
  **loopback-only netns (c)**: maximum confinement, reuse of the existing HTTP
  proxy, no loss of functionality (they are already HTTP).
- For the **`raw_network` scanning plugins** (nmap, lan-discovery) do not use the
  proxy — it would degrade their capabilities — but a **netns with `nft` that
  allows only the authorized scopes**: non-cooperative confinement that
  **preserves SYN/UDP/raw toward the targets** and blocks them outside.
- The trade-off should be made explicit and configurable per plugin (§4.2):
  whoever prefers simpler confinement can force the scanners onto the proxy too
  (losing UDP), whoever wants full scanning uses the per-scope `nft` branch.

Rationale: (c) alone breaks `lan-discovery` and the UDP scan; (a) adds a new L4
transparent proxy with no advantage over (c) for non-raw; (b) adds an external
dependency and `/dev/net/tun` without providing enforcement. (d) is the only one
that closes the `raw_network` hole **without** turning the scanners off, at the
price of more code — acceptable because it is incremental on top of (c).

### 4.2 Rollout flags

- **`PLUGIN_NETNS`** (global): `off` (initial default → current behavior, shared
  netns), `on` (enables the per-execution netns). Automatic fallback to `off`
  with a log if `CAP_NET_ADMIN` is missing / the kernel is not suitable (as
  `entrypoint.sh` does today for the cgroup, `:243-248`).
- **Per-plugin switch** (manifest + administrator override): a non-raw plugin
  uses branch (c); a `raw_network` plugin chooses between `netns=proxy` (force
  proxy, loses UDP) and `netns=ambito` (the `nft` branch, default for scanners).
  Bound, like the capabilities, to the binary's checksum
  (`pluginhost/registry.go:45-48`, `Binario`).
- The capability check in `entrypoint.sh:174-187` must be extended to
  `NET_ADMIN` **only** when `PLUGIN_NETNS=on`.

### 4.3 Phases

1. **Foundations (c), behind a flag.** `CLONE_NEWNET` in the cloneflags when
   `PLUGIN_NETNS=on`; netns setup in the trampoline before chroot/drop/seccomp
   (`exec_linux.go`); `lo up`; netguard proxy made to listen in the plugin's
   netns via `setns`. DNS resolved by the proxy (CONNECT). Applied **only to
   non-raw plugins**; the `raw_network` ones stay on the current behavior until
   phase 3 is ready.
2. **DNS/edge in the netns.** DNS forwarder on `lo` or resolution via proxy;
   IPv6/MTU handling; netns cleanup (§5). Verification in Linux CI.
3. **Branch (d) for scanners.** Netns with veth+NAT; scope→`nft set` translator
   from `services/policy/bersagli.go`; path for nmap/lan-discovery.
4. **Default on.** After a period in `register`/opt-in, make `PLUGIN_NETNS`
   default to `on` in the image, with fallback.

### 4.4 Verification in CI / Docker-Linux

- Smoke test in the container (on the model of `scripts/docker-smoke.sh` and of
  the `web` service in `docker-compose.yml:145-149`): a plugin that tries to exit
  **outside** the proxy/scope must **fail** (no route / `nft DROP`), one that
  goes through the proxy must succeed.
- Test that a raw/UDP socket inside the netns reaches nothing (branch c).
- Test that nmap/lan-discovery reach a target **in** scope and not one **out** of
  scope (branch d).
- Non-regression test: with `PLUGIN_NETNS=off` everything stays as today.
- Everything runs **on Linux/Docker in CI**, not on macOS.

---

## 5. Risks, edge cases, what stays out

- **DNS inside the netns.** With compose the resolver is `127.0.0.11`, which
  lives in the container's netns and is **not reachable** from a separate netns
  (`entrypoint.sh:253-268`). Branch (c): the tools **must not resolve on their
  own** — the HTTP tools that do CONNECT pass the name to the proxy, which
  resolves on the container side; whoever resolves on their own (trivy, nmap)
  needs a **DNS forwarder on `lo`** or a `resolv.conf` pointing at the gateway
  (branch d). To be decided.
- **Resolution and name-based scopes.** Team scopes are **by name**, not by IP
  ([DESIGN-POLICY.md §9, "DNS"](DESIGN-POLICY.md)): `nft` works on IPs.
  Translating name→IP at runtime reopens the DNS-rebinding risk that netguard
  closes today by checking the resolved IP at connect time. In branch (d) it must
  be handled (resolution at setup + refresh, or staying on netguard for names).
- **IPv6.** A new netns has no IPv6 unless configured: good for blocking
  `fd00:ec2::254` (metadata v6), but legitimate IPv6 targets require explicit
  configuration (addresses, routes, `nft` v6).
- **MTU.** veth and tap may have a different MTU from the container's interface
  (path MTU, Docker overlay): a wrong MTU = connections that stall on large
  packets. Align with the container.
- **Performance.** Setting up/tearing down a netns per execution costs
  (creation, `setns`, configuration): acceptable for nodes that last seconds, to
  be measured for workflows with many iterations. The userspace stack (b) adds
  per-byte overhead; the transparent proxy (a) adds a hop.
- **Netns cleanup at end of execution or on crash.** Use an **anonymous netns
  bound to the process** (created via `CLONE_NEWNET`): it disappears by itself
  when the last process exits — no leak on crash. Avoid *named* netns
  (`/run/netns/...`) that must be removed by hand. The container-side `veth` end
  and the `nft` rules of branch (d) **must instead be removed explicitly**: an
  idempotent teardown is needed, also on the kill path
  (`subprocess_runner.go:574-596`, `kill`), coordinated with the cgroup already
  handled there (`registry`/`attachCgroup`).
- **Fallback and fail-closed.** If the netns is not prepared, today a plugin with
  a rootfs **does not start** if the privileges are missing
  (`subprocess_runner.go:366-372`): with `PLUGIN_NETNS=on` it must be decided
  whether to **fail** (fail-closed, consistent with security) or **fall back** to
  the current behavior with a log (like the cgroup). Recommended: fail-closed for
  plugins marked "requires netns", fallback with a warning otherwise.

### What stays out (non-goals of this design)

- Network confinement **outside Linux** (macOS/Windows): stays a no-op.
- Rewriting the sandbox toward **user namespace + `pivot_root`** (needed if you
  want `NET_ADMIN`-in-the-netns without a real capability): it is a project of
  its own (§2.3).
- Rate limiting / traffic shaping of plugins.
- The chained **mandatory corporate proxy** (today handled by turning the
  netguard proxy off, `netproxy.go:26-29`): its interaction with the netns is to
  be defined.
- Plugins **without a rootfs** (`PLUGIN_ALLOW_UNSANDBOXED`): out of scope, as they
  already run today without strong isolation.

---

*Main references cited:* `pluginhost/namespace_linux.go`,
`exec_linux.go`, `seccomp_linux.go`, `sandbox.go`, `capability.go`,
`capability_linux.go`, `netproxy.go`, `registry.go`, `subprocess_runner.go`;
`plugins/netguard/{netguard,proxy}.go`; `plugincontract/contract.go`;
`plugins/{nmapscan,landiscovery,hello_scan}/main.go`; `docker-compose.yml`,
`docker/entrypoint.sh`; `docs/DESIGN-POLICY.md §9`, `docs/SECURITY.md` (S4, S8).
