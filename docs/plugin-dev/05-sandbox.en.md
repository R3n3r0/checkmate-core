# 5. The sandbox

References: `pluginhost/exec_linux.go` (trampoline), `pluginhost/sandbox.go`
(`Limits`), `pluginhost/env.go`, `pluginhost/seccomp_linux.go`,
`pluginhost/rlimit_linux.go`, `pluginhost/cgroup_linux.go`,
`pluginhost/rootfs.go`, `scripts/plugin-rootfs.sh`, `plugins/netguard`.

Applies to the subprocess runtime. A `.so` has no sandbox
([04-runtimes.md](04-runtimes.md)).

## Two modes

| | Without rootfs | With rootfs |
|---|---|---|
| When | Plugin in `PLUGIN_DIR` without a rootfs of the same name, `trusted` plugin, development with `PLUGIN_ALLOW_UNSANDBOXED=1` | Always for an `untrusted` plugin installed via the API; always if the manifest has `Requires` |
| Filesystem | The host's, with the scanner's uid | Only the rootfs (chroot) |
| User | The scanner's | `PLUGIN_UID`/`PLUGIN_GID`, default 65534 (`nobody`), without capabilities (except those granted to the plugin, see below), `no_new_privs` |
| Namespaces (Linux) | None | mount, PID, IPC, UTS; private `/proc` |
| seccomp (Linux amd64/arm64) | No | Yes |
| rlimit (Linux) | Yes, applied with `prlimit` right after startup | Yes, applied before the exec |
| Environment | Filtered | Filtered |
| Network | The host's | The host's |

Without a rootfs a plugin reads the host filesystem with the scanner's
permissions (SQLite database, `.env`, keys): this is why the API rejects an
untrusted plugin without a rootfs.

## What happens at startup with a rootfs (Linux)

The host does not run the plugin right away: it runs a copy of itself (the
"trampoline") with markers in the environment, inside new namespaces. The
trampoline, in order:

1. sets the rlimits, while it is still root;
2. makes mount propagation private;
3. mounts `/proc` in the rootfs (`nosuid`, `nodev`, `noexec`), if `MountProc`
   (on by default);
4. does `chroot` on the rootfs and `chdir /`;
5. if the plugin is granted capabilities, drops all the others from the bounding
   set;
6. switches to `PLUGIN_UID`/`PLUGIN_GID` with empty supplementary groups, keeps
   only the granted capabilities (permitted, effective, ambient) and enables
   `no_new_privs`;
7. resets the parent death signal;
8. installs the seccomp filter;
9. runs `/plugin.bin` with the filtered environment, without the markers.

Before every startup the host copies the plugin binary into `/plugin.bin` inside
the rootfs (with a temporary `O_EXCL|O_NOFOLLOW` and a rename). The kernel
resolves the executable after the chroot: a binary that lives only on the host
would not be reachable.

The chroot and the namespaces require the host to run as root (or with
`CAP_SYS_ADMIN`). Without it, startup fails with an explicit error instead of
running the plugin without the promised isolation.

Outside Linux only the chroot remains (macOS, BSD), always as root; no
namespaces, rlimits, seccomp or `Pdeathsig`. On Windows a plugin with a rootfs
is rejected.

## What a plugin can and cannot do

| Can | Cannot |
|---|---|
| Open network connections to any destination (the network is the host's) | See the host's files outside the rootfs |
| Read the rootfs files readable by `nobody` | See or signal the host's processes |
| Write to the rootfs `/tmp` (1777) | Mount, unmount, do `chroot`, `unshare`, `setns`, `pivot_root` |
| Create processes and threads (with `PLUGIN_CGROUP_PARENT`, at most `PLUGIN_MAX_PIDS`) | `ptrace`, read the memory of other processes |
| Run the commands present in the rootfs | Load kernel modules, `kexec`, `bpf`, `perf_event_open`, `io_uring`, `userfaultfd`, keyring |
| Read the base variables and those in `PLUGIN_ENV_ALLOW` | Read the rest of the host's environment |
| | Change the time, hostname, swap, quotas; reboot the machine |
| | Regain privileges with a setuid binary (`no_new_privs`) |

Watch out:

- The rootfs is shared by all the plugins installed with the same rootfs name,
  and it persists: whatever a plugin leaves in `/tmp` is seen by the next run
  and by the other plugins of that rootfs. Do not leave sensitive data there,
  and do not trust what you find there.
- The network is not isolated (no `CLONE_NEWNET`): a plugin reaches the
  services listening on the host loopback and the internal network. This is
  intentional, because a scanner must reach the network; and it is the reason
  calls toward destinations chosen by the user go through netguard (below).
- `PATH` and `HOME` have the host's value, resolved inside the rootfs: `HOME`
  usually does not exist in there.

## seccomp

On Linux amd64 and arm64, with a rootfs, a BPF filter (denylist, not
allowlist) denies with `EPERM`:

- mount and namespaces: `mount`, `umount2`, `pivot_root`, `chroot`, `unshare`,
  `setns`, the new mount API (`fsopen`, `fsconfig`, `fsmount`, `fspick`,
  `move_mount`, `open_tree`, `mount_setattr`), `open_by_handle_at`,
  `name_to_handle_at`;
- `clone` with namespace flags (`CLONE_NEWUSER`, `NEWNS`, `NEWPID`, `NEWNET`,
  `NEWIPC`, `NEWUTS`, `NEWCGROUP`);
- `ptrace`, `process_vm_readv`, `process_vm_writev`;
- modules and kernel: `init_module`, `finit_module`, `delete_module`,
  `kexec_load`, `bpf`, `perf_event_open`, `io_uring_*`, `userfaultfd`,
  `keyctl`, `add_key`, `request_key`;
- machine state: `reboot`, `swapon`, `swapoff`, `acct`,
  `settimeofday`, `clock_settime`, `adjtimex`, `clock_adjtime`,
  `sethostname`, `setdomainname`, `quotactl`, `syslog`, `lookup_dcookie`,
  `vhangup`.

`clone3` replies `ENOSYS`: libc and the Go runtime fall back to `clone`, whose
flags the filter can read. A syscall from another ABI (i386 or x32 on
amd64) kills the process. A tool that needs one of the denied calls
does not work in the rootfs: `PLUGIN_SECCOMP=0` turns off the filter for
**all** plugins. On other architectures it must be turned off, otherwise plugins
with a rootfs do not start.

## Resource limits

| Limit | Default | Mechanism | Effect |
|---|---|---|---|
| Memory | 512 MiB (`PLUGIN_MEMORY_MB`) | `RLIMIT_DATA` | Allocations beyond it fail; a Go program dies with `out of memory` |
| CPU | 60 s cumulative per process (`PLUGIN_CPU_SECONDS`) | `RLIMIT_CPU` | The kernel kills the process, which restarts on the next call |
| Open files | 4096 | `RLIMIT_NOFILE` | `too many open files`: weighs on connection parallelism |
| File size | 1 GiB (`PLUGIN_FILE_SIZE_MB`) | `RLIMIT_FSIZE` | `SIGXFSZ` beyond it |
| Processes and threads | 256 | `pids.max` of a cgroup v2, only with `PLUGIN_CGROUP_PARENT` | `fork`/`clone` fail; without the cgroup there is no limit |
| Messages | 32 MiB | Reading stdout | See [04-runtimes.md](04-runtimes.md#limiti-dei-messaggi) |

`PLUGIN_MEMORY_MB`, `PLUGIN_CPU_SECONDS` and `PLUGIN_FILE_SIZE_MB` apply to
all plugins (0 = no limit) and to the commands they start, which inherit
the rlimits. External tools need them: nuclei, which loads the template
catalog at startup, dies before starting with 512 MiB and asks for about
1 GiB; the trivy database exceeds 1 GiB and downloading it fails with `file too
large`. The Docker image raises them to 2048 MiB, 600 s and 4096 MiB
([DOCKER.md](../DOCKER.md)).

`RLIMIT_DATA` and not `RLIMIT_AS`: at startup the Go runtime reserves a vast
virtual area that with `RLIMIT_AS` would make it die before starting.
`RLIMIT_NPROC` is not used: it counts processes per uid, and all the plugins in
the rootfs run as `nobody`.

### Per-plugin cgroup

To limit each plugin's processes and threads you need a cgroup v2 delegated to
the scanner. In cgroup v2 a node that contains processes cannot enable
controllers for its children, so the scanner must sit in a sub-cgroup of its own
and the plugins in another. An example with systemd (not verified on every
distribution), with `Delegate=yes` in the unit and this script as `ExecStart`:

```sh
#!/bin/sh
d=/sys/fs/cgroup/system.slice/checkmate.service
mkdir -p "$d/host" "$d/plugins"
echo $$ > "$d/host/cgroup.procs"          # the scanner leaves the service node
echo +pids > "$d/cgroup.subtree_control"  # now the node is empty: pids for host/ and plugins/
export PLUGIN_CGROUP_PARENT="$d/plugins"
exec /usr/local/bin/checkmate
```

The scanner enables `pids` in `plugins/` on its own, creates a `plugin-*` cgroup
at each plugin startup, with `pids.max` equal to `PLUGIN_MAX_PIDS`, and removes
it when the plugin ends. The plugin is born already in its cgroup
(`CLONE_INTO_CGROUP`, kernel 5.7 or later). If `PLUGIN_CGROUP_PARENT` is
set and the cgroup cannot be created, the plugin does not start.

## Environment and secrets

A plugin does not inherit the host environment. It receives only:

- `PATH`, `HOME`, `LANG`, `LC_ALL`, `TZ`, `TMPDIR`, if set on the host;
- `PLUGIN_SECRET_HOSTS`, the secret-host bindings (below);
- the variables listed in `PLUGIN_ENV_ALLOW`, comma-separated: exact
  names (`ANTHROPIC_API_KEY`) or prefixes with a trailing `*` (`NOTIFY_*`). A `*`
  on its own authorizes nothing.

The scheme for secrets (tokens, passwords, API keys) is the one used by `notify`
and `llm-router`:

1. the node config contains the **name** of the variable, never the value
   (the config is saved in the workflow and returned by the API);
2. the plugin reads the value with `os.Getenv(nome)`;
3. the operator authorizes the variable in `PLUGIN_ENV_ALLOW`.

```go
type config struct {
	// TokenEnv is the name of the environment variable holding the token.
	TokenEnv string `json:"token_env"`
}

token := os.Getenv(cfg.TokenEnv)
if token == "" {
	return plugincontract.Output{}, fmt.Errorf("variabile %s vuota o non autorizzata in PLUGIN_ENV_ALLOW", cfg.TokenEnv)
}
```

It is worth documenting a prefix of your own (`MYCHECK_*`) so that the operator
authorizes it without opening up anything else. The error message cites the name
of the variable, never the value.

**If the target host is chosen by the workflow** (a `base_url`, a
registry, the SSH server that arrives from the upstream node), the secret must
be bound to that host: otherwise whoever edits the workflow points the plugin at
a server of their own and receives the token. Before sending it you call
`plugins/segreti`, which reads the operator's `NOME@host` bindings from
`PLUGIN_SECRET_HOSTS`:

```go
if err := segreti.Legato(cfg.TokenEnv, baseURL); err != nil {
	return plugincontract.Output{}, fmt.Errorf("token_env: %w", err)
}
```

`host` can be a name, `host:porta` or a whole URL. Plugins that use
`plugins/consegna` have `consegna.SegretoPer(campo, nome, host)`, which reads
the secret and verifies the binding together. A secret that goes only to hosts
hardcoded in the code (a SaaS service's API) does not need it. In tests, a
`TestMain` can bind the package's variables with `NOME@*`, and a dedicated test
verifies the refusal without a binding. The allowed forms are in
[SECURITY](../SECURITY.md#legame-segreto-host).

## Outbound network: netguard

A plugin that opens connections toward destinations **chosen by whoever writes
the workflow** (a URL in config, a webhook, an endpoint to query) must
go through `plugins/netguard`. It is not optional: without it, anyone who can
edit a workflow reads the machine's credentials from the cloud metadata
(`169.254.169.254`) and reports their contents in the node's result.

```go
import "go-va-continous-scanner/plugins/netguard"

resp, err := netguard.Client(timeout).Do(req)
if err != nil {
	return plugincontract.Output{}, fmt.Errorf("chiamata a %s fallita: %w",
		netguard.Oscura(cfg.URL), netguard.SenzaURL(err))
}
```

What it does:

- it checks the **already-resolved** IP right before the connect (`net.Dialer.Control`):
  DNS rebinding and redirects toward a forbidden address are stopped,
  because every redirect redials;
- it always blocks link-local (`169.254.0.0/16`, `fe80::/10`), the known
  metadata addresses (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`)
  and their NAT64 equivalent;
- with `NETGUARD_BLOCK_PRIVATE=1` it also blocks loopback, private networks, CGNAT
  and `0.0.0.0/8`. The variable must be authorized in `PLUGIN_ENV_ALLOW`, otherwise
  the plugin does not see it;
- it follows at most 5 redirects;
- it ignores `HTTP_PROXY`/`HTTPS_PROXY`: with a proxy the check would see only
  the proxy's address;
- with the execution's authorized scopes (`Input.NetScope`, which the SDK
  sets on its own) it refuses, or in `registra` writes to the log, any connection
  toward a host outside them, comparing the name before resolving it
  ([02-contract.md](02-contract.md#ambiti-autorizzati-e-netguard)).

For non-HTTP TCP connections: `netguard.Dialer(timeout)`. To verify an
address already in hand: `netguard.Verifica(ip)`. Blocking errors
wrap `netguard.ErrBloccato` (`errors.Is`). `SenzaURL` strips the URL
from `net/http` errors, `Oscura` reduces a URL to `schema://host`.

The scan plugins (`port-scan`, `nmap-scan`) do not go through netguard:
reaching the internal network is their purpose, and they return only port
states, not contents. A plugin that **returns contents** read from a
destination chosen by the user (HTTP body, long banners) is in the other case.

`netguard` depends only on the standard library and on `services/policy` (which
is only standard library, to read the scope entries like the policy):
a plugin outside this
repository can carry a copy of it (see [07-packaging.md](07-packaging.md)).

## netguard proxy for external tools

A plugin that launches an external binary (trivy, nuclei, ZAP for
zap-baseline, in the future Chromium) does not control the connections that binary opens on its own: the
plugin's preventive check (`netguard.Verifica` on the resolved name before
launching it) does not see the redirects, the hosts to which a registry refers the
layers, or a DNS that changes its answer between the check and the use.

For these plugins the host starts a **local netguard proxy for each
execution**. The plugin requests it in the manifest:

```go
Manifest{
	Name:          "container-scan",
	Requires:      []string{"trivy"},
	NetguardProxy: true,
}
```

and receives the URL in `Input.Proxy`, which it hands to the tool:

```go
if in.Proxy != "" {
	if err := netguard.ValidaURLProxy(in.Proxy); err != nil {
		return plugincontract.Output{}, err
	}
	cmd.Env = append(cmd.Env, netguard.ProxyEnv(in.Proxy)...)
}
```

How it works:

- the proxy lives in the host process (`plugins/netguard/proxy.go`,
  started by `Registry.Execute`), listening on `127.0.0.1` with a random
  port. The plugin does not have a network namespace of its own, so it reaches
  it even from the rootfs;
- each execution has a random credential (`Proxy-Authorization: Basic`),
  compared in constant time: another process cannot use the proxy of
  someone else's execution. The URL (`http://checkmate:<token>@127.0.0.1:<porta>`)
  is a short-lived secret: it does not go into logs, results, findings or errors,
  and into argv only if the tool cannot read it otherwise (nuclei reads it
  from a file with `-proxy`);
- `CONNECT host:porta` opens a TCP tunnel (HTTPS and any protocol that
  uses it); cleartext requests with an absolute `http://` URL are forwarded
  without `Proxy-Authorization` or `X-Forwarded-For`. HTTPS without CONNECT and
  non-proxy requests are refused with 400;
- every connection goes through netguard's Dialer: the address is checked
  **after** the resolution done by the proxy, right before the connect. A
  forbidden destination receives **403** with the reason; at the end of the
  execution the host log reports the refused destinations as `host:porta`,
  never path or query;
- at most 64 simultaneous connections (beyond that: 503), 15 seconds to
  open one, a tunnel idle for 5 minutes in both directions is
  closed. At the end of the execution the host closes the proxy and the tunnels still open;
- the rules are the host's: `NETGUARD_BLOCK_PRIVATE` in the scanner's
  environment applies to the proxy even if it is not in `PLUGIN_ENV_ALLOW`;
- `Input.Proxy` is written only by the host: a value passed by the caller
  (`/api/plugins/execute`, an upstream node) is cleared, and a plugin without
  `NetguardProxy` receives nothing.

Limits:

- the proxy is **cooperative**: the tool uses it because the environment or a
  flag tells it to. A tool that ignores the proxy variables, or a
  protocol that does not go through an HTTP proxy (nuclei's `network`, `ssl` and
  `dns` templates), goes out directly. The plugin's preventive check
  remains necessary;
- requests toward `localhost` and `127.0.0.1` never go through the proxy
  (`net/http` rule for `HTTP_PROXY`): with `NETGUARD_BLOCK_PRIVATE` the
  preventive check refuses them;
- the proxy does not chain to a corporate proxy. Where needed,
  `PLUGIN_NETGUARD_PROXY=0` turns it off for all plugins, and the tools
  go back to doing their own networking with only the preventive check.

They are used by [container-scan](../plugins/container-scan.md) and
[iac-scan](../plugins/iac-scan.md) (always) and
[nuclei-scan](../plugins/nuclei-scan.md) (with `netguard_proxy`).

## Static binaries

In a base rootfs there is no libc. A dynamic binary does not start and the
loading fails with `handshake ... EOF`. For Go:

```sh
CGO_ENABLED=0 go build -o plugin ./plugins/mio
```

`install-repo` already compiles this way. With `CGO_ENABLED=0` Go's DNS resolver
is the pure one, which reads `/etc/resolv.conf`, `/etc/hosts` and
`/etc/nsswitch.conf`: the rootfs script copies them.

## Per-plugin capabilities

References: `pluginhost/capability.go`, `pluginhost/capability_linux.go`,
`services/plugins/capabilities.go`.

A plugin in the rootfs runs as `nobody`, without capabilities. Some network
checks need them: listening on a port below 1024 (NBNS on
137, for a LAN discovery) wants `CAP_NET_BIND_SERVICE`, a raw socket
(ICMP, ARP) wants `CAP_NET_RAW`. Before, the only way was `PLUGIN_UID=0`,
which makes **all** the server's plugins root with **all** capabilities.
Now the capability is given to the plugin that asks for it, and to no one else:

1. **the plugin declares it** in the manifest:
   `Capabilities: []string{"CAP_NET_BIND_SERVICE"}`. Declaring grants nothing;
2. **the host admits it**: only `CAP_NET_BIND_SERVICE` and
   `CAP_NET_RAW` are grantable. A manifest that asks for another one (`CAP_NET_ADMIN`,
   `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`…) does not install: they are capabilities
   with which you escape the sandbox;
3. **the administrator grants it**, after installation: from the console's
   Plugins page ("Requests: …") or with
   `PUT /api/plugins/:id/capabilities` `{"granted":["CAP_NET_BIND_SERVICE"]}`
   (admin only, in the audit log). The plugin reloads with the capability; if
   it does not start, the previous one stays and the grant is not saved. An empty
   list revokes it;
4. **the host applies it** only to a subprocess plugin with a rootfs, on Linux.
   In the trampoline the bounding set loses all the other capabilities; then the
   plugin switches to `PLUGIN_UID` keeping only the granted ones in permitted,
   effective and ambient (the only set that crosses the exec without file
   capabilities), and from there `no_new_privs` and seccomp as always. The trampoline
   verifies the result with `capget`. At the handshake, if the manifest does not
   declare a granted capability, the plugin stops.

The grant applies to the binary it was given to (the registered
checksum): a reinstallation, or a different binary at the same path,
restarts without capabilities and must be re-approved.

Without a grant the plugin runs like the others: it must work in a reduced
way (for example only unicast requests) or say in the `result` what is
missing, not fail.

The first bundled plugin that asks for one is
[lan-discovery](../plugins/lan-discovery.md): `CAP_NET_BIND_SERVICE` for
the passive listening of NBT-NS on 137. Without a grant the unicast probes and
the listening of LLMNR and mDNS (ports above 1024) work all the same; the
`result` says that NBT-NS listening did not start, and the `findings` output is
absent until the capability is granted or `nbns` is removed from
`passive_protocols`.

The host must have the capabilities it grants: in Docker they must be added to the
container (`cap_add: [NET_BIND_SERVICE]`, `NET_RAW`), otherwise the plugin
does not start with `la capability ... non è disponibile all'host`. Docker also lowers
`net.ipv4.ip_unprivileged_port_start` to 0 in the container's netns: there
port 137 opens even without a capability.

`PLUGIN_UID=0` remains for compatibility (nmap `-O`), but it applies to all
plugins: where a capability is enough, granting it to the single
plugin is to be preferred.

## Requires and rootfs preparation

`Manifest.Requires` declares the system commands the plugin needs. It is a
declaration, not a permission to install: the host installs nothing.

- A plain name (`nmap`) is looked up, executable, in `bin`, `sbin`,
  `usr/bin`, `usr/sbin`, `usr/local/bin`, `usr/local/sbin` of the rootfs.
- An absolute path (`/opt/tool/bin/tool`) is looked up as-is inside the
  rootfs.
- A name with `/` or `..` that is not absolute is never satisfied.
- If something is missing the plugin is not loaded:
  `il plugin "nmap-scan" richiede nmap, non presenti nel suo rootfs ...`.
  Without a rootfs a plugin with `Requires` never loads.

The rootfs is prepared with:

```sh
make rootfs NAME=base                           # base rootfs: /dev, /tmp, /proc, network. Enough for a static binary
make rootfs NAME=nmap-scan CMDS=nmap            # copies nmap, its libraries and data files
make rootfs NAME=tools CMDS="nmap curl" DATA=/usr/share/foo
```

`scripts/plugin-rootfs.sh` creates `PLUGIN_DEPS_DIR/<nome>` (default
`plugins/deps`) with:

- `/tmp` (1777), `/dev`, `/proc` (the mount point);
- `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, only if launched as
  root: without `/dev/null` a plugin that starts processes fails;
- copies of `/etc/resolv.conf`, `hosts`, `nsswitch.conf`, `services`,
  `protocols`: if the host resolver changes the rootfs must be regenerated;
- each command in `CMDS`, with the libraries indicated by `ldd`;
- the known data files: `/usr/share/nmap` for nmap, `/usr/share/nikto` and
  `/etc/nikto` for nikto, `/usr/share/nuclei-templates` for nuclei (the
  directory read by `nuclei-scan`);
- the paths in `DATA` (the script's `EXTRA_DATA` variable), for the
  tools the script does not know about.

The rootfs name allows letters, digits and `. _ @ -`, without starting with a
dot, up to 200 characters. The rootfs can also be populated in other ways
(`apk --root <dir> add`, the export of a container image, a tarball),
as long as the result is a self-contained tree. The files the plugin must
read must be made readable by `PLUGIN_UID`.

The rootfs is assigned:

- at installation via the API, with the `rootfs` field;
- in development, automatically, if in `PLUGIN_DEPS_DIR` there is a directory
  with the same name as the binary in `plugins/bin` (this is why the Makefile
  compiles `plugins/bin/nmap-scan` and the rootfs is called `nmap-scan`).

Some tools want root: nmap's OS detection (`-O`) needs
raw sockets. `PLUGIN_UID=0` leaves **all** the plugins in the
rootfs root, with root capabilities (chroot, namespaces, seccomp and
`no_new_privs` remain): it is an
operator's choice, to be avoided if the plugin can do without it.
