# 8. Best practices

A plugin receives input from whoever writes the workflow, from CSV rows, from
responses of scanned services: none of this is trusted. And it runs inside a
scanner that has access to the internal network. The rules below come from the
bundled plugins and from the points raised in the security review
([../SECURITY.md](../SECURITY.md)).

## Validate input and set caps

The host does not validate the config against `ConfigSchema`. Every field must
be checked in `Execute`.

- **Types and shape.** A target is an IP, a hostname or a CIDR, not just any
  string: validate it with a regex or with `net/netip`. A value on the input
  port may be of a different type than the one expected.
- **Explicit caps, with an error.** An out-of-range value is rejected, not
  silently clamped: whoever wrote `concurrency=100000` must know that is not
  what they get. From `plugins/portscan`:

  ```go
  func verificaLimiti(cfg config) error {
  	if cfg.Parallelismo > maxParallelismo {
  		return fmt.Errorf("concurrency %d oltre il massimo (%d)", cfg.Parallelismo, maxParallelismo)
  	}
  	if cfg.Ritentativi < 0 || cfg.Ritentativi > maxRitentativi {
  		return fmt.Errorf("retries %d fuori scala (0-%d)", cfg.Ritentativi, maxRitentativi)
  	}
  	if cfg.TimeoutMs > maxTimeoutMs {
  		return fmt.Errorf("timeout_ms %d oltre il massimo (%d)", cfg.TimeoutMs, maxTimeoutMs)
  	}
  	return nil
  }
  ```

- **Caps on everything that grows**: number of targets (`nmap-scan` accepts at
  most 65536 addresses), number of ports, concurrency, retries, timeout, bytes
  read from the network (`io.LimitReader`, `http` reads at most 4 MiB), bytes
  read from an external command (`nmap-scan` reads at most 64 MiB of XML),
  lines and lines of output. Keep the host's limits in mind: 32 MiB per
  response, 512 MiB of memory, 60 s of CPU, 4096 open files.
- **Read one byte past the cap** to tell "exactly the maximum" from "more",
  and fail instead of truncating: a silently truncated JSON reaches downstream
  as broken data, or worse as partial data believed to be complete.
- **Unknown fields** in the config: the skeleton rejects them
  (`DisallowUnknownFields`), so a typo does not slip by unnoticed.
- **Put the limits in the schema too** (`maximum`, `enum`) as documentation
  for whoever uses the console, knowing that nobody enforces them in the
  plugin's place.

## No free-form arguments to external tools

A plugin that launches a tool (`nmap`, `nikto`, `testssl`) does not expose an
"extra arguments" box. From `plugins/nmapscan`:

> No arbitrary argument passes from the configuration to the command line:
> the options are typed and every value that ends up in argv is validated.
> nmap has dozens of flags that write files, run NSE scripts and change the
> target; an "extra args" box in the GUI would make all of them reachable by
> anyone who can edit a workflow.

In practice:

- every tool option you need becomes a typed field of the config
  (`detect_versions: bool` → `-sV`, `timing: int 0-5` → `-T4`);
- every value that ends up in argv passes through a regex that allows only its
  own shape. A target must never start with `-`, otherwise it is an option:
  `"-oN /etc/passwd"` arriving from a CSV row;
- `exec.CommandContext(ctx, "nmap", args...)`, never a shell (`sh -c`), never
  string concatenation;
- the tool's stdout and stderr are captured with a bounded buffer (stdout is
  the protocol channel) and, when the cap is exceeded, the tool is terminated
  instead of being left blocked on the pipe;
- the tool goes in `Requires` and in the rootfs, it is not looked up on the
  host.

## Errors without secrets or URLs

The error message ends up in the run history, in the API response and in the
logs. It must not contain:

- **full URLs**: the path and query of a webhook often contain the token.
  `netguard.Oscura(url)` reduces it to `schema://host`, `netguard.SenzaURL(err)`
  strips the URL from `net/http` errors, which report it in full;
- **values of environment variables**, authentication headers, passwords: cite
  the variable's name, not its content;
- **whole response bodies**: at most a short excerpt (`http` reports 300
  characters of it), and only if it cannot contain sensitive data;
- **raw command output**: the first line of stderr is enough to diagnose.

The same applies to stderr (it ends up in the logs) and to `Render`/`Data`
(they end up in the database and in the downstream notifications). An error
should be phrased for whoever caused it: `host mancante: indicalo in
configurazione o collega un nodo a monte`, not `nil pointer`.

## Idempotence and determinism

- `Manifest()` always identical, with no side effects: it is called at every
  process startup and restart.
- `Execute` with the same input must give the same result when the observed
  state has not changed. Sort the lists (ports, records, headers) before
  emitting them: a different order on every run makes the `baseline-diff` and
  `expect` comparisons useless.
- Stable finding keys ([03-findings.md](03-findings.md)), no timestamps or
  counters in the identity.
- No in-memory state between one call and the next: the process may have been
  restarted, and the same plugin serves different workflow nodes. No files in
  the rootfs's `/tmp` to rely on: it is shared and persists.
- An observation-only plugin does not modify the target. If it must
  (`exploit` category), it says so in the description and does it only on an
  explicit request from the config.
- If the check was not possible, an error; not an empty list of findings,
  which would close them all.

## Performance

- **Honor `ctx`** in every blocking operation (`DialContext`,
  `NewRequestWithContext`, `CommandContext`) and give yourself your own
  timeout from the config, shorter than the node's (10 minutes by default): in
  the subprocess runtime it is the only way to answer with an error instead of
  being killed.
- **Bounded concurrency**: a pool with a cap (`port-scan` uses 64 by default,
  at most 1024), never one goroutine per element without a limit. Every
  connection is a descriptor, and the cap is 4096.
- **One call at a time per process**: two nodes of the same plugin in the same
  run wait for each other. A slow plugin slows down every workflow that uses
  it. The concurrency goes inside the single `Execute`.
- **Cumulative CPU**: 60 s for the lifetime of the process. A heavy analysis
  (parsing huge XML, cryptography in a loop) gets the plugin killed after a
  few calls. Better to narrow the input.
- **Proportionate output**: each node's data stays in memory until the end of
  the run, is saved in the database and passed downstream (at most 1000
  iterations). Put in `Data` what the downstream nodes need, not every byte
  read; `Render` is for the user, not a second data channel.
- **Iterate with `Items`** instead of writing loops inside the plugin, when
  the downstream subgraph must handle one element at a time: errors and
  results stay per element.
