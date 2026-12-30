# port-report

Category `healthcheck`, package `plugins/port_report`, binaries
`port_report` (subprocess) and `port_report.so` (in-process). It needs no
system commands and opens no connections.

## What it does

An example plugin that consumes the output of an upstream node: it takes a list
of open ports and writes a one-line summary of them, for example

```
3 porte aperte: [22 80 443]
```

It is meant to show a value being passed along a flow edge. Like
[hello-scan](hello-scan.md), the same source compiles both as a `.so` and as a
subprocess executable (`make plugins`).

## Configuration

None. The example config is `{}`.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `open_ports` | `portlist` | A list of ports, e.g. the `open_ports` output of hello-scan, port-scan or nmap-scan |
| output `summary` | `report` | The textual summary, with ports in ascending order |
| output `count` | `number` | How many ports |

The UI shows the summary text. It emits no findings.

## Examples

The same examples as the manifest: in the console, the plugin detail view lets
you apply its config to the node.

### Summary of the example flow with hello-scan

```json
{}
```

Connected to the `open_ports` output of [hello-scan](hello-scan.md): it is the
minimal flow, with two nodes and one edge.

```
hello-scan ──open_ports──▶ port-report
```

### Summary of port-scan's ports, to be notified

```json
{}
```

The `open_ports` output of [port-scan](port-scan.md) (or of
[nmap-scan](nmap-scan.md)) has the same shape. `summary` is a short piece of
text that `notify` delivers as-is.

```
port-scan ──open_ports──▶ port-report ──summary──▶ notify
```

## Limitations

- It accepts only a list of numbers. Data of another shape (for example the
  `result` of port-scan instead of `open_ports`) does not raise an error: the
  summary becomes "0 porte aperte: []". Always connect the `open_ports`
  output.
- Ports written as text (`"22"`) are ignored.
- The summary does not say which host it refers to.

## Security

- It opens no connections and reads no environment variables: it only
  processes the input data.
- As a `.so` it runs in the host process without a sandbox: load it only if
  signed and trusted.

## Related plugins

- [hello-scan](hello-scan.md): the other example plugin.
- [port-scan](port-scan.md), [nmap-scan](nmap-scan.md): they produce
  `open_ports` in the same shape.
- [baseline-diff](baseline-diff.md): to compare the ports against an expected
  set instead of summarizing them.
