# constant

Category `transform`, binary `constant` (`plugins/constant`), subprocess
runtime. It opens no connections and has no secrets: a base rootfs is enough.

## What it does

It emits a fixed value written in the configuration. It has no inputs: it is a
starting point. It serves to:

- give a target to a scanner without writing it in the scanner's configuration
  (handy for reusing the same workflow by changing a single node);
- start from a list of hosts, which [split](split.md) turns into one pass per
  host;
- provide a reference value, such as the expected ports of a host for
  `baseline-diff`.

The `value` field is written as text. If the text is valid JSON it becomes the
corresponding structure (list, object, number); otherwise it stays text. So
`example.com` emits the text `"example.com"`, while
`["192.0.2.10", "192.0.2.11"]` emits a list.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `value` | text (multiline area) | — | Required. JSON or plain text |

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| output `out` | any | The configured value |

### Before and after

| `value` written in the form | Value emitted on `out` |
|---|---|
| `example.com` | `"example.com"` |
| `["192.0.2.10", "192.0.2.11", "192.0.2.12"]` | list of three strings |
| `{"host": "192.0.2.10", "expected": [22, 443]}` | object |
| `443` | the number `443` |

## Examples

A list of hosts, one scan per host, a report:

```
constant ──out──▶ split ──out──▶ port-scan ──findings──▶ collect ──out──▶ markdown-report
  value: ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
```

A domain as input to dns-mail:

```
constant (value: example.com) ──out──▶ dns-mail.domain ──findings──▶ markdown-report ──report──▶ notify
```

Expected ports of a host, compared with the open ones:

```
constant ──out──▶ baseline-diff.baseline        value: {"host": "192.0.2.10", "expected": [22, 443]}
port-scan ──open_ports──▶ baseline-diff.open_ports
baseline-diff ──drift──▶ alert ──alert──▶ notify
```

## Limits

- The value is static: it changes only by editing the workflow. For a list that
  lives elsewhere (a CMDB, a shared file) [http](http.md) is preferable.
- A text that happens to be valid JSON gets interpreted: `true`, `null` or
  `123` become boolean, null and number. To force text, write it in quotes:
  `"123"`.
- It is not the place for secrets: the value stays written in the workflow and
  appears in the run outcome.

## See also

[split](split.md) to iterate over a list, [csv](csv.md) for a list with
several columns, [merge](merge.md) to pair the value with another piece of
data.
