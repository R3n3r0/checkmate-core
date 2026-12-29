---
name: New plugin proposal
about: Propose a new plugin before you build it (optional, but it saves rework)
title: "[plugin] "
labels: plugin
---

<!-- Reading docs/plugin-dev/README.md first will make this much easier. -->

## What the plugin does

<!-- One or two sentences. What problem does it check for, fetch, enrich, or
     report? -->

## Category

<!-- scan / recon / enrich / report / connector / … (see plugincontract/category.go) -->

## Inputs and outputs (ports)

- **Inputs:** <!-- e.g. responses (httpresponse), target (string) -->
- **Outputs:** <!-- e.g. findings (findings), responses (httpresponse) -->

## Effects

<!-- Which effects does it need? none / net:public / net:private / intrusive /
     secrets. If it does no I/O it can be effect-free (and could run as wasm). -->

## Runtime

- [ ] subprocess (default, isolated)
- [ ] `.so` (in-process, trusted — effect-free, hot paths)
- [ ] wasm (effect-free, any language)

## External dependencies

<!-- Does it wrap an external tool (Requires) or call a commercial API/feed?
     Note any per-use cost — that may make it a candidate for the commercial
     edition rather than the open core. -->

## Anything else

<!-- Prior art, a link to the spec/standard it implements, open questions. -->
