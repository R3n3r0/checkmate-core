# Workflow Hub

The Workflow Hub is a page in the console that lists ready-made **playbooks** —
complete workflows you can add with one click and then run, schedule or edit.
It turns the blank canvas into a running workflow in seconds.

## Using it

Open **Workflow Hub** in the sidebar, pick a playbook and click **Use**. It is
imported as a new workflow and opens in the editor, where you can tune it, run it
against your assets, or put it on a schedule.

The free, built-in playbooks:

- **Web quick check** — HTTP headers, common misconfigurations and the
  declarative detection engine against a web target.
- **Host & port recon** — port scan, service banners and TLS check of a host.
- **Dependency & CVE sweep** — package inventory, OSV lookup and risk scoring of
  vulnerable dependencies.
- **Subdomain takeover hunt** — subdomain enumeration, dangling DNS and takeover
  checks.

## Playbooks are just files

A playbook is a JSON file in the `checkmate.workflow/v1` format (nodes + edges,
no database ids). Export any workflow with `GET /api/workflows/{id}/export`, keep
it under version control in **your own repository**, and import it anywhere with
`POST /api/workflows/import` (or from the console).

That means teams and developers can keep, version and share workflows from their
own repositories — including **private, proprietary ones** — independently of the
Hub. A playbook is portable across checkmate instances.

## Where playbooks come from

The Hub reads its catalog through a pluggable **source**, so it does not care
where a playbook lives:

- **Bundled** (this edition) — the free playbooks embedded in the binary.
- **Feed** (planned, commercial) — a curated remote catalog that can offer paid
  playbooks from a developer's or vendor's own repository.

Each entry carries a `source` and a `price`, shown on its card, so one Hub can
present the free built-in playbooks alongside a proprietary feed.
