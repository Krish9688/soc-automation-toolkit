<p align="center"><img src="assets/logo.svg" alt="Vulnerability Flow shield and connected-node logo" width="560"></p>

# Wazuh → n8n → DFIR-IRIS vulnerability management

<p align="center">
  <img src="https://img.shields.io/badge/release-0.1.0--rc.1-14532d" alt="Release candidate 0.1.0-rc.1">
  <img src="https://img.shields.io/badge/status-TEST%20import%20pending-1b6b4a" alt="TEST import pending">
  <img src="https://img.shields.io/badge/workflow-94%20nodes-14532d" alt="Workflow has 94 nodes">
  <img src="https://img.shields.io/badge/license-not%20chosen-1b6b4a" alt="License not chosen">
</p>

> **Release candidate, not production validated.** Local structural and syntax checks passed. Isolated TEST import and a bounded production canary remain pending. Do not activate the imported schedule or aim a test at production systems.

This project packages an n8n workflow that turns Wazuh vulnerability observations into package-scoped DFIR-IRIS cases and maintains Google Sheets registries for cases, assets, findings, CVE selection, and timeline identity. The published JSON is a **sanitized template**, not a configured deployment.

## At a glance

![Architecture: Wazuh, n8n, DFIR-IRIS and five Google Sheets registries](assets/architecture.svg)

The current graph retrieves vulnerability records from the **Wazuh Indexer using Basic Auth**. A Wazuh Manager login node exists, but its JWT is not used by the downstream vulnerability scroll. n8n stores credentials for Wazuh, DFIR-IRIS, and Google Sheets; no credential values belong in the export. See [architecture and lifecycle](docs/architecture.md).

## What the workflow does

1. Schedule → configuration → Wazuh Indexer scroll → normalize Critical/High findings.
2. Group by package, including registered packages with no current Critical/High finding; process packages serially.
3. Resolve or create an IRIS case, synchronize case-scoped assets, and reconcile findings by `case_id::host::cve`.
4. Reuse or create selected CVE IOCs (up to ten per case), update the **case-level** primary overview event, and write separate lifecycle events when warranted.
5. Refresh the workflow-owned summary/evidence and five Sheet registries, then reach `All Packages Synced`.

Exact all-severity and Wazuh alert queries help assess missing tracked findings. Disappearance from a Critical/High subset is **not** remediation proof. Wazuh `Solved` is labelled *Wazuh-reported resolved*, not verified patch success. The normal package loop is unbounded without a temporary canary guard.

![Eight-stage logical workflow map](assets/workflow-overview.svg)

See the [visual guide and key-node settings cards](docs/workflow-visual-guide.md) for branch structure, verified settings, and the limits of what the screenshots show.

## Versions and compatibility

| Component | Version / interface | Evidence status |
| --- | --- | --- |
| Project package | `0.1.0-rc.1` | Proposed release candidate; no GitHub Release published |
| Workflow export | 94 nodes, 110 connections, 37 Code nodes; no top-level schema version | Verified in sanitized JSON |
| n8n | `2.39.6` | Observed in original environment; not a declared minimum |
| n8n Code node / JavaScript | Code node `typeVersion: 2`; server JavaScript runtime version unknown | Verified node schema; runtime requires verification |
| Wazuh Manager and API | `4.14.7` | Confirmed; no RC-build claim |
| Wazuh Indexer / OpenSearch compatibility | `7.10.2` | Observed from Indexer `GET /`; not Wazuh product version |
| DFIR-IRIS | `2.4.29` | Observed in installed UI; endpoint support is version-specific |
| Google Sheets n8n node | `typeVersion: 4.5` | Verified in export; Google Sheets API/server version unknown |
| Node.js for local validation | `22.23.3` | Observed on preparation host; n8n server Node.js version unknown |
| Local preparation OS | macOS `27.0` | Observed on preparation host; server OS unknown |

These are observations of one installation, **not** general compatibility guarantees. Verify your installed APIs and node versions before use.

## Repository contents

| Path | Purpose |
| --- | --- |
| [`workflows/vulnerability-management.template.json`](workflows/vulnerability-management.template.json) | Sanitized inactive-workflow template |
| [`docs/architecture.md`](docs/architecture.md) | Actual data flow and design boundaries |
| [`docs/workflow-visual-guide.md`](docs/workflow-visual-guide.md) | Workflow and node-setting diagrams, with evidence limits |
| [`docs/configuration.md`](docs/configuration.md) | Credentials, Sheet setup, and import steps |
| [`docs/google-sheets-schema.md`](docs/google-sheets-schema.md) | Exact empty-registry headers |
| [`docs/testing.md`](docs/testing.md) | Isolated checks and canary gate |
| [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) | Safe reporting and contribution expectations |

## Install and configure

1. Create a **dedicated TEST spreadsheet** using [the exact headers](docs/google-sheets-schema.md) and dedicated TEST IRIS resources.
2. Import the [workflow template](workflows/vulnerability-management.template.json) into a **new, inactive** n8n workflow. Do not enable its schedule.
3. Replace `Config` placeholders, Google Sheets document IDs, and placeholder credential references. `0` numeric IRIS IDs are placeholders, not functional defaults.
4. Review endpoints, tab mappings, pagination, and TLS settings against your installed services. Do not disable certificate verification broadly.
5. Follow the [configuration guide](docs/configuration.md) and [isolated test plan](docs/testing.md) before production consideration.

`.env.example` lists configuration categories only; the workflow does **not** read those variables automatically. Secrets belong in n8n credentials, never in workflow JSON or GitHub.

## Security and release gates

- Do not upload production exports, execution data, customer records, internal URLs/IPs, tokens, or Sheet IDs. See [security reporting](SECURITY.md).
- n8n “Success” can hide a zero-item branch. Verify physical Sheet rows, IRIS objects, and the final node after each test.
- A production canary needs an approved package scope, fresh durable-state snapshot, and a fail-closed guard **before** the package loop. Do not run the normal unbounded workflow as a canary.
- **TLS review required:** the saved template has `allowUnauthorizedCerts: true` on 22 HTTP nodes. This bypasses certificate verification; review and correct trust settings in an isolated TEST clone before execution. This documentation PR does not change those nodes.
- The source draft was inactive. This package has not passed an isolated import or bounded canary. **It is not stable or production validated.**

## Troubleshooting

| Symptom | First check |
| --- | --- |
| n8n reports “Success” but stops early | Branch item counts, empty Google Sheets reads, loop completion, and `All Packages Synced` |
| IRIS request returns non-2xx or non-JSON | Installed endpoint, credential permissions, and response completeness; stop before writes |
| Finding updates the wrong host | Physical `Finding_Ledger` rows and unique `finding_key`; do not rerun until reconciled |
| Asset or IOC appears in the wrong case | Case-scoped ID lookup and registry state; stop on foreign-case association |

## Contribute and report problems

Use the [contribution guide](CONTRIBUTING.md) for PRs and [issue templates](.github/ISSUE_TEMPLATE) for non-sensitive reports. For vulnerabilities, follow [SECURITY.md](SECURITY.md); never post secrets or infrastructure details in public issues.

## License and roadmap

No license has been chosen yet; public visibility alone does not grant reuse rights. License selection, isolated TEST import, bounded production canary, and any stable release remain separate decisions. No release tag or stable GitHub Release is published.
