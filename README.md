# Wazuh → n8n → DFIR-IRIS vulnerability management

Release candidate `0.1.0-rc.1` (proposed; not published). This repository package is an importable **template**, not a configured deployment. The saved source workflow was inactive at internal version `f543814a-7320-4c8a-8e2b-957f6a42a3a2` on 2026-09-25. Its production canary had **not** run, and this template has not been imported or executed as a release package.

## What it does

The scheduled workflow reads Wazuh vulnerability information, groups findings by package, and synchronizes cases, assets, selected CVE IOCs, timeline events, summary/evidence, and Google Sheets registries in DFIR-IRIS. It uses Wazuh Indexer Basic Auth for vulnerability retrieval; the Manager login is present but its JWT is not used by the downstream vulnerability scroll path. Do not assume a Wazuh `Solved` alert proves a successful patch: the workflow labels that state “Wazuh-reported resolved.”

`workflows/vulnerability-management.template.json` contains the 94-node saved graph and its 110 connections. It intentionally excludes live destinations, credential IDs, instance metadata, pinned/execution data, backups, and operational evidence. The template retains the workflow's behavior but requires configuration before any safe execution.

## Prerequisites and versions

- n8n, Google Sheets OAuth credential, Wazuh Manager and Indexer access, and DFIR-IRIS API access.
- Observed in the original environment in September 2026: n8n `2.39.6`, DFIR-IRIS `2.4.29`, Wazuh Manager API `4.14.7 rc1`, and Indexer OpenSearch-compatibility version `7.10.2`. These are historical observations, not a current compatibility guarantee. Verify your installed versions and supported APIs before deployment.
- Prepare a dedicated spreadsheet with the five tabs and exact headers in [the registry schema](docs/google-sheets-schema.md). Do not point a test import at production registries.

## Import and configure

1. Import the JSON template into a **new, inactive** n8n workflow. Keep the schedule disabled while configuring and testing.
2. In `Config`, replace every placeholder URL/index/ID with values from your own environment. `0` numeric IDs are placeholders, not valid defaults. Use the installed DFIR-IRIS catalogs to select the appropriate customer, asset type, TLP, assignee, event category, and classification IDs.
3. Replace `REPLACE_WITH_GOOGLE_SHEET_ID` in all Google Sheets nodes. Review tab names and mappings against your dedicated spreadsheet.
4. Bind each `REPLACE_WITH_*_CREDENTIAL` reference to your n8n-managed Wazuh Basic Auth, DFIR-IRIS Bearer Auth, or Google Sheets OAuth credential. Never paste secrets into workflow parameters or this repository.
5. Review the schedule, endpoint TLS settings, pagination, API response shapes, and every write-capable node for your environment. Do not enable broad certificate-verification exceptions.

`.env.example` lists configuration categories for deployment planning; the workflow does not automatically read those environment variables. Configuration currently resides in its `Config` and Google Sheets nodes plus n8n credentials.

## Safe testing and deployment

Use an isolated workflow and TEST-only Sheet/IRIS resources first. Verify empty registry initialization, new/unchanged/remediated findings, cross-host CVE deduplication, IOC reuse, asset case-scoping, event identity, repeated identical execution, and final `All Packages Synced` execution by reading back durable state. A successful n8n execution status alone is insufficient.

The normal package loop is **unbounded**. Before any production run, reconcile an exact canary package and its case/asset/finding/IOC IDs, snapshot all potentially changed durable records, install and verify a fail-closed pre-loop scope guard, then test only that bounded package. Remove the temporary guard after a clean canary and require separate approval before activation. Preserve a complete pre-change workflow and sheet snapshot; never auto-delete DFIR-IRIS objects on rollback.

## Limitations and troubleshooting

- The source production draft is inactive and has not passed its production canary. No release-package import or live-system execution is claimed.
- Medium/Low vulnerabilities are used in exact confirmation, not automatically added to the primary Critical/High ingestion scope. Disappearance from a severity-filtered search is not remediation proof.
- If execution stops early with “Success,” inspect each branch's item counts and the final synchronization node; zero-item outputs can silently end a branch.
- If IRIS reads return non-2xx, non-JSON, or incomplete responses, stop before downstream writes; validate credentials, permissions, and endpoint compatibility.
- If a Sheets upsert changes the wrong host row, stop and inspect `finding_key` identity and the physical sheet before rerunning.

## Security and upgrades

The template contains no live credential values. Do not publish exports with execution data, pinned data, real spreadsheet IDs, internal URLs, customer/host records, or operational backups. `.gitignore` is defense in depth; scan every commit and existing repository history before publishing. Review upstream n8n/IRIS/Wazuh release notes and retest in isolation before upgrading; never overwrite an active workflow in place.
