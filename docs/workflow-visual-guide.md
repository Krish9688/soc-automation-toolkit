# Visual guide to the n8n workflow

These original, sanitized diagrams translate the four supplied panoramic n8n canvas screenshots into readable stages. The screenshots show the long left-to-right canvas and branch/loop arrangement, but **do not show readable node configuration panels**. Configuration notes below were checked against the saved, sanitized 94-node workflow JSON, not inferred from tiny screenshot labels. No raw screenshot is published.

![Eight-stage workflow overview](../assets/workflow-overview.svg)

The diagram is a logical map, not a claim that n8n places each of the 94 nodes in a straight line. The real graph has a scroll loop, per-package loop, asset and finding loops, guards, and branch rejoins. The final done output of `Loop Packages` reaches `All Packages Synced`.

![Six key-node configuration cards](../assets/key-node-settings.svg)

## Follow the real graph

| Stage | Key persisted nodes | What to inspect in n8n |
| --- | --- | --- |
| Trigger and configuration | `Schedule Trigger`, `Config`, `Wazuh Login` | The schedule is every 30 minutes. `Config` holds environment placeholders in the public template. The Manager login's JWT is not used by vulnerability retrieval. |
| Indexer retrieval | `Open Scroll`, `More Hits?`, `Scroll Next`, `Close Scroll`, `Flatten Hits` | POST search with a five-minute scroll, n8n Basic Auth, 30-second timeout, pagination, and scroll cleanup. Search is retrieval despite using POST. |
| Package routing | `Normalize Rows`, `Group By Package`, `Loop Packages` | Current Critical/High rows are grouped by package; registered packages still flow when current matching rows are absent. Packages are sorted and processed one at a time. |
| Case and asset | `Resolve Case`, `IF Case Exists`, `IF Has Asset Candidates`, `Loop Assets`, `Get IRIS Case Assets` | Existing case context or create path; case-scoped asset reconciliation; zero-new-asset guard and serialized asset processing. |
| Findings and IOC | `Diff Findings`, `Get IRIS Case IOCs`, `Select IOC Candidates`, `Loop Findings`, `Append Finding Ledger Row`, `Touch Last Seen` | New/unchanged/lifecycle paths retain per-host identities; Sheets writes match the single `finding_key` column; selected case CVE IOCs are capped at ten. |
| Exact confirmation | `Build Exact Confirmation Query`, `Search Exact All-Severity`, `Search Wazuh Resolution Alerts`, `Prepare Exact Confirmation` | Missing tracked findings are checked by exact host/CVE/package across severities. `Solved` means Wazuh-reported resolved, not proven patch success. |
| Timeline and evidence | `Prepare Case Primary Event`, `Compose Case Primary Event`, `Save Primary Event Registry`, `Prepare Lifecycle Events`, `Decide Evidence Post` | One case-level primary overview event is tracked by `timeline_key`; lifecycle events are separate; evidence post is gated by existing snapshot identity. |
| Completion | `Build Summary Text`, `Update Live Summary Note`, `Post Evidence`, `Loop Packages`, `All Packages Synced` | Verify summary/evidence durable state and that the package loop actually reaches its done output. n8n “Success” alone is insufficient. |

## Inside selected nodes

- `Group By Package` filters out `_no_current_findings` placeholders, groups current rows by `package_name`, adds every previously registered package not already grouped, then sorts package names. This is why zero-current-finding packages can still reach exact confirmation.
- `Append Finding Ledger Row`, `Touch Last Seen`, and `Update Finding Ledger Row Remediated` all use Google Sheets `appendOrUpdate` with `finding_key` as the **single** matching column. The key is `case_id::host::cve` from existing canonical fields.
- `Prepare Case Primary Event` rejects a case/package context mismatch, deduplicates numeric case asset and IOC IDs, fails if IOC count exceeds ten, and rejects duplicate primary-event registry rows. Its scope is **one overview event per case**, not one per CVE.
- `Compose Case Primary Event` updates only a marked workflow-owned content block; it retains other event content and manual tags. The primary event can represent multiple CVEs and assets in one case.
- `Decide Evidence Post` checks the IRIS case evidence list for a matching snapshot marker, detects duplicates, and skips posting when the same owned evidence already exists.
- `IF Evidence Snapshot Changed` controls whether `Post Evidence` runs; both outcomes return to the package loop. The loop's done output—not an arbitrary branch end—must reach `All Packages Synced`.

## Security setting visible in the saved JSON

`allowUnauthorizedCerts: true` is persisted on **22 HTTP Request nodes**, including the Indexer scroll, exact search, IRIS creation/read/write, and lifecycle event paths. This bypasses TLS certificate verification for those requests. It is **not** a recommendation for other installations. Review certificate trust and remove/narrow exceptions in an isolated TEST clone before execution; that behavior change is outside this documentation-only PR. Do not use the public template as proof of a secure production configuration.

## Evidence and limits

- Source visuals: four user-supplied panoramic n8n screenshots; they establish canvas arrangement, not field-level settings or successful execution.
- Source configuration: the sanitized release-candidate JSON at [`workflows/vulnerability-management.template.json`](../workflows/vulnerability-management.template.json). The diagrams deliberately omit endpoints, credential IDs, Sheet IDs, hosts, customer details, and raw code.
- The workflow export remains unchanged: **94 nodes, 110 connections, 37 Code nodes**. No n8n workflow was imported, executed, activated, or modified to create these visuals.
- Isolated TEST import and bounded production canary remain pending. See [testing and release gates](testing.md).
