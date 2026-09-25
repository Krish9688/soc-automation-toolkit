# Architecture and workflow lifecycle

The diagram in the [README](../README.md) reflects the saved 94-node release-candidate graph, not a future redesign.

## Current data flow

1. n8n's schedule starts the workflow; `Config` supplies service URLs, Sheet ID, and IRIS environment IDs. A Wazuh Manager login runs, but its JWT is **not used** by vulnerability retrieval.
2. `Open Scroll` / `Scroll Next` query the Wazuh Indexer with n8n-managed Basic Auth. The scroll is closed, results flattened and normalized, then current Critical/High records grouped by package. Registered packages are revisited even when that current subset is empty.
3. `Loop Packages` resolves a `Case_Registry` entry or creates an IRIS case. Asset candidates are reconciled against case-scoped IRIS assets and `Asset_Registry` before writes.
4. Finding identity is `case_id::host::cve`. New, unchanged, and lifecycle-changed findings update `Finding_Ledger`; selected vulnerability IOCs are capped at ten per case without deleting historical findings. `CVE_Selection` stores selection state.
5. A **case-level** primary overview event is identified through `Timeline_Registry`, updated only when owned content changes, and represents case assets and selected IOCs. Separate lifecycle events record changes such as Wazuh-reported resolution; `Solved` is not patch-success evidence.
6. Workflow-owned summary/evidence is updated, and `All Packages Synced` marks normal completion. Physical IRIS/Sheet readback—not only n8n status—is required to validate a run.

## Trust boundaries

| Boundary | Current implementation |
| --- | --- |
| Wazuh Indexer | Basic Auth stored in n8n; vulnerability scroll and exact all-severity/alert searches |
| Wazuh Manager | Login node present; JWT unused by downstream vulnerability scroll |
| DFIR-IRIS | Bearer credential stored in n8n; case, asset, IOC, event, summary-note, and evidence APIs |
| Google Sheets | OAuth credential stored in n8n; five tabs for case, asset, finding, selection, and timeline state |
| Release template | Placeholder destinations/credentials only; no live instance or execution data |

The normal `Group By Package → Loop Packages` edge is unbounded. A manual run is **not** a bounded canary. This documentation does not change ingestion, authentication, IOC rotation, lifecycle policy, or production activation.
