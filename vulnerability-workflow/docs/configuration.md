# Configuration and import

Set up the template in isolated TEST resources first. Never aim an untested import at production.

## Prepare destinations

- Create dedicated TEST DFIR-IRIS resources and a dedicated TEST spreadsheet with the five tabs and exact [registry headers](google-sheets-schema.md).
- Confirm installed IRIS API paths, response shapes, and customer, asset type, TLP, event category, classification, and assignee IDs. Numeric `0` values are deliberately invalid placeholders.
- Confirm Wazuh Manager/Indexer URLs, the vulnerability index name, and read permissions.

## Import inactive

Import [`workflows/vulnerability-management.template.json`](../workflows/vulnerability-management.template.json) into a **new** inactive n8n workflow. Keep the schedule disabled. Do not overwrite an existing workflow or copy placeholders into production.

## Bind credentials and placeholders

| Where | Required setup |
| --- | --- |
| `Config` | Replace `*.example.invalid`, the Wazuh index, Sheet ID, and numeric IRIS IDs. |
| Google Sheets nodes | Replace every `REPLACE_WITH_GOOGLE_SHEET_ID`; verify tab names, columns, and matching keys. |
| Wazuh HTTP nodes | Bind n8n-managed Basic Auth. Manager JWT is not used by Indexer scroll. |
| DFIR-IRIS HTTP nodes | Bind n8n-managed Bearer Auth; verify endpoint behavior before writes. |
| Google Sheets nodes | Bind n8n-managed OAuth scoped to the TEST spreadsheet. |

Never embed secrets or private destinations in workflow exports or issues. `.env.example` is illustrative and is **not wired into** this workflow.

## Validate before execution

Review all write-capable nodes and the reachable graph; prove every destination is TEST-only, then follow [isolated testing](testing.md). Keep TLS verification enabled unless a narrowly scoped exception is separately reviewed. A partial API response is not a complete inventory.

**Current-template exception:** the saved JSON already has `allowUnauthorizedCerts: true` on 22 HTTP Request nodes. Review each affected endpoint and its certificate chain in TEST; do not treat this inherited setting as a recommended default or silently carry it into a new environment.
