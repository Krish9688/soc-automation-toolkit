# Google Sheets registry schema

Create these five tabs in a **dedicated test spreadsheet** with the exact header order below. The headers were physically read back from the prepared, empty registry on 2026-09-25; no production rows are included here. Review node mappings after import, before any execution.

## Case_Registry

```text
package_name,iris_case_id,notes_group_id,live_summary_note_id,triage_task_id,created_at,total_assets,open_findings,remediated_findings,case_status,owner,priority,notes,status,message,data
```

## Asset_Registry

```text
case_id,host,ip,os,iris_asset_id,ioc_links,created_at,open_findings_on_host,criticality,owner_team,notes,status,message,data,agent_id
```

## Finding_Ledger

```text
case_id,host,cve,severity,status,iris_ioc_id,first_seen,last_seen,row_number,package_name,analyst_notes,finding_key,source_freshness
```

`finding_key` is exactly `case_id::host::cve` using the workflow's canonical field values. Do not backfill a populated ledger without checking for blanks and duplicate generated keys first.

## CVE_Selection

```text
selection_key,case_id,cve,selected,rank,iris_ioc_id,selected_at,last_validated_at,reason,status,severity
```

## Timeline_Registry

```text
timeline_key,case_id,cve,primary_event_id,iris_ioc_id,first_detected_at,last_updated_at,content_hash,last_known_open_hosts,last_known_remediated_hosts
```
