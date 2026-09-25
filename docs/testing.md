# Validation and release gates

## Completed local checks

The template parsed as JSON; 94 node identities and 110 connections matched the saved source; all 37 Code-node bodies compiled for syntax. The source project's lifecycle and Wazuh-alert decision tests each passed 14 assertions. These checks do **not** prove that this template imports, runs, or writes correctly in another n8n instance.

## Isolated TEST import — pending

1. Use a fresh inactive workflow, dedicated TEST Sheet/IRIS resources, and no production destinations.
2. Verify empty-registry initialization and that every package reaches `All Packages Synced`.
3. Exercise new/unchanged findings, same-CVE multi-host asset association, case-scoped IOC reuse/creation, and `finding_key` uniqueness.
4. Exercise all-severity confirmation, downgrade, stale/incomplete data, Wazuh-reported resolution, partial remediation, and identical rerun.
5. Physically re-read all five Sheet tabs and IRIS cases/assets/IOCs/events/evidence. Reject duplicates, foreign-case objects, and early termination even if n8n reports “Success.”

Do not infer patch success from `Solved` or remediation from disappearance from the Critical/High subset.

## Bounded production canary — pending and separate

After TEST evidence and explicit approval: choose one current package, reconcile all case/asset/finding/IOC identities, snapshot every durable record it could change, install a fail-closed pre-loop guard, prove only that package can reach writes, execute once, and independently read back durable state. The normal workflow is unbounded. Stop on wrong-row writes, foreign-case assets, incomplete API responses, duplicate events/evidence, unexpected package processing, or missing final completion. Do not activate production without separate approval.

## Release status

`0.1.0-rc.1` is a documentation/template candidate. TEST import: **pending**. Production canary: **pending**. Production validated: **no**. Stable release: **no**.
