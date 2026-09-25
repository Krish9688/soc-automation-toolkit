# Contributing

Thanks for helping improve the release candidate. Open a non-sensitive issue for design discussion, then fork or branch from the current PR/base and submit a focused pull request. Keep workflow behavior changes separate from presentation-only changes.

Before a PR: parse the workflow JSON; confirm node/connection/Code-node counts if changing its export; run the available local checks; validate new links and SVGs; scan the complete diff for secrets and private infrastructure. For runtime changes, use isolated TEST resources and provide durable-state readback plus an identical rerun. Do not claim production validation from local syntax checks.

PRs should explain the change, evidence, risk, rollback, and whether TEST import or production canary status changed. Never include real credentials, private URLs/IPs, customer data, Sheet IDs, execution logs, or production exports. See [SECURITY.md](SECURITY.md) for private vulnerability reporting.
