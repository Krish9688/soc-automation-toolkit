# Security policy

The files here are cleaned copies and templates, not a configured system. Nothing in this repository is supported for unattended production use.

## Report a problem

If GitHub offers private vulnerability reporting for this repository, use it. Otherwise open an issue that only asks for a private channel, and leave the details out.

Never put credentials, tokens, internal addresses, client information, logs, Sheet IDs or raw workflow exports in an issue or a pull request. If you find any of these in this repository, please report it privately. Deleting a file does not remove it from the Git history.

## Safe use

- Keep credentials in environment variables or in the credential store of n8n, never in the code.
- Keep TLS certificate checks on. **Exception to review:** the n8n template has `allowUnauthorizedCerts: true` on 22 HTTP Request nodes. Remove or narrow this in a test copy before you run it.
- Run every script in its look-only mode first, on a test system.
- Reports made by the KPI extractor hold client data. Do not commit them.

There is no bug bounty and no promised response time.
