# Security policy

This repository publishes a sanitized release-candidate template, not a configured production workflow. No version is currently declared production-validated or supported for unattended production use.

## Report a vulnerability

If GitHub offers a private vulnerability-reporting option for this repository, use it. Otherwise open a **non-sensitive** issue asking the maintainer for a private reporting channel; do not include exploit details in that public issue. Coordinate disclosure before publishing details.

Never put credentials, API keys, tokens, authorization headers, internal URLs, private IP addresses, customer information, production logs, Sheet IDs, or unredacted workflow exports in a report or PR. If accidental disclosure occurs, stop sharing the artifact and notify the maintainer privately so credential rotation and history remediation can be assessed. Do not assume deleting the latest file removes it from Git history.

## Scope and expectations

- Keep production credentials in n8n's credential store, not node parameters, GitHub Actions, examples, or `.env.example`.
- Verify all imported destinations against dedicated TEST resources before execution. An inactive import is the default.
- The saved template has `allowUnauthorizedCerts: true` on 22 HTTP Request nodes. Review certificate trust and remove/narrow these exceptions in an isolated TEST clone before execution; the published visual-documentation changes do not alter workflow behavior.
- Report incomplete Wazuh/IRIS responses and wrong-row Sheet writes as security-relevant correctness issues.
- The repository does not operate a bug-bounty program or promise response times.
