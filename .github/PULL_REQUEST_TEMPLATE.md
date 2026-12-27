## Change

Describe the scoped change and why it is needed.

## Verification

- [ ] Workflow JSON parses; counts reviewed if the export changed
- [ ] Scripts pass the checks in `validate.yml`
- [ ] Documentation links and SVGs checked
- [ ] Complete diff scanned for secrets/private infrastructure
- [ ] Isolated TEST readback and identical rerun included for runtime changes, or marked pending
- [ ] Production status stated accurately; no production-ready claim without a bounded canary

## Risk and rollback

Describe affected nodes/files, durable writes if any, and the rollback point. Do not include sensitive logs or identifiers.
