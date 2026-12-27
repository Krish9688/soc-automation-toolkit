# Contributing

Open an issue first if you want to discuss a change, then send a focused pull request.

Before you send it:

- Run the checks in `.github/workflows/validate.yml`. They also run on every pull request.
- Look through the whole diff for secrets, internal addresses and client data.
- For the n8n workflow, use separate test resources and run it twice. Do not claim that it works in production because the syntax checks pass.
- For scripts that change a system, keep the look-only mode as the default.

See [SECURITY.md](SECURITY.md) for private reports.
