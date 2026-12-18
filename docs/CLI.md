# Proxima Engine CLI

The Engine repository includes a Python 3.10+ operator CLI for local development, node identity setup, tenant test tokens and diagnostics.

## Install and run

Clone the Engine repository and run commands from its root:

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
python scripts/agata.py --help
python scripts/agata.py init
python scripts/agata.py doctor
python scripts/agata.py status
```

Windows PowerShell uses the same commands with `python`; Linux environments commonly use `python3`.

## Commands

| Command | Purpose |
|---|---|
| `init` | Create local node identity and tenant-signing credentials in `.proxima-dev/` |
| `token` | Create a short-lived signed tenant test token |
| `verify-token` | Verify a token against the configured local signing key |
| `doctor` | Inspect Engine endpoints and local development prerequisites |
| `status` | Display local Engine status |

Inspect command arguments with:

```bash
python scripts/agata.py <command> --help
```

## Local identity

The `init` command creates:

- `.proxima-dev/dev-config.json`
- `.proxima-dev/node-identity.json`

It preserves existing credentials and creates a new identity only when the destination is clear. Configure the Engine's `PROXIMA_TENANT_SIGNING_KEY` with the `tenant_signing_key` value from the generated development configuration.

The `.proxima-dev/` directory contains private development credentials and is ignored by Git. Keep its permissions restricted.

## Create a tenant test token

```bash
python scripts/agata.py token --tenant tenant_a --ttl 300
```

The maximum token lifetime is 900 seconds. Use generated tokens with local test databases and keep them out of logs.

## Test the CLI

```bash
python -m unittest discover -s tests_cli -v
```

For Rust runtime tests, provider acceptance and signed evidence verification, see [Verification](VERIFICATION.md).

## Cloud developer tools

The Agata Proxima Cloud integration kit contains the organization API SDKs and the shared `agata` Cloud CLI. Its installation guide is maintained in the Cloud repository's integration starter kit.
