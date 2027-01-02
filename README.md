# meridian-lint

Lightweight, open-source security linting CLI and local stdio **MCP server** built using only Python's standard library (no `pip install`, no account, no telemetry). Intended as a fast local pre-check alongside deeper scanners such as Checkov, Trivy, or Semgrep — not a replacement for them.

[![CI](https://github.com/meridianpeakdigital/meridian-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/meridianpeakdigital/meridian-lint/actions/workflows/ci.yml)
[![meridian-lint MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/meridianpeakdigital/meridian-lint/badges/score.svg)](https://glama.ai/mcp/servers/meridianpeakdigital/meridian-lint)

## Glama MCP Listing

[![meridian-lint MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/meridianpeakdigital/meridian-lint/badges/card.svg)](https://glama.ai/mcp/servers/meridianpeakdigital/meridian-lint)

Inspect discovered tools, schemas, and the browser sandbox on [Glama](https://glama.ai/mcp/servers/meridianpeakdigital/meridian-lint).

## Network & Trust Summary

- `mcp_server.py` uses Python's standard library only (`base64`, `json`, `re`, `sys`) and makes **zero outbound network calls**.
- Only the standalone CLI `dns` subcommand performs network calls (`dig` DNS queries and a `curl` TLS/TTFB timing check).
- MCP tool annotations (`readOnlyHint: true`, `openWorldHint: false`) are advisory hints, not OS sandboxes — run untrusted input in Docker with `--network none`.
- The open-source core works standalone with no login; each finding links to a free fix guide on our website, and a scan with findings ends with one line about our paid written audit. See [`SECURITY.md`](SECURITY.md) for disclosure details.

## Tools

All four MCP tools are read-only, idempotent, and support protocol revisions `2024-11-05` through `2025-11-25`:

| Tool | Input | Purpose |
| --- | --- | --- |
| `meridian_scan_drift` | `snippet` (`string`) | Flags wildcard IAM actions, public S3 ACLs, privileged K8s/`hostPath` flags, and inbound rules open to `0.0.0.0/0` (outbound rules, routes and deny rules are left out). |
| `meridian_analyze_patches` | `snippet` (`string`) | Flags `:latest` tags, risky packages (`openssl 1.`, `log4j`, `xz-utils`), EOL base images, and `curl \| sh` installs. |
| `meridian_sanitize_telemetry` | `text` (`string`) | Redacts labelled passwords (`password=`, `DB_PASSWORD`, JSON, YAML, URLs), private keys, AWS, GitHub, GitLab, Stripe, OpenAI, Anthropic, Slack, Google, npm, Azure, JWT and bearer tokens (with or without a label), base64-encoded secrets, emails, MAC addresses, and private IPv4 and IPv6 addresses. |
| `meridian_verify_wipe` | `log_text` (`string`) | Fail-closed validator for NIST SP 800-88 Rev. 2 / IEEE 2883 erasure logs. |

## Quick Start

Run from source (Python 3 stdlib only): `git clone https://github.com/meridianpeakdigital/meridian-lint.git && cd meridian-lint && python3 mcp_server.py` (or `./meridian-lint/meridian-lint --mcp`).

Verify locally:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | python3 mcp_server.py
```

### MCP Client Configuration (stdio)

Recommended offline container (`linux/amd64` + `linux/arm64`, rootless Alpine; pin a version tag or SHA-256 digest in CI):

```json
{
  "mcpServers": {
    "meridian-lint": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "--network", "none", "ghcr.io/meridianpeakdigital/lint:latest", "--mcp"]
    }
  }
}
```

Or run directly from a local clone with `"command": "python3"` and `"args": ["/path/to/meridian-lint/mcp_server.py"]`.

## CLI, Docker & Homebrew

- **Docker CLI:** `docker run --rm --network none -v $(pwd):/workspace:ro ghcr.io/meridianpeakdigital/lint:latest drift /workspace`
- **Homebrew:** `brew install meridianpeakdigital/tap/meridian-lint` ([homebrew-tap](https://github.com/meridianpeakdigital/homebrew-tap))
- **Subcommands:** `drift`, `patch`, `sbom`, `secret`, `audit-prep`, `wipe-verify`, `dns`, `k8s`, `memory`, `--mcp`, `--version`

## Who Makes It

[Meridian Peak Digital Ltd](https://meridianpeakdigital.com/about/), a UK cloud security company (registered in England and Wales, number 17540544). The tool is free, including for commercial use. We earn money from written security audits, not from the tool.

- What each result means and how to fix it: [fix guide](https://meridianpeakdigital.com/tools/meridian-lint/#fix-guide)
- No install: the same secret hiding rules run in your browser in the [Log Sanitizer](https://meridianpeakdigital.com/tools/telemetry-sanitizer/)

## License & Key Files

MIT — see [`LICENSE`](LICENSE). Key files: [`mcp_server.py`](mcp_server.py), [`meridian-lint/meridian-lint`](meridian-lint/meridian-lint), [`Dockerfile`](Dockerfile), [`server.json`](server.json), [`gemini-extension.json`](gemini-extension.json), [`SECURITY.md`](SECURITY.md), [`icon.png`](icon.png), [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
