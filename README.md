# meridian-lint

Local stdio **MCP server** and security linting CLI implemented in this repository. The MCP server ([`mcp_server.py`](mcp_server.py)) uses only Python's standard library (`json`, `re`, `sys`) and performs zero network requests.

[![meridian-lint MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/meridianpeakdigital/meridian-lint/badges/score.svg)](https://glama.ai/mcp/servers/meridianpeakdigital/meridian-lint)

## Glama MCP Listing

[![meridian-lint MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/meridianpeakdigital/meridian-lint/badges/card.svg)](https://glama.ai/mcp/servers/meridianpeakdigital/meridian-lint)

Inspect discovered tools, schema, and browser test sandbox on [Glama](https://glama.ai/mcp/servers/meridianpeakdigital/meridian-lint).

## Repository Structure

| Path | Description |
| --- | --- |
| [`mcp_server.py`](mcp_server.py) | Standalone stdio JSON-RPC 2.0 MCP server implementing all 4 tools |
| [`meridian-lint/meridian-lint`](meridian-lint/meridian-lint) | CLI entrypoint (`--mcp` delegates directly to `mcp_server.py`) |
| [`dns-latency-auditor/audit.sh`](dns-latency-auditor/audit.sh) | DNS latency audit script |
| [`k8s-config-auditor/audit.sh`](k8s-config-auditor/audit.sh) | Kubernetes manifest audit script |
| [`sre-memory-auditor/audit.sh`](sre-memory-auditor/audit.sh) | Memory/cgroups audit script |
| [`Dockerfile`](Dockerfile) | Multi-arch rootless Alpine container image (`ghcr.io/meridianpeakdigital/lint:latest`) |
| [`server.json`](server.json) | Official MCP Registry manifest (`com.meridianpeakdigital/meridian-lint`) |

## MCP Tools

| Tool | Input | Purpose |
| --- | --- | --- |
| `meridian_scan_drift` | `snippet` (`string`) | Detects risky IaC, IAM, S3 ACL, Kubernetes privilege, `hostPath`, `:latest`, and `0.0.0.0/0` patterns. |
| `meridian_analyze_patches` | `snippet` (`string`) | Flags high-risk dependency/container snippets (`openssl 1.`, `log4j`, `xz-utils`, unpinned `:latest`, privilege escalation). |
| `meridian_sanitize_telemetry` | `text` (`string`) | Redacts AWS access keys, GitHub tokens, Anthropic API keys, bearer tokens, and RFC 1918 private IPs (`10/8`, `172.16/12`, `192.168/16`). |
| `meridian_verify_wipe` | `log_text` (`string`) | Checks media erasure logs for NIST SP 800-88 / IEEE 2883 purge verification markers. |

## Run From Source

Requires Python 3 (standard library only, no `pip install`).

```bash
git clone https://github.com/meridianpeakdigital/meridian-lint.git
cd meridian-lint
python3 mcp_server.py
```

Or via the CLI wrapper:

```bash
./meridian-lint/meridian-lint --mcp
```

### Quick Verification

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"meridian_sanitize_telemetry","arguments":{"text":"10.0.1.25 172.16.0.5 192.168.1.42"}}}' \
  | python3 mcp_server.py
```

### MCP Client Configuration (stdio)

Run directly from a local clone:

```json
{
  "mcpServers": {
    "meridian-lint": {
      "command": "python3",
      "args": ["/path/to/meridian-lint/mcp_server.py"]
    }
  }
}
```

Or run the container image:

```json
{
  "mcpServers": {
    "meridian-lint": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "ghcr.io/meridianpeakdigital/lint:latest", "--mcp"]
    }
  }
}
```

## Additional Installation Options

- **Docker / GHCR:** `docker run --rm -v $(pwd):/workspace:ro ghcr.io/meridianpeakdigital/lint:latest drift /workspace`
- **Homebrew** (maintained separately in [`meridianpeakdigital/homebrew-tap`](https://github.com/meridianpeakdigital/homebrew-tap)): `brew install meridianpeakdigital/tap/meridian-lint`

## CLI Subcommands

`drift`, `patch`, `sbom`, `secret`, `audit-prep`, `wipe-verify`, `dns`, `k8s`, `memory`, `--mcp`, `--version`.

*Network note:* `mcp_server.py` makes zero network calls. The standalone CLI `dns` subcommand performs DNS lookups, and CLI `resolve_sku` falls back to fetching `sku-routes.json` from `meridianpeakdigital.com` only if no local cache file is present.

## License

MIT — see [`LICENSE`](LICENSE).
