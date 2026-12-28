# Security Policy

## Supported Versions
- 2.9.x: Supported
- Below 2.9.0: Not supported

## Reporting a Vulnerability
Email kai@meridianpeakdigital.com with reproduction steps and the affected file or command. Initial acknowledgement within 72 hours.

## Network and Trust Notes
- mcp_server.py uses Python stdlib only and makes zero outbound network calls.
- CLI dns performs DNS lookups (dig) and TLS/TTFB checks (curl).
- MCP tool annotations are advisory hints, not OS sandboxes; run untrusted scans inside a container with --network none.
