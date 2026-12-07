# toolwatch

A dependency-free Python CLI and stdio MCP server that probes HTTP endpoints and MCP servers you configure. It records status, latency, content type, TLS expiry, response-shape drift, a small JSON Schema subset, and `tools/list` name drift. History is a local SQLite file.

This is a synthetic check from **one process and one network path**. It is not a multi-region SLA, an uptime guarantee, or a proof that the service is correct for every caller.

## Status values

- `up`: expected HTTP status (default 200) matched, within the latency budget, and no configured drift.
- `down`: connection failure, unexpected status, content-type mismatch, or a body that is not JSON when a shape or schema was required.
- `slow`: the probe timed out, or the response arrived over `max_latency_ms`. A filtered port can look like a timeout on some hosts, including Windows, because the stack does not send a reset.
- `drift`: response shape or MCP `tools/list` names differ from the configured snapshot or the sticky baseline. `inputSchema` is compared only when that baseline, or an expected tool object, includes one.
- `schema_change`: the body failed the configured JSON Schema subset.
- `blocked`: the URL was rejected before connect (private address, bad scheme, credentials, or control characters).

## Install

Python 3.10+ and no third-party runtime dependencies. From this repository:

```sh
python -m pip install .
```

That installs console scripts `toolwatch` and `toolwatch-mcp`. After install they are on `PATH`.

From a checkout, without installing:

```sh
PYTHONPATH=src python -m toolwatch check --config config.json
PYTHONPATH=src python -m toolwatch.mcp_server
```

## Config

JSON only. `allow_private` in the file is ignored. Private, loopback, and link-local targets require the CLI flag or the MCP argument.

```json
{
  "targets": [
    {
      "id": "health",
      "kind": "http",
      "url": "https://example.com/health",
      "expected_status": 200,
      "expected_content_type": "application/json",
      "max_latency_ms": 800,
      "timeout_seconds": 5,
      "shape": {"type": "object", "keys": ["ok"], "properties": {"ok": {"type": "boolean"}}}
    },
    {
      "id": "mcp",
      "kind": "mcp-http",
      "url": "https://example.com/mcp",
      "expected_tools": ["search"]
    }
  ]
}
```

`kind` is `http`, `mcp-http`, or `mcp-stdio`. A stdio target uses `"command": ["python", "-m", "some_server"]` as a list. The command is not passed through a shell.

If an HTTP target has no `shape`, the first observation is saved as a sticky baseline in SQLite, including a non-JSON body (its media type). Later shape changes, including text becoming JSON, are `drift` until you pass `--accept-snapshot`. A configured `shape` or `expected_tools` is the expectation and is not overwritten by the database. An MCP target with no `expected_tools` saves the `tools/list` names and any `inputSchema`. A later name or schema change is `drift`. A name-only `expected_tools` list compares names, not schemas.

JSON Schema support is only `type`, `properties`, `required`, `items`, `additionalProperties`, and `enum`. It is not a full validator. `integer` does not accept booleans. `number` accepts integers and floats.

## CLI

```sh
toolwatch check --config config.json --json report.json --markdown report.md
toolwatch status --db "%LOCALAPPDATA%\toolwatch\history.sqlite"
toolwatch drift --db "%LOCALAPPDATA%\toolwatch\history.sqlite"
```

Omit `--db` to skip history. The supported history path is the user data directory, not a file in this repository:

- Windows: `%LOCALAPPDATA%\toolwatch\history.sqlite`
- Other: `$XDG_DATA_HOME/toolwatch/history.sqlite`, or `~/.local/share/toolwatch/history.sqlite`

The file is created owner-only. On Windows, mode bits such as `0600` are not enforced, so inherited ACLs are removed and only the current user is granted access. Do not pass `--db toolwatch.sqlite` from a shared checkout.

`--allow-private` permits loopback and private addresses for a local fixture or a service on your own network. Without it, those URLs are `blocked` and no connection is opened. Exit code is 0 when every target is `up`, 1 when any target is not, and 2 on a usage or config error.

Default rate limit is 0.25 seconds between outbound connections (`--rate-limit`, or `rate_limit_seconds` on the MCP `check_now` call). It is not read from the config file. This tool does not fetch `robots.txt`. Probing a host you do not operate may still violate that host's terms. Keep the rate limit conservative.

## MCP

Launch `toolwatch-mcp`. Tools:

- `check_now`: pass `config_path` or `targets`, optional `db_path`, `allow_private` (default false), and `rate_limit_seconds`.
- `get_status`: `db_path`.
- `list_drift`: `db_path`. Latest rows whose status is `drift` or `schema_change`.

`tools/list` names are compared. `inputSchema` is compared when a saved baseline or an expected tool object includes one. Tools are not called. HTTP MCP is JSON-RPC POST, with a minimal SSE `data:` parser. Stdio is newline-delimited JSON-RPC. This is not a full Streamable HTTP client. Invalid tool arguments return JSON-RPC `-32602` and do not stop the stdio loop. A line that is not JSON returns `-32700`.

## Limits and security

- Observations are from one process and one network path, not a multi-region SLA or uptime guarantee.
- A passing probe does not prove the service is correct for every caller, region, or input.
- TLS expiry is the certificate presented to this client, not proof of rotation on every edge. Set `cafile` on a target when the server uses a private CA. Certificate verification stays on.
- Private, loopback, link-local, metadata, and ambiguous IP literals (decimal, hex, octal) are blocked unless `--allow-private` is set. The flag does not allow non-HTTP schemes, URLs with credentials, or URLs with control characters.
- Stored and printed URLs have userinfo and sensitive query parameters redacted (`token`, `key`, `api_key`, `secret`, `password`, `auth`, `signature`, and names that contain those words, such as `access_token`). The live request still uses the original URL. Error text is scrubbed the same way.
- Connections go to the address that passed the check, not a later DNS answer, and environment proxies are not used. A hostile resolver can still offer a different public address at lookup time. Redirects are rechecked, up to five hops.
- Responses are capped at 1 MB. Default timeout is 5 seconds.
- History is a local SQLite file on this machine, under the user data directory unless you pass `--db`. It is created with owner-only permissions. On Windows that is an explicit DACL, not a Unix mode bit.

## Tests

From the repository root:

```sh
python -m unittest discover
```

`tests` adds `src/` to `sys.path` so discovery imports this checkout. Fixture servers are local. No network spend.


---
Made by Astropunch (https://astropunch.shop). This project is AI-assisted: written and reviewed by an AI agent team with human oversight. Independent; not affiliated with any registry or model vendor.
