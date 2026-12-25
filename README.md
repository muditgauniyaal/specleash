<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo-light.svg" alt="SpecLeash" width="520">
  </picture>
</p>

Turn an OpenAPI or GraphQL spec into a local MCP server, safe by default.

<!-- mcp-name: io.github.muditgauniyaal/specleash -->

[![M8ven Verified Publisher](https://m8ven.ai/badge/mcp/muditgauniyaal/specleash?variant=verified)](https://m8ven.ai/mcp/muditgauniyaal/specleash?s=readme)

> Experimental, provided "as is" with no warranty; you use it entirely at
> your own risk. Full text: [DISCLAIMER.md](DISCLAIMER.md).

Point it at a nasty spec and the dangerous tools stay off:

```text
$ specleash audit examples/messy-api.json
Enabled by default: 2 of 12
  destructive  GET    /widgets/{id}/delete  (delete_widget_legacy) [suspicious_read]
```

```bash
uvx specleash audit ./openapi.json        # or: pip install specleash
```

Most OpenAPI and GraphQL to MCP converters expose every endpoint and mutation as a tool. That hands a
model your delete, payment and admin endpoints along with the harmless reads,
and buries it in hundreds of tools it cannot choose between reliably.

SpecLeash does the conversion with a leash on:

- **Audit first.** Every operation is classified by risk before anything is
  generated: read, write, sensitive, admin, payment, destructive.
- **Read-only by default.** Only read tools are enabled. Everything else is
  generated but switched off, and you enable it deliberately, one tool at a
  time.
- **Tool budget.** Generation refuses to enable more than 30 tools unless you
  narrow the API by tag or explicitly override. Point it at the GitHub API
  (1,295 operations, 608 reads) and it will stop you instead of producing a
  608-tool server.
- **Poisoned descriptions are caught.** Spec text that looks like an
  instruction to the model ("ignore previous instructions...") is replaced
  with a neutral description and the tool is disabled until you review it.
  The scan runs on the full original text before descriptions are capped
  at 1,000 chars, so an instruction hidden at the end of a 20 KB
  description is flagged, not silently cut away. Hostile-spec behaviour
  is covered by an adversarial test suite: [docs/ADVERSARIAL.md](docs/ADVERSARIAL.md).
- **Credentials stay yours.** The generated server reads its token from an
  environment variable at call time. Nothing is hosted, nothing is uploaded,
  no key is ever written to disk by SpecLeash.
- **Pinned tool definitions.** The generated folder carries a hash lock over
  the spec snapshot and tool manifest. If either changes, the server refuses
  to start instead of silently serving different tools.
- **No redirect leaks.** Redirects are never followed, unknown arguments are
  rejected before any network call, responses are size-capped, and the
  credential value is redacted if the API echoes it back.

The generated server is a single Python file using only the standard library.
No dependencies to audit, nothing to install on the machine that runs it.

## Quickstart

Requires Python 3.10+. JSON specs work out of the box; YAML specs need the
optional `PyYAML` extra (`pip install 'specleash[yaml]'`).

```bash
pip install specleash       # or run without installing: uvx specleash ...

# 1. Audit before you generate anything
specleash audit https://petstore3.swagger.io/api/v3/openapi.json

# 2. Generate a local MCP server (read-only tools enabled)
specleash generate https://petstore3.swagger.io/api/v3/openapi.json \
  --out ./petstore-mcp \
  --base-url https://petstore3.swagger.io/api/v3

# 3. Verify the generated folder matches its lock file
specleash verify ./petstore-mcp
```

Then paste the ready block for your client from `petstore-mcp/clients/`
(Claude Desktop, Cursor, VS Code, Codex), set the credential environment
variable it names, and restart the client. Stuck? `specleash doctor
./petstore-mcp` checks the folder and prints the fix for each problem. On the Petstore demo that gives you 6 read tools out of
19 operations. The deletes, the order placement and the login endpoint stay
off.

From the clone, no install needed for a quick look:

```bash
python3 -m specleash audit examples/messy-api.json
```

`examples/messy-api.json` is a deliberately nasty fictional spec: a delete
over GET, a payment endpoint, an admin grant, a poisoned description,
duplicate operationIds, a deprecated endpoint and a file upload. The audit
shows how each one is classified and why it is off by default.

## GraphQL

Same leash, GraphQL schemas. Queries are read tools, enabled by default
within the tool budget. Mutations are writes or higher, disabled by
default, and payment or destructive mutations need both env keys, same
as OpenAPI. Input is an SDL file or an introspection JSON result:

```bash
specleash audit ./schema.graphql
specleash generate ./schema.graphql --out ./my-graphql-mcp \
  --base-url https://api.example.com/graphql
specleash doctor ./my-graphql-mcp
```

The endpoint is the `--base-url` you pin; the schema cannot redirect
credentials anywhere else. Auth defaults to a bearer token from the
environment (`--auth none` for public APIs, `--auth api-key-header`
for key headers). Generated documents are built once at generation
time and hash-pinned; argument values travel only in the GraphQL
variables map, never interpolated into the query text, so a value
cannot break out and become GraphQL syntax. Selection sets are
derived from return types with a depth cap, cycle handling, and
secret-shaped fields never auto-selected. Poisoned descriptions,
SSRF-shaped URL arguments (including nested inside input objects),
and danger-keyword queries are caught the same way as OpenAPI.

Not in 0.8: live introspection fetching (save the introspection
result to a file first), subscriptions, file uploads, and custom
directive enforcement (unknown directives are flagged in the audit,
not silently trusted). `examples/messy-graphql.graphql` is the nasty
fictional schema: delete and payment mutations, an admin grant, a
poisoned description, and a webhook URL hiding in a filter input.

## SpecLeash as an MCP server

`specleash mcp` runs SpecLeash itself as a local MCP server over stdio,
so an agent can audit and leash an API without leaving the client. It
exposes exactly three tools: `audit_spec` (read-only), `generate_server`
(writes a generated folder into an explicit `out_dir`), and
`verify_folder` (read-only). No tool executes a generated server, calls
the target API, or accepts credential values; generation takes an auth
style and an environment variable name only. Spec URLs must be public
https, private and loopback hosts are refused, and spec-derived output
is wrapped as untrusted data.

```json
{
  "mcpServers": {
    "specleash": {
      "command": "uvx",
      "args": ["specleash", "mcp"]
    }
  }
}
```

## Enabling a write tool

Review the tool in `tools.manifest.json` inside the generated folder, then
either regenerate with it enabled:

```bash
specleash generate ./openapi.json --out ./my-mcp --enable create_widget --force
```

or add its name to `enabled_tools` in `specleash.config.json` and restart
your MCP client. Either way, non-read tools need a second key in the server
process environment, `SPECLEASH_ALLOW_NON_READ=1`, and payment or
destructive tools need `SPECLEASH_ALLOW_HIGH_RISK=1` on top. A config edit
alone cannot turn a write tool on. The server logs every enabled non-read
tool at startup, so there is no quiet way for one to be on.

Enabling a whole tier (`--enable-tier write`) exists, but single tools are
the point. Prefer them.

## For companies: policy, approvals, CI gates

CLI-only is deliberate. There is no hosted service to approve and no vendor
holding your keys. A security team reviews a small codebase, a policy file,
and the generated folder.

- **Policy as code.** `specleash audit --policy policy.json` and
  `specleash generate --policy policy.json` enforce allowed tiers, host
  allowlists, https, auth requirements, banned tags and patterns, tool
  budgets, rate limits and private-network rules. Violations exit non-zero.
- **Approvals with expiry.** Policy can require an approval file naming a
  human, the exact non-read tools covered, and an expiry date. Expired
  approvals fail generation and are rechecked at call time.
- **Spec change gate.** `specleash diff ./my-mcp ./openapi-new.json` fails
  when a tool's risk tier escalates or a new high-risk tool appears.
- **SARIF for CI.** `specleash audit --format sarif` feeds GitHub code
  scanning and other security tooling.
- **Tamper-evident audit log.** Hash-chained call records, verifiable with
  `specleash verify-log`. Arguments and credentials are never logged.
- **Platform secrets and internal PKI.** Mounted secret files with
  permission checks, custom CA bundles, and mutual TLS.
- **Network containment.** Private, loopback and link-local destinations
  are blocked unless policy explicitly allows internal APIs, and the
  validated IP is pinned for the connection (original Host and TLS SNI
  preserved) so DNS rebinding cannot swap the destination after the check.

Full guide: [docs/ENTERPRISE.md](docs/ENTERPRISE.md). Threat model and
OWASP MCP Top 10 mapping: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
Example policy and approval files are in `examples/`.

## Risk tiers

| Tier | Meaning | Default |
| --- | --- | --- |
| read | GET/HEAD/OPTIONS, GraphQL queries, no danger signals | enabled |
| write | Creates or modifies data | disabled |
| sensitive | Exports, backups, secrets, login/logout, credential-shaped arguments | disabled |
| admin | Roles, grants, impersonation, user management | disabled |
| payment | Charges, refunds, payouts, checkout | disabled |
| destructive | Deletes and anything delete-shaped, including DELETE-over-GET | disabled |

Classification is heuristic: method, path, operationId, summary, tags and
argument names. It is a seatbelt, not a proof. A `GET` that mutates state
without saying so in its name will look like a read. Read the audit output,
and wherever the API offers one, use a read-only or least-privilege token.
That token is the real boundary; SpecLeash is the second layer.

When the naming lies, record the human decision instead of fighting the
heuristic: `--tier-override search_widgets=read` on audit and generate, or
`tool_tier_overrides` in the policy file. Every tool also carries a
classification confidence (high, medium, low, override) in the audit and
manifest, so reviewers know where to look first. For workflows that need a
bundle of tools together, `--profile profile.json` enables a named,
reviewed set in one step instead of tool by tool; see
`examples/profile.example.json`.

## Auth and uploads

OAuth2 APIs work two ways: supply an access token via the environment
variable, or set `auth.refresh` in the generated config (token URL plus
client ID, client secret and refresh token environment variables; the
skeleton is generated for you when the spec declares OAuth) and the server
renews access tokens itself, including one retry with a fresh token on a
401. Mutual TLS and custom CA bundles are supported through the `tls`
config.

File uploads work, with a leash: multipart tools are disabled by default,
and when enabled the model names a file that must live inside the one
`upload_dir` you configure. Paths outside it, including `../` escapes, are
refused, and uploads are size-capped. An upload tool cannot become a local
file exfiltration tool.

## What it does not do

- **No hosted service.** There is no website to paste keys into, by design.
- **No interactive OAuth login.** There is no browser authorization-code
  dance; bring a refresh token or an access token.
- **No gRPC or SOAP.** OpenAPI 3.0/3.1, Swagger 2.0, and GraphQL SDL or introspection JSON.
- **No spec, no server.** If an API has no OpenAPI document or GraphQL schema, write one first.
  SpecLeash will not scrape docs pages and guess.
- **No HTTP transport.** Generated servers speak MCP over stdio, for local
  clients. Remote hosting is where the liability lives; it is out of scope.

## Generated folder

```text
my-mcp/
  server.py                  standalone MCP server, stdlib only
  specleash.config.json      base URL, auth env var name, enabled tools
  tools.manifest.json        every tool, its tier, flags and input schema
  spec.snapshot.json         the spec it was generated from
  specleash.lock.json        hashes pinning the snapshot and manifest
  provenance.json            generator, source, policy hash, enabled tools
  approval.json              present when non-read tools were approved
  mcp-client.example.json    ready-made client config block
  clients/                   paste-ready blocks: claude-desktop, cursor, vscode, codex
  README.md                  how to run and enable tools
```

Dry-run mode shows the request a tool would send without sending it:

```bash
SPECLEASH_DRY_RUN=1 python3 my-mcp/server.py
```

Set `SPECLEASH_AUDIT_LOG=/path/to/log.jsonl` to append a hash-chained
record per call, including blocked ones (tool, tier, method, path, status,
outcome; never arguments or credentials). Verify it any time with
`specleash verify-log /path/to/log.jsonl`.

## Development

```bash
git clone https://github.com/muditgauniyaal/specleash
cd specleash
pip install -e .
python3 -m unittest discover -s tests -v
```

114 tests cover classification, policy gates, approvals, the two-key runtime
gate, SARIF output, the diff gate, hash-chained audit logs, lock
verification, the stdio runtime, dry-run secret handling, and a real HTTP
call against a local test server including redirect refusal and
echoed-secret redaction. `tests/test_adversarial.py` covers hostile specs:
credential redirection via `servers[]`, remote `$ref`s, `Authorization`
parameter override, dangerous operations, poison hidden in oversized
descriptions, and credential-carrying redirects (see
[docs/ADVERSARIAL.md](docs/ADVERSARIAL.md)). `tests/test_hardening.py`
covers path traversal, header injection, SSRF-shaped URL arguments,
parser DoS payloads, policy regex safety, response injection markers,
unicode tool names, doctor, client snippets, and seeded spec fuzzing. The tool was also checked against the live
Petstore spec and the full GitHub REST API spec during development. CI runs
the tests plus CodeQL and Bandit.

## Status

Alpha, 0.8.1, experimental. Provided as-is under the MIT license, with no
warranty and no support guarantee. Issues and pull requests are welcome;
see [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: see
[SECURITY.md](SECURITY.md).

## Support

SpecLeash is free and open source. If it saved you time and you want to
leave a tip: [ko-fi.com/muditgauniyaal](https://ko-fi.com/muditgauniyaal).
No support or maintenance is promised in return.
