# Changelog

## 0.6.0

- Annotations are stored in tools.manifest.json and the lock file now
  carries a per-tool hash over the entire serialized tool object (name,
  description, inputSchema, outputSchema, annotations, tier, mapping).
  Flipping a hint in a tampered manifest fails verify and refuses
  startup, naming the tool.
- Upstream responses are taint-wrapped in explicit
  `<untrusted_api_response tool="..." status="...">` boundaries in the
  returned content, on top of the data-boundary marker.

## 0.5.0

MCP 2026-07-28 alignment, dual-mode.

- Stateless modern lifecycle alongside the legacy handshake:
  `server/discover`, per-request `_meta` protocol version validation
  (unsupported versions get error -32022 with the supported list),
  `resultType`, serverInfo result metadata, and `ttlMs`/`cacheScope`
  cache hints on list results. Legacy `initialize` clients keep working.
- MRTR step-up approval: with policy `"step_up": "mrtr"`, a non-read call
  without the env keys returns `resultType: "input_required"` with an
  elicitation confirmation bound by HMAC-sealed requestState to the exact
  tool and arguments. Approval files are still enforced when policy
  requires them. `_meta` is treated as untrusted and can never override
  gates, base URLs or authorization.
- `outputSchema` extracted from success responses, emitted in
  tools/list, and covered by the manifest hash lock along with the
  annotations derived from it.
- Schema-wide poisoning scan across every string in input and output
  schemas (enum labels, defaults, examples, titles), not only
  descriptions.
- `arg_patterns` policy shorthand for regex argument allowlists.
- `sandbox.example.md` in every generated folder: bubblewrap,
  sandbox-exec and Docker/Podman launch templates with honest egress
  notes.

## 0.4.0

Protocol alignment, runtime guardrails and governance.

- MCP tool annotations carry a tier title alongside readOnly, destructive,
  idempotent and openWorld hints, so clients can prompt natively.
- Argument guardrails from policy: per-argument regex allowlists, numeric
  caps and floors, length limits and value allowlists, enforced before
  any HTTP call.
- Response field projection from policy (`response_fields`) strips
  unneeded fields before they reach the model; pagination hints
  (next_cursor, Link rel=next and friends) are normalised into a
  `_pagination` key.
- Every API response carries an untrusted-data boundary marker against
  second-order prompt injection.
- CycloneDX 1.6 `aibom.json` in every generated folder for AI-BOM and
  compliance scanners.
- W3C `traceparent` from request `_meta` is validated and forwarded to
  the API for trace correlation.
- `specleash triage` walks low/medium-confidence tools and writes a
  policy file; `specleash replay` dry-runs an audit log against a new
  generated server to catch broken workflows before deploy.
- OAuth refresh serialised with a lock (rotating refresh tokens are
  single-use); upload reads are size-checked before reading; audit-log
  tail reads are bounded; symlink escapes from `upload_dir` refused via
  canonical path resolution.

## 0.3.0

Audit-driven hardening and friction removal.

- Human tier overrides (`--tier-override`, policy `tool_tier_overrides`)
  and per-tool classification confidence, for APIs whose naming lies.
- `--trust-search-posts` for read-like POST search/query/list endpoints.
- Enable profiles (`--profile`) for reviewed workflow bundles, and
  `--interactive` numbered tool selection during generation.
- OAuth refresh-token support in the generated server: token renewal with
  caching and one retry on 401. No browser login flow.
- Multipart file uploads, restricted to a configured `upload_dir` with
  traversal refusal and size caps.
- DNS pinning against rebinding: connect to the validated IP, keep the
  original Host header and TLS SNI.
- Injection detection hardening: Unicode normalisation, zero-width
  stripping, homoglyph folding, base64 blob inspection, entropy flagging,
  and spec descriptions wrapped in untrusted-data delimiters.
- Credential redaction across URL-encoded, base64, hex and masked forms.
- Custom auth header templates (`auth.template`, `auth.prefix`) for legacy
  APIs. allOf schemas merged flat; truncated JSON responses return a
  clean envelope with pagination hints instead of invalid JSON.
- Logo, light/dark README variants and social preview assets.

## 0.2.0

Security and enterprise hardening, still CLI-only.

- Policy as code: `--policy` on audit and generate enforces allowed tiers,
  host allowlists, https, auth, banned tags and patterns, budgets, rate
  limits and private-network rules. Violations exit non-zero for CI.
- Approvals with expiry for non-read tools, enforced at generation and at
  call time.
- Two-key runtime gate: non-read tools need `SPECLEASH_ALLOW_NON_READ=1`,
  payment and destructive tools also need `SPECLEASH_ALLOW_HIGH_RISK=1`.
- `specleash diff` CI gate for spec updates that escalate risk.
- SARIF audit output for GitHub code scanning.
- Hash-chained audit log with `specleash verify-log`.
- Provenance record in every generated folder, reproducible timestamps via
  `SOURCE_DATE_EPOCH`.
- Secret-file credentials with permission checks, custom CA bundles,
  mutual TLS, TLS 1.2 floor.
- Private-network destination blocking, rate limiting, secret-in-arguments
  refusal, broader secret-shape redaction, strict config validation.
- Per-tool classification reasons for security review.
- Threat model with OWASP MCP Top 10 mapping, enterprise guide, CodeQL and
  Bandit in CI.

## 0.1.0 (unreleased)

First alpha.

- `specleash audit`: classify every operation in an OpenAPI 3.0/3.1 or
  Swagger 2.0 document into read, write, sensitive, admin, payment and
  destructive tiers, with warnings for poisoned descriptions, duplicate
  operationIds, deprecated endpoints, credential-shaped parameters, missing
  descriptions, unsupported auth and oversized tool lists.
- `specleash generate`: produce a standalone local MCP server (Python
  standard library only) with read-only tools enabled by default, a tool
  budget that refuses huge tool lists, environment-variable credentials,
  hash-pinned tool definitions, redirect refusal, argument validation,
  response caps and secret redaction.
- `specleash verify`: check a generated folder against its lock file.
- `specleash serve`: run a generated server over stdio.
