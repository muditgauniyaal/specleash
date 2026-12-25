# Changelog

## 0.8.1

Registry pack: SpecLeash itself becomes an MCP server, so the official
MCP registry listing points at a real runnable server, not a generator
CLI pretending to be one.

### Added

- `specleash mcp`: stdio MCP server (dual-mode protocol, same patterns
  as generated servers) exposing exactly three tools. `audit_spec`
  (read-only) classifies a spec by risk. `generate_server` writes a
  leashed server folder into an explicit `out_dir` only, refuses
  system, home, root, and working-directory destinations, and refuses
  overwrite unless `force` is set. `verify_folder` (read-only) checks
  a generated folder against its hash lock.
- Safety boundaries for agent-supplied arguments: no tool executes a
  generated server or calls the target API; no tool accepts credential
  values (auth style plus an environment variable NAME only,
  secret-shaped arguments refused); `spec_url` must be public https,
  private, loopback, and link-local hosts refused; credential-shaped
  local paths refused; unknown tools and arguments rejected; errors
  are clean and name the fix. Spec-derived output is taint-wrapped as
  untrusted data.
- `server.json` for the official MCP registry:
  `io.github.muditgauniyaal/specleash`, PyPI package `specleash`,
  `uvx` runtime hint, `mcp` package argument, stdio transport. README
  carries the `mcp-name` ownership marker the registry checks in the
  published PyPI description.
- 13 new tests (114 total): protocol over stdio subprocess, audit on
  both messy examples, generate and verify round trip, overwrite and
  dangerous-destination refusal, secret-shaped argument refusal,
  private spec URL refusal, registry file shape and marker.

## 0.8.0

GraphQL mode: the same safety core, a second input format. No new
mandatory steps; audit and generate accept GraphQL files exactly where
they accepted OpenAPI files.

### Added

- GraphQL SDL (`.graphql` / `.gql`) and introspection JSON inputs,
  auto-detected by extension and content. Hand-rolled stdlib parser:
  type, input, enum, scalar, interface, union, schema, extend and
  directive definitions, string and block-string descriptions,
  custom root type names. Executable documents and malformed schemas
  fail with clean line-numbered errors, never tracebacks. Seeded fuzz
  mutations of the example schema are in the test suite.
- Query fields are read tools, enabled by default within the tool
  budget, unless danger signals say otherwise (a delete-shaped query
  is destructive and off). Mutation fields are write or higher via
  the existing keyword classification, never reads, disabled by
  default, with the two-key env gate, approvals and policy applying
  exactly as for OpenAPI tools.
- Generated documents are built once at generation time and
  hash-pinned in the manifest. Argument values travel only in the
  GraphQL variables map, never interpolated into query text.
  Selection sets derive from return types with a depth cap, cycle
  handling, a total field cap, fields with required arguments
  skipped, and secret-shaped fields never auto-selected.
- Endpoint is operator-pinned with `--base-url` (required for
  GraphQL, schemas carry no endpoint). Auth defaults to bearer from
  the environment; `--auth none` and `--auth api-key-header` cover
  public and key-header APIs. Doctor, client snippets, dry-run,
  step-up preview, audit log, taint wrapping and secret redaction
  all work on GraphQL servers unchanged.
- Nested input objects are validated recursively at call time
  (unknown fields, required fields, enum values, types), and nested
  URL-shaped or sensitive argument names count for classification,
  not only top-level ones. This also tightens OpenAPI body handling.
- `examples/messy-graphql.graphql`: delete and payment mutations,
  admin grant, poisoned description, webhook URL in a filter input.

### Not supported yet

- Live introspection fetching, subscriptions, GraphQL file uploads,
  and custom directive enforcement (unknown directives are flagged
  in the audit). SDL over https URL works through the existing spec
  fetch path; introspection results are file inputs.

## 0.7.0

Safety first, friction budget second: nothing below adds a mandatory
step to the read-only happy path (audit, generate, paste client config,
set one env var, restart client). Guards trigger only on genuinely
dangerous input, and every refusal names its one-line fix.

### Safety

- Description cap with honest flagging: tool descriptions are capped at
  1,000 chars and oversized ones are flagged `description_truncated` in
  the audit. The poison scan now runs on the full original text first
  (operation, parameter and schema descriptions), so an instruction
  hidden past the cap is caught and the tool disabled, never silently
  cut away. Schema titles are capped too.
- Adversarial test suite (`tests/test_adversarial.py`, documented in
  `docs/ADVERSARIAL.md`): hostile `servers[]` cannot redirect a pinned
  credential, operation-level `servers` is ignored, remote `$ref`s are
  never fetched, an `Authorization` header parameter cannot override
  the operator credential, DELETE and admin/reset are off by default,
  poison hidden in a 20 KB description is caught, and redirects are
  never followed with the credential. Proven against live local decoy
  servers, not asserted from code reading.
- Path-parameter traversal refused in the generated server: `..`,
  encoded and double-encoded dot segments, backslash traversal,
  leading slashes and absolute URLs never reach the wire. Ordinary ids,
  including ones with slashes, still work.
- Header values with control characters (CRLF injection) are refused;
  query values were and are percent-encoded.
- URL-typed arguments (`webhook_url`, `callback_url`, `redirect_uri`,
  `format: uri` and friends) are SSRF-shaped: flagged `url_argument`
  in the audit and raised to at least the sensitive tier, so they are
  off by default. Generation never hard-fails; a human tier override
  after review still wins.
- Parser DoS guards: spec depth cap (100), node budget (1,000,000,
  counted with early stop so YAML anchor expansion is bounded work),
  path count cap (20,000), invalid YAML and over-nested JSON now fail
  with a clean error instead of a traceback. Real specs come nowhere
  near these limits.
- Policy regex ReDoS guard: nested-quantifier patterns are rejected at
  generate time with a rewrite hint, pattern length is capped, and the
  generated server caps checked values at 4,096 chars and re-checks
  the pattern shape for hand-edited configs.
- Response-side injection marker: upstream response text containing
  instruction-shaped patterns is delivered as data with an explicit
  `instruction_like="true"` marker and warning line inside the taint
  wrapper. Content is never silently blocked.
- Unicode operationIds (zero-width, lookalike letters) are normalised
  to plain ASCII tool names and flagged `unicode_operation_id`; two
  tools can never render identically.
- Step-up approval preview shows the exact resolved request (method,
  substituted path, base URL) with sensitive argument values masked
  and never the credential, bound by the existing HMAC state to the
  same tool and arguments.
- Seeded fuzz tests: 500 mutated specs through audit and 40 through
  generate never traceback, only clean errors or success (this caught
  and fixed a crash on non-object `paths`). Classifier invariants:
  DELETE never classifies as read, payment keywords never read.

### Adoption

- PyPI-ready packaging: complete metadata, classifiers, URLs,
  `MANIFEST.in`, and a trusted-publishing release workflow
  (`.github/workflows/release.yml`) that tests, builds, smoke-tests
  the wheel in a clean venv, then publishes on a `v*` tag. Not yet
  published; see `docs/RELEASE_0.7.0.md`.
- README restructured: one-line disclaimer, real-output audit demo
  (`assets/demo-audit.svg`, regenerated by `tools/make_demo.py`) at
  the top, install line marked as landing with this release.
- Supply-chain dogfood: `sbom.cdx.json` CycloneDX SBOM for SpecLeash
  itself (`tools/make_sbom.py`), OpenSSF Scorecard workflow prepared
  (`.github/workflows/scorecard.yml`).

### Usability

- `specleash doctor <folder>`: lock integrity, base URL host,
  credential env var presence (name only, value never read into
  output), enabled and non-read tools, each failure with its fix.
- Ready-to-paste client blocks in every generated folder under
  `clients/` (Claude Desktop, Cursor, VS Code, Codex), credential as
  placeholder only. Generate output now points at them and at doctor.
- Test count: 52 to 86.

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
