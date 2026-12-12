# Threat model

SpecLeash converts an OpenAPI document, which may be hostile or sloppy,
into tools an AI model can call against a real API with a real credential.
This document states what it defends against, how, and where the defence
ends. Claims beyond this document should be treated as bugs.

## Assets

- The API credential.
- Data and state reachable through the API.
- The integrity of the tool definitions the model sees.
- The audit trail of what the agent did.

## Threats and controls

**A model calls a dangerous tool by mistake or under prompt injection.**
Read-only tools are enabled by default. Write, sensitive, admin, payment
and destructive tools are generated disabled. Enabling one takes a config
edit plus `SPECLEASH_ALLOW_NON_READ=1` in the process environment, plus
`SPECLEASH_ALLOW_HIGH_RISK=1` for payment and destructive, plus an
unexpired approval when policy requires one. Calls are rate-limited.

**A hostile spec poisons tool descriptions.** Description text that looks
like an instruction to the model is replaced with a neutral description
and the tool is disabled by default. Schema and parameter descriptions get
the same treatment. Classification reasons are recorded per tool so a
reviewer can see why each tier was assigned.

**Second-order injection in API responses.** A GET endpoint can return
user-generated content containing instructions to the model. SpecLeash
cannot sanitise arbitrary API data without destroying it, so every
response is wrapped with an explicit data-boundary marker stating the
payload is untrusted data, not instructions. Treat any instruction-like
text inside API responses as hostile by default; this remains a model and
client responsibility, and read-only defaults limit the blast radius.

**A spec update quietly widens access.** Generated folders pin the spec
snapshot and tool manifest by hash; the server refuses to start on a
mismatch. `specleash diff` fails CI when a tier escalates or a new
high-risk tool appears.

**Credential leakage.** Credentials come from an environment variable or a
permission-checked secret file, are sent only to the configured base URL
host, and are never written to generated files or logs. Redirects are not
followed. A call whose arguments contain the credential value is refused.
Responses are redacted for the credential value and common secret shapes
(JWTs, cloud access key ids, private key blocks, bearer tokens) and capped
in size.

**SSRF and internal-network reach.** Destinations resolving to private,
loopback, link-local, reserved or multicast addresses are blocked unless
`allow_private_network` is set deliberately. The validated address is
pinned: the connection is forced to that IP while the Host header and TLS
SNI keep the original hostname, closing the DNS-rebinding gap between
checking and connecting. The OAuth token endpoint, when refresh is
configured, is a separate configured https URL and is not pinned.

**Oversized or confusing tool lists.** Generation refuses to enable more
than the tool budget (30 by default). Huge APIs must be narrowed by tag or
the budget raised deliberately.

**Tampered generated files.** Lock hashes cover the manifest and spec
snapshot. Unknown config keys are rejected rather than ignored. The audit
log is hash-chained and verifiable with `specleash verify-log`.

**Supply chain.** The generated server is one Python file, standard
library only. SpecLeash itself has no runtime dependencies; YAML support
is an optional extra. CI runs the test suite, CodeQL and Bandit.

## Mapping to the OWASP MCP Top 10

| Risk | SpecLeash control |
| --- | --- |
| Token mismanagement and secret exposure | Env or secret-file credentials, redaction, no credential in arguments, logs or generated files |
| Privilege escalation via scope creep | Tier classification, read-only default, policy tiers, approvals with expiry, diff gate |
| Tool poisoning | Injection-like description detection and neutralisation, hash-pinned manifest |
| Supply chain attacks | Zero-dependency generated server, small auditable codebase, CI security scanning |
| Command injection and execution | No shell anywhere; arguments are validated and sent as HTTP parameters or JSON |
| Prompt injection via contextual payloads | Tool results are data; dangerous tools are off, so injected instructions have little to act on |
| Insufficient authentication and authorization | Auth required by policy option, host allowlist, https requirement, two-key runtime gate |
| Lack of audit and telemetry | Hash-chained audit log with verification, provenance record per generated server |
| Shadow MCP servers | Generation is a reviewed, committed artifact with provenance, not an ad-hoc install |
| Context injection and over-sharing | Response size caps, secret redaction, tool budget limiting schema exposure |

## Explicit non-goals and residual risks

- **A spec that lies.** A GET endpoint that deletes data without any
  danger signal in its name, path or description will be classified read.
  Classification is heuristic. Least-privilege tokens are the backstop.
- **API-side authorization.** SpecLeash cannot narrow what a token is
  allowed to do. Scope the token.
- **The MCP client and model.** A compromised client can set environment
  keys and edit config. SpecLeash raises the bar for accidents and
  injection, not for a fully compromised host.
- **Data exfiltration through legitimate reads.** If a read tool returns
  sensitive data, the model sees it. Response caps and redaction reduce
  volume and secret leakage; they do not make sensitive reads safe.
- **OAuth flows, file uploads, GraphQL.** Out of scope in this version,
  flagged in audit output rather than silently mishandled.
