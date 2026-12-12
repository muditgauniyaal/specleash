# SpecLeash in a company

SpecLeash stays CLI-only on purpose. There is no hosted service to approve,
no data processor agreement to sign, and no vendor holding your API keys.
A security team reviews a small Python codebase, a policy file, and the
generated folder. That is the whole surface.

## The controls a security team actually asks for

**Policy as code.** One policy file, checked into your repo, enforced by
both `audit` and `generate`. Violations fail the command with a non-zero
exit code, so CI can gate on it.

```json
{
  "version": 1,
  "max_enabled_tools": 30,
  "allowed_enabled_tiers": ["read"],
  "allowed_base_hosts": ["api.internal.example.com", "*.example.com"],
  "require_https": true,
  "require_auth": true,
  "banned_tags": ["internal-admin"],
  "banned_tool_patterns": ["export_.*", ".*_delete"],
  "allow_private_network": false,
  "require_approval_for_non_read": true,
  "max_response_bytes": 500000,
  "rate_limit_per_minute": 60
}
```

```bash
specleash audit ./openapi.json --policy ./specleash-policy.json
specleash generate ./openapi.json --out ./my-mcp --policy ./specleash-policy.json
```

**Approvals with expiry.** If policy requires approval for non-read tools,
generation needs an approval file naming a human, the exact tools covered,
and an expiry date. Expired or incomplete approvals fail generation, and
the generated server checks expiry again at call time. Approvals that never
expire are how temporary access becomes permanent; SpecLeash refuses them.

```json
{
  "approved_by": "security-team@example.com",
  "tools": ["create_ticket"],
  "expires_at": "2027-01-31T00:00:00Z",
  "reason": "Support automation pilot, ticket TICKET-123"
}
```

**Two-key runtime gate.** Enabling a write tool in config is not enough.
The server process environment must also set `SPECLEASH_ALLOW_NON_READ=1`,
and payment or destructive tools need `SPECLEASH_ALLOW_HIGH_RISK=1` on top.
A config edit, a prompt injection, or a careless regeneration cannot turn
writes on by itself.

**Change gate for spec updates.** APIs change. `specleash diff` compares a
new spec against the previously generated server and fails when a tool's
risk tier escalates or a new admin, payment or destructive tool appears.

```bash
specleash diff ./my-mcp ./openapi-new.json   # exit 2 on escalation
```

**CI-native output.** `specleash audit --format sarif` emits SARIF 2.1.0
for GitHub code scanning and other security tooling. Exit codes: 0 pass,
1 error, 2 policy violation, review required, or diff escalation.

**Tamper-evident audit log.** Set `SPECLEASH_AUDIT_LOG` and every call,
including blocked and rate-limited ones, appends a hash-chained record:
timestamp, tool, tier, method, path, status, outcome. Arguments and
credentials are never logged. `specleash verify-log` checks the chain and
fails if an entry was edited or removed.

**Provenance.** Every generated folder carries `provenance.json`: generator
version, timestamp, source spec, spec and manifest hashes, policy hash,
auth type, enabled tools. Set `SOURCE_DATE_EPOCH` for reproducible
timestamps in release pipelines.

**Secrets the way platforms expect.** Environment variable by default, or a
mounted secret file (`auth.source: "file"`) for Kubernetes and Docker
secrets. Secret files that are group or world readable are refused.
Internal PKI is supported through `tls.ca_bundle`, and mutual TLS through
`tls.client_cert` and `tls.client_key`. TLS 1.2 is the floor.

**Network containment.** The server only talks to the configured base URL
host, never follows redirects, and blocks destinations that resolve to
private, loopback or link-local addresses unless `allow_private_network`
is set deliberately, ideally through policy. Internal APIs are a decision,
not an accident.

## Suggested rollout

1. Security team writes the policy file. Start read-only.
2. Each team audits its API spec in CI with `--policy` and `--format sarif`.
3. Generated servers are committed or built in CI, verified with
   `specleash verify`, and reviewed like any other code change. The
   manifest diff is the review surface: every tool, its tier, and the
   reasons it got that tier.
4. Non-read tools go through the approval file, with an expiry and a
   ticket reference. Renewal is a fresh decision.
5. Spec updates run `specleash diff` in CI. Escalations need a human.
6. Tokens are least-privilege or read-only wherever the API allows it.
   SpecLeash is the second layer, never a substitute for scoped credentials.

## Air-gapped and regulated environments

Generation needs no network access when the spec is a local file. The
generated server has zero dependencies beyond Python 3.10+ standard
library, so there is no package registry in the runtime path and no
supply-chain surface to mirror. SpecLeash itself is one small package;
vendor it or mirror it like any other internal tool.

## What SpecLeash is not

Not an identity provider, not an API gateway, not a DLP product, and not a
substitute for API-side authorization. If the token can delete production
data, the correct fix is a narrower token. SpecLeash makes sure the agent
is not handed the delete tool in the first place, and that turning it on
takes a policy, an approval, and two environment keys.
