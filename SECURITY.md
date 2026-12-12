# Security policy

SpecLeash is a local tool. It runs on your machine, generates a local MCP
server, and that server calls the API you configured with a credential you
supply through an environment variable. There is no hosted service, no
telemetry, and no account.

## Reporting a vulnerability

Please report security issues privately through GitHub's private
vulnerability reporting on this repository (Security tab, "Report a
vulnerability") instead of opening a public issue. Include the version, a
minimal spec or generated folder that reproduces the problem, and what an
attacker or a malicious spec could achieve. Do not include real credentials.

You can expect an acknowledgement when the report is read. This is a small
alpha project maintained in spare time, so there is no response-time or
fix-time guarantee.

## Supported versions

Only the latest release is supported. Fixes land on the main branch.

## Scope notes

In scope: credential leakage, lock-file bypass, a malicious spec producing a
server that does something the audit did not disclose, argument validation
bypasses, and classification misses that enable a dangerous tool by default.

Out of scope: an API that lies in its own spec (a GET that deletes without
saying so), a credential with broader permissions than the user intended,
and MCP clients that ignore tool annotations. Use a least-privilege or
read-only token wherever the API offers one; SpecLeash is a second layer,
not a substitute for scoped credentials.

## Using SpecLeash safely

- Read the audit output before generating, and the manifest before enabling
  any non-read tool.
- Enable write tools one at a time, for a reason you can state.
- Keep generated client config files private if they contain a real token.
  Prefer your client's secret storage where available.
- Regenerate after spec changes instead of editing the manifest; the lock
  file exists to make silent changes fail loudly.
