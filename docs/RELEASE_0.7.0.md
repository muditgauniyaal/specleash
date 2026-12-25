# SpecLeash 0.7.0 release notes and publish checklist

Status: prepared locally, not published. Nothing in this release has
left the maintainer's machine yet.

## Release notes (paste into the GitHub release)

SpecLeash 0.7.0: safety first, zero extra friction.

Turn an OpenAPI spec into a local MCP server, safe by default: audit
first, read-only tools on, writes gated by policy and approvals. The
happy path is unchanged and stays short: audit, generate, paste the
client block, set one env var, restart your client.

Safety, proven by tests against live decoy servers
(`docs/ADVERSARIAL.md`):

- A hostile spec cannot redirect your credential: `servers[]` and
  operation-level server overrides cannot beat the operator-pinned
  base URL, remote `$ref`s are never fetched, an `Authorization`
  parameter cannot override your token, and redirects are never
  followed with the credential.
- Poison hidden at the end of a 20 KB description is caught: the scan
  runs on the full text before the new 1,000-char description cap,
  and oversized descriptions are flagged, never silently cut.
- Path traversal, CRLF header injection, SSRF-shaped URL arguments
  (flagged, tier raised, off by default), parser DoS payloads,
  catastrophic policy regexes, unicode lookalike tool names, and
  instruction-shaped API responses (marked, still delivered as data)
  are all covered.
- 86 tests, up from 52, including seeded fuzzing of mutated specs.

Usability:

- `specleash doctor <folder>` health-checks a generated server and
  prints the fix for every problem.
- Generated folders now include ready-to-paste client blocks for
  Claude Desktop, Cursor, VS Code and Codex under `clients/`.
- Install with `uvx specleash audit ./openapi.json` or
  `pip install specleash` (add `[yaml]` for YAML specs).

Already listed on the M8ven Trust Index as a verified publisher with
clean static findings (no credential exfiltration, no sensitive file
access, no obfuscation); not graded yet:
https://m8ven.ai/mcp/muditgauniyaal/specleash

Experimental software, provided as is, no warranty. See DISCLAIMER.md.

## Publish checklist (maintainer only)

Order matters: PyPI trusted publishing needs the workflow on GitHub
first, and the README install line becomes true only once PyPI has
the package.

1. Review the local diff. Nothing is committed yet.
2. Commit and push to `main` on GitHub. Note: workflow files cannot
   be pushed through the Muse GitHub connector (it lacks the
   workflows permission, established in December 2026). Add
   `.github/workflows/release.yml` and
   `.github/workflows/scorecard.yml` via the GitHub web editor,
   exactly as the existing workflows were added.
3. Create a PyPI account if needed, enable 2FA.
4. On PyPI, add a pending trusted publisher for project `specleash`:
   owner `muditgauniyaal`, repository `specleash`, workflow
   `release.yml`, environment `pypi`. No API token is stored anywhere.
5. In the GitHub repo settings, create the `pypi` environment
   (Settings, Environments). Optionally require your approval on it,
   so a tag alone cannot publish without one click from you.
6. Tag and push: `git tag v0.7.0 && git push origin v0.7.0`. The
   release workflow runs the tests, builds sdist and wheel,
   smoke-tests the wheel in a clean venv, then publishes to PyPI.
7. Verify from a clean machine or venv:
   `uvx specleash --version` and
   `uvx specleash audit https://petstore3.swagger.io/api/v3/openapi.json`.
8. Create the GitHub release for `v0.7.0` with the notes above and
   attach the sdist and wheel from the workflow artifacts.
9. Update the README install line: remove "coming with the v0.7.0
   release (not on PyPI yet)" once step 7 passes. Until then the
   clone instructions stay primary and true.
10. List it where MCP users look: the official MCP registry
    (needs a `server.json`), awesome-mcp-servers, and similar
    directories. Free listings only.
11. TODO, supply-chain hardening: pin every GitHub Action to a full
    commit SHA (checkout, setup-python, upload/download-artifact,
    pypa/gh-action-pypi-publish, ossf/scorecard-action,
    codeql-action). SHAs must be copied from the actions' real
    releases, never guessed, which is why this is a checklist item
    and not already done. Dependabot can keep pins updated.
12. Regenerate `sbom.cdx.json` (`python3 tools/make_sbom.py`) and the
    demo (`python3 tools/make_demo.py`) if anything changed after
    this file was written, so both match the shipped code.
13. M8ven Trust Index: SpecLeash is already auto-listed there as a
    verified publisher with clean findings, not graded yet
    (https://m8ven.ai/mcp/muditgauniyaal/specleash, last read
    25 Dec 2026 at commit 355c329). The README badge uses the
    `?variant=verified` form; once a grade exists, switching to the
    scored badge is one URL change (drop the variant parameter).
    - Sign in to see the full report and what scoring needs. The
      listing was automatic; the Verified Publisher status is
      already done by the maintainer.
    - After the v0.7.0 push, re-check the listing: it re-verifies
      per push, so confirm the new commit reads clean too.
