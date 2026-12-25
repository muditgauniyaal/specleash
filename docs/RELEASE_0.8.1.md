# SpecLeash 0.8.1 release notes and registry publish checklist

Status: built and pushed to main, not tagged, not published, not in
the official MCP registry yet. Tag, PyPI publish, and registry publish
wait for the maintainer's go, in that order.

## Release notes (paste into the GitHub release)

SpecLeash 0.8.1: SpecLeash itself is now an MCP server.

`specleash mcp` runs SpecLeash over stdio with exactly three tools:
`audit_spec` (read-only risk classification), `generate_server`
(writes a leashed server folder into an explicit output folder), and
`verify_folder` (read-only hash-lock check). An agent can now audit
and leash an API without leaving the client.

Safety boundaries, because tool arguments are model-supplied:

- No tool executes a generated server or calls the target API.
- No tool accepts credential values. Generation takes an auth style
  and an environment variable name only; secret-shaped arguments are
  refused.
- `generate_server` writes only inside the named `out_dir`, refuses
  system, home, root, and working-directory destinations, and refuses
  overwrite unless `force` is set.
- `spec_url` must be public https; private, loopback, and link-local
  hosts are refused. Credential-shaped local paths are refused.
- Spec-derived output is taint-wrapped as untrusted data. Unknown
  tools and arguments are rejected, errors name the fix.
- 114 tests, including stdio protocol subprocess tests and refusal
  cases for every boundary above.

This release also carries the official MCP registry pack:
`server.json` for `io.github.muditgauniyaal/specleash` (PyPI package,
uvx, stdio) and the `mcp-name` ownership marker in the README the
registry verifies against the published PyPI description.

Install: `uvx specleash mcp` or `pip install specleash`.

Experimental software, provided as is, no warranty. See DISCLAIMER.md.

## Publish checklist (maintainer only)

Order matters: the registry checks the marker inside the published
PyPI package, so 0.8.1 must be on PyPI before the registry publish.

1. Confirm CI green on main (tests 3.10/3.11/3.12, security,
   scorecard).
2. Tag `v0.8.1` and create the GitHub release with the notes above.
   The release workflow publishes to PyPI via trusted publishing.
3. Verify from a clean venv: `pip install specleash==0.8.1`,
   `specleash --version` prints 0.8.1, and `specleash mcp` answers
   tools/list with audit_spec, generate_server, verify_folder.
4. Install the registry publisher CLI (`mcp-publisher`, Homebrew or
   the prebuilt binary from the modelcontextprotocol/registry
   releases page).
5. From the repo root: `mcp-publisher validate` against
   `server.json`. Fix anything it flags before publishing; the name
   field cannot be renamed after publishing.
6. `mcp-publisher login github` and complete the device flow in the
   browser (maintainer step, GitHub account muditgauniyaal). The
   namespace `io.github.muditgauniyaal/*` requires this auth.
7. `mcp-publisher publish`. The registry verifies the
   `mcp-name: io.github.muditgauniyaal/specleash` marker in the
   published PyPI README; if validation fails, check the marker is in
   the 0.8.1 package description and matches server.json exactly.
8. Verify the listing through the registry API
   (registry.modelcontextprotocol.io) and `mcp-publisher status`.
9. Re-check the M8ven listing after the push; it re-verifies per
   push. Update directory descriptions to mention MCP mode where
   editable. Free listings only.
