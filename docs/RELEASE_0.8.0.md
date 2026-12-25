# SpecLeash 0.8.0 release notes and publish checklist

Status: built and pushed to main, not tagged, not published. Tag and
release wait for the maintainer's go.

## Release notes (paste into the GitHub release)

SpecLeash 0.8.0: GraphQL gets the leash.

Turn an OpenAPI or GraphQL spec into a local MCP server, safe by
default: audit first, read-only tools on, writes gated by policy and
approvals. Same five-step happy path, now for GraphQL schemas too.

GraphQL mode:

- SDL files and introspection JSON, auto-detected. Queries are read
  tools, enabled by default within the tool budget. Mutations are
  writes or higher, disabled by default, payment and destructive
  mutations need both env keys. A delete hiding behind a query field
  is classified destructive, not read.
- Generated documents are built once and hash-pinned. Argument
  values travel only in the variables map, never interpolated into
  query text, so a value cannot break out and become GraphQL syntax.
- Selection sets derive from return types with a depth cap, cycle
  handling, and secret-shaped fields never auto-selected.
- The endpoint is operator-pinned with --base-url; the schema cannot
  redirect credentials. Auth defaults to bearer from the
  environment, with --auth none and --auth api-key-header options.
- Poisoned descriptions, SSRF-shaped URL arguments nested in input
  objects, and unknown directives are flagged in the audit.
- Doctor, client snippets, dry-run, step-up preview, audit log and
  taint wrapping work on GraphQL servers unchanged.
- 101 tests, including seeded SDL fuzzing and a live fake GraphQL
  server proving mutations stay gated and injection values stay in
  variables.

Not yet: live introspection fetching, subscriptions, GraphQL file
uploads, custom directive enforcement.

Install: `uvx specleash audit ./schema.graphql` or
`pip install specleash`.

Experimental software, provided as is, no warranty. See DISCLAIMER.md.

## Publish checklist (maintainer only)

1. Confirm CI green on main (tests 3.10/3.11/3.12, security,
   scorecard).
2. Tag `v0.8.0` and create the GitHub release with the notes above.
   The release workflow publishes to PyPI via trusted publishing.
3. Verify from a clean venv: `uvx specleash --version` prints 0.8.0
   and `uvx specleash audit` runs on a GraphQL schema.
4. Re-check the M8ven listing after the push; it re-verifies per
   push.
5. Free listings update: mention GraphQL in registry and directory
   descriptions where editable.
