"""Command line interface for SpecLeash."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import (
    TIERS,
    SpecError,
    __version__,
    audit_spec,
    audit_to_sarif,
    diff_against_generated,
    doctor_generated,
    generate_server,
    load_json_or_yaml,
    load_policy,
    load_spec,
    render_audit,
    replay_audit_log,
    verify_audit_log,
    verify_generated,
)


def _add_tag_filters(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--include-tag", action="append", default=[], metavar="TAG",
                        help="Only include operations with this tag (repeatable).")
    parser.add_argument("--exclude-tag", action="append", default=[], metavar="TAG",
                        help="Exclude operations with this tag (repeatable).")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="specleash",
        description="Turn an OpenAPI or GraphQL spec into a local MCP server, safe by default: "
                    "read-only tools on, everything else off until you enable it.",
    )
    parser.add_argument("--version", action="version", version=f"specleash {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="Audit a spec before generating anything.")
    audit.add_argument("spec", help="OpenAPI JSON/YAML, GraphQL SDL (.graphql) or introspection JSON file, or an https URL.")
    audit.add_argument("--json", action="store_true", help="Print the full report as JSON.")
    audit.add_argument("--format", choices=["text", "json", "sarif"], default="text",
                       help="Output format. sarif feeds GitHub code scanning and other CI security tooling.")
    audit.add_argument("--policy", help="Policy file (JSON or YAML) to enforce. Violations exit non-zero.")
    audit.add_argument("--tool-budget", type=int, default=30,
                       help="Warn when more than this many tools would be enabled (default: 30).")
    audit.add_argument("--fail-on-review", action="store_true",
                       help="Exit non-zero unless readiness is 'ready with defaults'.")
    audit.add_argument("--tier-override", action="append", default=[], metavar="TOOL=TIER",
                       help="Override a tool's risk tier after human review (repeatable).")
    audit.add_argument("--trust-search-posts", action="store_true",
                       help="Treat read-like POST search/query/list endpoints as reads.")
    _add_tag_filters(audit)

    generate = sub.add_parser("generate", help="Generate a local MCP server folder.")
    generate.add_argument("spec", help="OpenAPI JSON/YAML, GraphQL SDL (.graphql) or introspection JSON file, or an https URL.")
    generate.add_argument("--out", required=True, help="Output folder for the generated server.")
    generate.add_argument("--name", help="Server name (default: API title from the spec).")
    generate.add_argument("--base-url", help="Override the API base URL from the spec. For GraphQL, the exact endpoint URL (required, pinned).")
    generate.add_argument("--auth", choices=["bearer", "api-key-header", "none"], default=None,
                          help="Credential style. GraphQL defaults to bearer; use none for public APIs.")
    generate.add_argument("--enable", action="append", default=[], metavar="TOOL",
                          help="Enable a specific tool by name (repeatable). Use for writes you have reviewed.")
    generate.add_argument("--enable-tier", action="append", default=[], choices=list(TIERS), metavar="TIER",
                          help="Enable every tool in a tier (repeatable). Prefer --enable for single tools.")
    generate.add_argument("--force", action="store_true",
                          help="Overwrite generated files if the output folder is not empty.")
    generate.add_argument("--tool-budget", type=int, default=30,
                          help="Refuse to enable more than this many tools (default: 30).")
    generate.add_argument("--allow-large-toolset", action="store_true",
                          help="Override the tool budget. You are accepting a huge tool list on purpose.")
    generate.add_argument("--policy", help="Policy file (JSON or YAML). Generation fails on any violation.")
    generate.add_argument("--approval", help="Approval file (JSON or YAML) covering enabled non-read tools, with an expiry.")
    generate.add_argument("--tier-override", action="append", default=[], metavar="TOOL=TIER",
                          help="Override a tool's risk tier after human review (repeatable).")
    generate.add_argument("--profile", help="Profile file (JSON or YAML) naming a reviewed workflow bundle of tools to enable together.")
    generate.add_argument("--trust-search-posts", action="store_true",
                          help="Treat read-like POST search/query/list endpoints as reads.")
    generate.add_argument("--interactive", action="store_true",
                          help="Pick enabled tools from a numbered list instead of flags.")
    _add_tag_filters(generate)

    verify = sub.add_parser("verify", help="Verify a generated server folder against its lock file.")
    verify.add_argument("directory", help="Generated server folder.")
    verify.add_argument("--json", action="store_true", help="Print the result as JSON.")

    doctor = sub.add_parser("doctor", help="Health-check a generated folder: lock, base URL, credential env var, enabled tools.")
    doctor.add_argument("directory", help="Generated server folder.")
    doctor.add_argument("--json", action="store_true", help="Print the result as JSON.")

    serve = sub.add_parser("serve", help="Run a generated server over stdio (your MCP client normally does this).")
    serve.add_argument("directory", help="Generated server folder.")

    sub.add_parser(
        "mcp",
        help="Run SpecLeash itself as an MCP server over stdio "
             "(audit_spec, generate_server, verify_folder).",
    )

    diff = sub.add_parser("diff", help="Compare a new spec against a generated server. Fails CI on risk escalation.")
    diff.add_argument("directory", help="Previously generated server folder.")
    diff.add_argument("spec", help="New OpenAPI or GraphQL spec file, or https URL.")
    diff.add_argument("--json", action="store_true", help="Print the diff as JSON.")
    _add_tag_filters(diff)

    verify_log = sub.add_parser("verify-log", help="Verify the hash chain in a SpecLeash audit log.")
    verify_log.add_argument("log", help="Audit log file written via SPECLEASH_AUDIT_LOG.")
    verify_log.add_argument("--json", action="store_true", help="Print the result as JSON.")

    triage = sub.add_parser("triage", help="Walk low/medium-confidence tools and write a policy file with your decisions.")
    triage.add_argument("spec", help="OpenAPI JSON/YAML, GraphQL SDL (.graphql) or introspection JSON file, or an https URL.")
    triage.add_argument("--out", default="specleash-policy.json", help="Policy file to write.")
    _add_tag_filters(triage)

    replay = sub.add_parser("replay", help="Dry-run an audit log against a generated server for compatibility.")
    replay.add_argument("log", help="Audit log file written via SPECLEASH_AUDIT_LOG.")
    replay.add_argument("directory", help="Generated server folder to check against.")
    replay.add_argument("--json", action="store_true", help="Print the result as JSON.")
    return parser


def _parse_overrides(entries: list[str]) -> dict[str, str]:
    overrides: dict[str, str] = {}
    for entry in entries:
        if "=" not in entry:
            raise SpecError(f"Tier override must look like TOOL=TIER, got: {entry}")
        tool, tier = entry.split("=", 1)
        overrides[tool.strip()] = tier.strip()
    return overrides


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "audit":
            spec, source = load_spec(args.spec)
            policy = load_policy(args.policy) if args.policy else None
            report = audit_spec(
                spec, source=source,
                include_tags=args.include_tag, exclude_tags=args.exclude_tag,
                tool_budget=args.tool_budget,
                policy=policy,
                tier_overrides=_parse_overrides(args.tier_override),
                trust_search=args.trust_search_posts,
            )
            output_format = "json" if args.json else args.format
            if output_format == "json":
                print(json.dumps(report, indent=2))
            elif output_format == "sarif":
                print(json.dumps(audit_to_sarif(report), indent=2))
            else:
                print(render_audit(report))
            if report["policy_violations"]:
                return 2
            if args.fail_on_review and report["readiness"] != "ready_with_defaults":
                return 2
            return 0

        if args.command == "generate":
            spec, source = load_spec(args.spec)
            enable = list(args.enable)
            disable: list[str] = []
            if args.interactive:
                if not sys.stdin.isatty():
                    raise SpecError("--interactive needs a terminal.")
                report = audit_spec(
                    spec, source=source,
                    include_tags=args.include_tag, exclude_tags=args.exclude_tag,
                    tier_overrides=_parse_overrides(args.tier_override),
                    trust_search=args.trust_search_posts,
                )
                tools = report["tools"]
                selected = {t["name"] for t in tools if t["enabled_by_default"]}
                print("Toggle tools by number, comma separated. Blank line when done.")
                while True:
                    for index, tool in enumerate(tools, start=1):
                        mark = "x" if tool["name"] in selected else " "
                        print(f"[{mark}] {index:>3} {tool['tier']:<12} {tool['method']:<6} {tool['path']} ({tool['name']})")
                    answer = input("Toggle numbers (blank = generate): ").strip()
                    if not answer:
                        break
                    for part in answer.split(","):
                        part = part.strip()
                        if part.isdigit() and 1 <= int(part) <= len(tools):
                            name = tools[int(part) - 1]["name"]
                            selected.symmetric_difference_update({name})
                enable = sorted(selected - {t["name"] for t in tools if t["enabled_by_default"]})
                disable = [t["name"] for t in tools if t["enabled_by_default"] and t["name"] not in selected]
            summary = generate_server(
                spec,
                out_dir=args.out,
                source=source,
                name=args.name,
                base_url=args.base_url,
                enable=enable,
                enable_tiers=args.enable_tier,
                include_tags=args.include_tag,
                exclude_tags=args.exclude_tag,
                force=args.force,
                tool_budget=args.tool_budget,
                allow_large_toolset=args.allow_large_toolset,
                policy=load_policy(args.policy) if args.policy else None,
                approval=load_json_or_yaml(args.approval, "Approval") if args.approval else None,
                tier_overrides=_parse_overrides(args.tier_override),
                profile=load_json_or_yaml(args.profile, "Profile") if args.profile else None,
                trust_search=args.trust_search_posts,
                disable=disable,
                auth_override=args.auth,
            )
            print(f"Generated {summary['server_name']} MCP server in {summary['out_dir']}")
            print(f"Tools: {summary['enabled_count']} enabled of {summary['total_tools']} total "
                  f"(read-only by default)")
            if summary["non_read_enabled"]:
                print(f"WARNING: non-read tools enabled: {', '.join(summary['non_read_enabled'])}")
            env_var = summary["auth"].get("env")
            if env_var:
                print(f"Credential: set {env_var} in your MCP client config or shell. "
                      "It was not written to disk.")
            print(f"Next: paste the ready block for your client from "
                  f"{Path(summary['out_dir']) / 'clients'} (claude-desktop, cursor, vscode, codex), "
                  "set the credential env var, then restart the client.")
            print(f"Stuck? Run: specleash doctor {summary['out_dir']}")
            print(f"Audit first if you have not: specleash audit {args.spec}")
            return 0

        if args.command == "verify":
            result = verify_generated(args.directory)
            if args.json:
                print(json.dumps(result, indent=2))
            elif result["ok"]:
                print(f"OK: {result['directory']} matches its lock file. "
                      f"{result['enabled_count']} of {result['total_tools']} tools enabled.")
                if result["non_read_enabled"]:
                    print(f"Non-read tools enabled: {', '.join(result['non_read_enabled'])}")
            else:
                print(f"FAILED: {result['directory']}")
                for problem in result["problems"]:
                    print(f"  - {problem}")
            return 0 if result["ok"] else 1

        if args.command == "doctor":
            result = doctor_generated(args.directory)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                for entry in result["checks"]:
                    mark = "ok  " if entry["ok"] else "FAIL"
                    print(f"[{mark}] {entry['name']}: {entry['detail']}")
                    if not entry["ok"] and entry["fix"]:
                        print(f"       fix: {entry['fix']}")
                print("Doctor: " + ("all good, restart your MCP client if tools do not appear."
                                     if result["ok"] else "problems above, each with its fix."))
            return 0 if result["ok"] else 1

        if args.command == "serve":
            from .runtime import main as runtime_main

            return runtime_main(["--dir", args.directory])

        if args.command == "mcp":
            from .mcp_mode import main as mcp_main

            return mcp_main()

        if args.command == "diff":
            spec, _source = load_spec(args.spec)
            result = diff_against_generated(
                args.directory, spec,
                include_tags=args.include_tag, exclude_tags=args.exclude_tag,
            )
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"Added tools: {', '.join(result['added']) or 'none'}")
                print(f"Removed tools: {', '.join(result['removed']) or 'none'}")
                for change in result["tier_changed"]:
                    marker = "ESCALATION" if change["escalation"] else "tier change"
                    print(f"{marker}: {change['name']} {change['from']} -> {change['to']}")
                if result["new_high_risk"]:
                    print(f"New high-risk tools: {', '.join(result['new_high_risk'])}")
                print("Diff gate: " + ("PASS" if result["ok"] else "FAIL, review before regenerating"))
            return 0 if result["ok"] else 2

        if args.command == "verify-log":
            result = verify_audit_log(args.log)
            if args.json:
                print(json.dumps(result, indent=2))
            elif result["ok"]:
                print(f"OK: audit log hash chain intact across {result['entries']} entries.")
            else:
                print("FAILED: audit log hash chain broken.")
                for problem in result["problems"]:
                    print(f"  - {problem}")
            return 0 if result["ok"] else 1

        if args.command == "replay":
            result = replay_audit_log(args.log, args.directory)
            if args.json:
                print(json.dumps(result, indent=2))
            elif result["ok"]:
                print(f"OK: {result['checked_tools']} recorded tool(s) still present, enabled, same tier.")
            else:
                print("FAILED: recorded workflows would break against this server.")
                for problem in result["problems"]:
                    print(f"  - {problem}")
            return 0 if result["ok"] else 1

        if args.command == "triage":
            if not sys.stdin.isatty():
                raise SpecError("triage needs a terminal.")
            spec, source = load_spec(args.spec)
            report = audit_spec(spec, source=source,
                                include_tags=args.include_tag, exclude_tags=args.exclude_tag)
            queue = [t for t in report["tools"] if t["confidence"] in {"low", "medium"}]
            print(f"{len(queue)} tool(s) need a human decision. "
                  "[r]ead [w]rite [s]ensitive [a]dmin [p]ayment [d]estructive [enter] keep [q]uit")
            overrides: dict[str, str] = {}
            keys = {"r": "read", "w": "write", "s": "sensitive",
                    "a": "admin", "p": "payment", "d": "destructive"}
            for tool in queue:
                print(f"\n{tool['method']} {tool['path']} ({tool['name']})")
                print(f"  guessed: {tool['tier']} (confidence {tool['confidence']}) "
                      f"flags: {', '.join(tool['flags']) or 'none'}")
                answer = input("  decision: ").strip().lower()
                if answer == "q":
                    break
                if answer in keys and keys[answer] != tool["tier"]:
                    overrides[tool["name"]] = keys[answer]
            policy = {"version": 1, "tool_tier_overrides": overrides}
            Path(args.out).write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
            print(f"Wrote {args.out} with {len(overrides)} override(s). "
                  f"Use it with: specleash generate <spec> --policy {args.out}")
            return 0

    except SpecError as exc:
        print(f"specleash: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
