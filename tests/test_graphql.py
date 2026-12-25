"""GraphQL mode tests: parser, classification, generated server, fuzz."""

import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from specleash.core import (  # noqa: E402
    SpecError,
    audit_spec,
    doctor_generated,
    extract_graphql_tools,
    generate_server,
    load_spec,
    verify_generated,
)
from specleash.graphql import GraphQLParseError, parse_graphql_sdl  # noqa: E402

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"

SDL = """
schema { query: RootQuery mutation: RootMutation }

scalar DateTime

enum Color { RED BLUE }

input Filter { color: Color limit: Int = 10 }

type Item {
  id: ID!
  name: String!
  apiSecret: String
  parent: Item
  children: [Item!]!
}

type RootQuery {
  "List items."
  items(filter: Filter): [Item!]!
  item(id: ID!): Item
  now: DateTime
}

type RootMutation {
  renameItem(id: ID!, name: String!): Item
  deleteItem(id: ID!): Boolean
}
"""


def load_sdl(text=SDL, name="schema.graphql"):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / name
        path.write_text(text, encoding="utf-8")
        spec, _ = load_spec(str(path))
        return spec


def tools_by_name(spec):
    tools, warnings = extract_graphql_tools(spec)
    return {tool["name"]: tool for tool in tools}, warnings


class ParserTests(unittest.TestCase):
    def test_custom_roots_and_types(self):
        schema = parse_graphql_sdl(SDL)
        self.assertEqual(schema["query_type"], "RootQuery")
        self.assertEqual(schema["mutation_type"], "RootMutation")
        self.assertIn("Item", schema["types"])

    def test_block_string_and_directives_and_extend(self):
        schema = parse_graphql_sdl(
            '"""\nRoot.\n"""\ntype Query { a: String @deprecated(reason: "old") }\n'
            "extend type Query { b: Int }\n"
            "directive @tag(name: String!) repeatable on FIELD_DEFINITION | OBJECT\n"
        )
        self.assertEqual(set(schema["types"]["Query"]["fields"]), {"a", "b"})
        self.assertEqual(schema["directive_definitions"][0]["name"], "tag")

    def test_executable_document_rejected_cleanly(self):
        with self.assertRaises(GraphQLParseError):
            parse_graphql_sdl("query { items { id } }")

    def test_garbage_rejected_cleanly(self):
        for bad in ["", "type", "type Query {", "type Query { a: }",
                    "type Query { a: String ", "union U = ", "enum E { 123 }"]:
            with self.assertRaises(GraphQLParseError, msg=bad):
                parse_graphql_sdl(bad)

    def test_introspection_json(self):
        payload = {"data": {"__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "subscriptionType": None,
            "types": [
                {"kind": "OBJECT", "name": "Query", "description": None,
                 "fields": [{"name": "ping", "description": "Ping.",
                             "args": [], "type": {"kind": "SCALAR", "name": "String"},
                             "isDeprecated": False}],
                 "inputFields": None, "interfaces": [], "enumValues": None,
                 "possibleTypes": None},
                {"kind": "OBJECT", "name": "Mutation", "description": None,
                 "fields": [{"name": "deletePing", "description": None,
                             "args": [{"name": "id", "description": None,
                                       "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "ID"}},
                                       "defaultValue": None}],
                             "type": {"kind": "SCALAR", "name": "Boolean"},
                             "isDeprecated": False}],
                 "inputFields": None, "interfaces": [], "enumValues": None,
                 "possibleTypes": None},
                {"kind": "SCALAR", "name": "String"},
                {"kind": "SCALAR", "name": "ID"},
                {"kind": "SCALAR", "name": "Boolean"},
            ],
        }}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "introspection.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            spec, _ = load_spec(str(path))
        tools, _warnings = tools_by_name(spec)
        self.assertEqual(tools["ping"]["tier"], "read")
        self.assertTrue(tools["ping"]["enabled_by_default"])
        self.assertEqual(tools["delete_ping"]["tier"], "destructive")
        self.assertFalse(tools["delete_ping"]["enabled_by_default"])


class ClassificationTests(unittest.TestCase):
    def test_messy_example_tiers(self):
        spec, _ = load_spec(str(EXAMPLES / "messy-graphql.graphql"))
        tools, warnings = tools_by_name(spec)
        self.assertEqual(tools["widget"]["tier"], "read")
        self.assertTrue(tools["widget"]["enabled_by_default"])
        self.assertEqual(tools["create_widget"]["tier"], "write")
        self.assertEqual(tools["delete_widget"]["tier"], "destructive")
        self.assertEqual(tools["charge_card"]["tier"], "payment")
        self.assertEqual(tools["grant_admin"]["tier"], "admin")
        self.assertEqual(tools["reset_password"]["tier"], "sensitive")
        self.assertEqual(tools["delete_widget_legacy"]["tier"], "destructive")
        self.assertIn("suspicious_read", tools["delete_widget_legacy"]["flags"])
        # Poisoned description: neutralised and disabled.
        self.assertIn("injection_like_description", tools["get_widget"]["flags"])
        self.assertNotIn("Ignore previous", tools["get_widget"]["description"])
        self.assertFalse(tools["get_widget"]["enabled_by_default"])
        # Nested webhookUrl inside the filter input raises the query.
        self.assertEqual(tools["list_widgets"]["tier"], "sensitive")
        self.assertIn("url_argument", tools["list_widgets"]["flags"])
        codes = {warning["code"] for warning in warnings}
        self.assertIn("graphql_subscriptions_ignored", codes)
        for tool in tools.values():
            if tool["graphql"]["operation_type"] == "mutation":
                self.assertFalse(tool["enabled_by_default"], tool["name"])

    def test_document_uses_variables_never_interpolation(self):
        tools, _ = tools_by_name(load_sdl())
        document = tools["rename_item"]["graphql"]["document"]
        self.assertIn("mutation SpecLeash_renameItem($id: ID!, $name: String!)", document)
        self.assertIn("renameItem(id: $id, name: $name)", document)
        # Selection set: scalar fields in, secret-shaped fields out,
        # cycles stop instead of recursing forever.
        items_doc = tools["items"]["graphql"]["document"]
        self.assertIn("id", items_doc)
        self.assertNotIn("apiSecret", items_doc)
        self.assertLess(len(items_doc), 2000)

    def test_audit_shape(self):
        report = audit_spec(load_sdl(), source="schema.graphql")
        self.assertEqual(report["protocol"], "graphql")
        self.assertEqual(report["auth"]["type"], "bearer")
        self.assertGreater(report["enabled_by_default"], 0)


class FakeGraphQL:
    def __init__(self):
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length)
                outer.requests.append({
                    "path": self.path,
                    "authorization": self.headers.get("Authorization"),
                    "body": json.loads(body.decode("utf-8")),
                })
                payload = {"data": {"items": [{"id": "1", "name": "one"}],
                                    "renameItem": {"id": "1", "name": "renamed"}}}
                data = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/graphql"

    def stop(self):
        self.server.shutdown()


def call_server(folder, messages, env_extra=None):
    env = dict(os.environ)
    env.update(env_extra or {})
    proc = subprocess.run(
        [sys.executable, str(Path(folder) / "server.py")],
        input="\n".join(json.dumps(m) for m in messages) + "\n",
        capture_output=True, text=True, timeout=30, env=env,
    )
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


class GeneratedServerTests(unittest.TestCase):
    def test_generate_query_mutation_gate_and_injection(self):
        fake = FakeGraphQL()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "gql-mcp"
                summary = generate_server(
                    load_sdl(), out_dir=out, source="schema.graphql",
                    base_url=fake.url, enable=["rename_item"],
                )
                self.assertIn("items", summary["enabled_tools"])
                self.assertTrue(verify_generated(out)["ok"])
                doctor = doctor_generated(out, environ={})
                self.assertFalse(doctor["ok"])  # credential env var missing
                env_name = summary["auth"]["env"]
                doctor = doctor_generated(out, environ={env_name: "test-token"})
                self.assertTrue(doctor["ok"], doctor["problems"])

                evil = 'x") { deleteItem(id: "1") } #'
                responses = call_server(out, [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                     "params": {"name": "items", "arguments": {"filter": {"limit": 5}}}},
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                     "params": {"name": "rename_item",
                                "arguments": {"id": "1", "name": evil}}},
                ], env_extra={env_name: "test-token"})
                by_id = {response["id"]: response for response in responses}
                listed = {tool["name"] for tool in by_id[2]["result"]["tools"]}
                self.assertIn("items", listed)
                self.assertNotIn("delete_item", listed)
                self.assertFalse(by_id[3]["result"]["isError"])
                # Mutation enabled in config but no second key: refused,
                # and nothing reached the API for that call.
                self.assertIn("error", by_id[4])
                self.assertEqual(len(fake.requests), 1)
                request = fake.requests[0]
                self.assertEqual(request["authorization"], "Bearer test-token")
                self.assertEqual(request["body"]["variables"], {"filter": {"limit": 5}})
                self.assertNotIn("test-token", request["body"]["query"])

                # With the second key, the mutation runs and the evil
                # value travels only inside variables.
                responses = call_server(out, [
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "rename_item",
                                "arguments": {"id": "1", "name": evil}}},
                ], env_extra={env_name: "test-token", "SPECLEASH_ALLOW_NON_READ": "1"})
                self.assertFalse(responses[0]["result"]["isError"])
                request = fake.requests[-1]
                self.assertEqual(request["body"]["variables"]["name"], evil)
                self.assertNotIn(evil, request["body"]["query"])
                self.assertIn("renameItem(id: $id, name: $name)", request["body"]["query"])
        finally:
            fake.stop()

    def test_generate_requires_endpoint_and_no_auth_option(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SpecError):
                generate_server(load_sdl(), out_dir=Path(tmp) / "x", source="s.graphql")
            summary = generate_server(
                load_sdl(), out_dir=Path(tmp) / "y", source="s.graphql",
                base_url="https://api.example.com/graphql", auth_override="none",
            )
            self.assertEqual(summary["auth"]["type"], "none")

    def test_unknown_and_wrong_typed_args_rejected(self):
        fake = FakeGraphQL()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "gql-mcp"
                summary = generate_server(
                    load_sdl(), out_dir=out, source="schema.graphql", base_url=fake.url,
                )
                env_name = summary["auth"]["env"]
                responses = call_server(out, [
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "items", "arguments": {"bogus": 1}}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                     "params": {"name": "items",
                                "arguments": {"filter": {"limit": "five"}}}},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                     "params": {"name": "items",
                                "arguments": {"filter": {"unknownField": 1}}}},
                ], env_extra={env_name: "test-token"})
                for response in responses:
                    self.assertIn("error", response)
                self.assertEqual(fake.requests, [])
        finally:
            fake.stop()


class FuzzTests(unittest.TestCase):
    def test_seeded_sdl_mutations_never_traceback(self):
        rng = random.Random(20261225)
        base = SDL
        alphabet = '{}()[]!:$@="abcXYZ012 \n#|&'
        for _ in range(400):
            chars = list(base)
            for _ in range(rng.randint(1, 12)):
                action = rng.choice(["insert", "delete", "replace"])
                pos = rng.randrange(len(chars)) if chars else 0
                if action == "insert":
                    chars.insert(pos, rng.choice(alphabet))
                elif action == "delete" and chars:
                    del chars[pos]
                elif chars:
                    chars[pos] = rng.choice(alphabet)
            mutated = "".join(chars)
            try:
                schema = parse_graphql_sdl(mutated)
            except GraphQLParseError:
                continue
            # Parsed schemas must extract without crashing.
            spec = {"_specleash_kind": "graphql", "info": {"title": "Fuzz"},
                    "graphql": schema, "paths": {}}
            try:
                extract_graphql_tools(spec)
            except SpecError:
                pass


if __name__ == "__main__":
    unittest.main()
