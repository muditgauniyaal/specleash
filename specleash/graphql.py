"""GraphQL SDL and introspection parsing for SpecLeash.

Standard library only, deliberately small: this parses schema documents
(type, input, enum, scalar, interface, union, schema, extend, directive
definitions), not executable documents. Anything it cannot parse cleanly
raises GraphQLParseError with a line number; it never guesses.

The output is a plain JSON-able dict so it can live in spec.snapshot.json
and be hash-pinned exactly like an OpenAPI document.
"""

from __future__ import annotations

import re
from typing import Any

MAX_TOKENS = 400_000
MAX_TYPES = 5_000
MAX_FIELDS_PER_TYPE = 2_000
MAX_TYPE_DEPTH = 12

_NAME_START = re.compile(r"[_A-Za-z]")
_NAME_CHAR = re.compile(r"[_0-9A-Za-z]")
_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


class GraphQLParseError(Exception):
    """Raised when a GraphQL schema cannot be parsed cleanly."""


class _Token:
    __slots__ = ("kind", "value", "line")

    def __init__(self, kind: str, value: str, line: int) -> None:
        self.kind = kind
        self.value = value
        self.line = line

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<{self.kind} {self.value!r} line {self.line}>"


def _tokenise(text: str) -> list[_Token]:
    tokens: list[_Token] = []
    index = 0
    line = 1
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\n":
            line += 1
            index += 1
            continue
        if char in " \t\r,﻿":
            index += 1
            continue
        if char == "#":
            while index < length and text[index] != "\n":
                index += 1
            continue
        if text.startswith('"""', index):
            end = text.find('"""', index + 3)
            if end == -1:
                raise GraphQLParseError(f"Unterminated block string starting at line {line}.")
            raw = text[index + 3:end]
            tokens.append(_Token("STRING", _dedent_block(raw), line))
            line += text[index:end + 3].count("\n")
            index = end + 3
            continue
        if char == '"':
            end = index + 1
            pieces: list[str] = []
            while end < length and text[end] != '"':
                if text[end] == "\n":
                    raise GraphQLParseError(f"Unterminated string at line {line}.")
                if text[end] == "\\" and end + 1 < length:
                    escape = text[end + 1]
                    simple = {'"': '"', "/": "/", "\\": "\\", "b": "\b",
                              "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
                    if escape == "u":
                        hex_part = text[end + 2:end + 6]
                        if len(hex_part) != 4 or not all(c in "0123456789abcdefABCDEF" for c in hex_part):
                            raise GraphQLParseError(f"Bad unicode escape in string at line {line}.")
                        pieces.append(chr(int(hex_part, 16)))
                        end += 6
                        continue
                    if escape not in simple:
                        raise GraphQLParseError(f"Bad escape in string at line {line}.")
                    pieces.append(simple[escape])
                    end += 2
                    continue
                pieces.append(text[end])
                end += 1
            if end >= length:
                raise GraphQLParseError(f"Unterminated string at line {line}.")
            tokens.append(_Token("STRING", "".join(pieces), line))
            index = end + 1
            continue
        if text.startswith("...", index):
            tokens.append(_Token("PUNCT", "...", line))
            index += 3
            continue
        if char in "!$():=@[]{}|&":
            tokens.append(_Token("PUNCT", char, line))
            index += 1
            continue
        if _NAME_START.match(char):
            end = index + 1
            while end < length and _NAME_CHAR.match(text[end]):
                end += 1
            tokens.append(_Token("NAME", text[index:end], line))
            index = end
            continue
        if char == "-" or char.isdigit():
            match = _NUMBER.match(text, index)
            if not match:
                raise GraphQLParseError(f"Bad number at line {line}.")
            tokens.append(_Token("NUMBER", match.group(0), line))
            index = match.end()
            continue
        raise GraphQLParseError(f"Unexpected character {char!r} at line {line}.")
    tokens.append(_Token("EOF", "", line))
    if len(tokens) > MAX_TOKENS:
        raise GraphQLParseError(f"GraphQL schema has more than {MAX_TOKENS} tokens; refusing to parse it.")
    return tokens


def _dedent_block(raw: str) -> str:
    lines = raw.split("\n")
    indents = [
        len(line) - len(line.lstrip(" "))
        for line in lines[1:] if line.strip()
    ]
    common = min(indents) if indents else 0
    cleaned = [lines[0]] + [line[common:] if len(line) >= common else line for line in lines[1:]]
    while cleaned and not cleaned[0].strip():
        cleaned.pop(0)
    while cleaned and not cleaned[-1].strip():
        cleaned.pop()
    return "\n".join(cleaned).replace('\\"""', '"""')


class _Parser:
    def __init__(self, text: str) -> None:
        self.tokens = _tokenise(text)
        self.pos = 0
        self.schema: dict[str, Any] = {
            "query_type": None,
            "mutation_type": None,
            "subscription_type": None,
            "types": {},
            "directive_definitions": [],
            "warnings": [],
        }

    # -- token helpers ---------------------------------------------------
    def peek(self) -> _Token:
        return self.tokens[self.pos]

    def advance(self) -> _Token:
        token = self.tokens[self.pos]
        if token.kind != "EOF":
            self.pos += 1
        return token

    def error(self, message: str) -> GraphQLParseError:
        return GraphQLParseError(f"{message} (line {self.peek().line}).")

    def expect_punct(self, value: str) -> None:
        token = self.advance()
        if token.kind != "PUNCT" or token.value != value:
            raise GraphQLParseError(
                f"Expected '{value}' but found {token.value!r} (line {token.line})."
            )

    def skip_punct(self, value: str) -> bool:
        token = self.peek()
        if token.kind == "PUNCT" and token.value == value:
            self.pos += 1
            return True
        return False

    def expect_name(self, what: str = "a name") -> str:
        token = self.advance()
        if token.kind != "NAME":
            raise GraphQLParseError(f"Expected {what} but found {token.value!r} (line {token.line}).")
        return token.value

    def skip_description(self) -> str:
        if self.peek().kind == "STRING":
            return self.advance().value
        return ""

    # -- grammar ---------------------------------------------------------
    def parse(self) -> dict[str, Any]:
        seen_definition = False
        while self.peek().kind != "EOF":
            description = self.skip_description()
            token = self.peek()
            if token.kind != "NAME":
                raise self.error(f"Expected a definition but found {token.value!r}")
            keyword = token.value
            if keyword == "schema":
                self.advance()
                self._parse_schema_definition(extend=False)
            elif keyword == "scalar":
                self.advance()
                name = self.expect_name("a scalar name")
                self._parse_directives()
                self._add_type(name, "SCALAR", description)
            elif keyword in {"type", "interface", "input"}:
                self.advance()
                self._parse_object_like(keyword, description, extend=False)
            elif keyword == "enum":
                self.advance()
                self._parse_enum(description, extend=False)
            elif keyword == "union":
                self.advance()
                self._parse_union(description, extend=False)
            elif keyword == "directive":
                self.advance()
                self._parse_directive_definition(description)
            elif keyword == "extend":
                self.advance()
                self._parse_extension()
            elif keyword in {"query", "mutation", "subscription", "fragment"}:
                raise self.error(
                    f"This looks like an executable GraphQL document ('{keyword}'), "
                    "not a schema. Pass an SDL schema file or an introspection JSON result."
                )
            else:
                raise self.error(f"Unsupported definition '{keyword}'")
            seen_definition = True
        if not seen_definition:
            raise GraphQLParseError("GraphQL schema is empty.")
        types = self.schema["types"]
        if len(types) > MAX_TYPES:
            raise GraphQLParseError(f"GraphQL schema declares more than {MAX_TYPES} types; refusing it.")
        if not self.schema["query_type"]:
            if "Query" in types:
                self.schema["query_type"] = "Query"
            else:
                raise GraphQLParseError(
                    "GraphQL schema has no query root type (no 'schema' block and no type named Query)."
                )
        if not self.schema["mutation_type"] and "Mutation" in types:
            self.schema["mutation_type"] = "Mutation"
        if not self.schema["subscription_type"] and "Subscription" in types:
            self.schema["subscription_type"] = "Subscription"
        for root_key in ("query_type", "mutation_type", "subscription_type"):
            root = self.schema[root_key]
            if root and root not in types:
                raise GraphQLParseError(f"Schema root type '{root}' is not defined.")
        return self.schema

    def _add_type(self, name: str, kind: str, description: str = "") -> dict[str, Any]:
        types = self.schema["types"]
        existing = types.get(name)
        if existing is not None:
            if existing["kind"] != kind:
                raise GraphQLParseError(f"Type '{name}' is defined as both {existing['kind']} and {kind}.")
            if description and not existing.get("description"):
                existing["description"] = description
            return existing
        entry: dict[str, Any] = {
            "kind": kind,
            "description": description,
            "fields": {},
            "input_fields": {},
            "enum_values": [],
            "possible_types": [],
            "interfaces": [],
        }
        types[name] = entry
        return entry

    def _parse_schema_definition(self, extend: bool) -> None:
        self._parse_directives()
        self.expect_punct("{")
        while not self.skip_punct("}"):
            if self.peek().kind == "EOF":
                raise self.error("Unterminated schema block")
            operation = self.expect_name("an operation type (query, mutation, subscription)")
            self.expect_punct(":")
            type_name = self.expect_name("a root type name")
            key = {"query": "query_type", "mutation": "mutation_type",
                   "subscription": "subscription_type"}.get(operation)
            if key is None:
                raise self.error(f"Unknown schema operation '{operation}'")
            if self.schema[key] and self.schema[key] != type_name and not extend:
                raise self.error(f"Schema {operation} root is defined twice")
            self.schema[key] = type_name

    def _parse_object_like(self, keyword: str, description: str, extend: bool) -> None:
        name = self.expect_name(f"a {keyword} name")
        kind = {"type": "OBJECT", "interface": "INTERFACE", "input": "INPUT_OBJECT"}[keyword]
        entry = self._add_type(name, kind, description)
        if keyword in {"type", "interface"} and self.peek().kind == "NAME" and self.peek().value == "implements":
            self.advance()
            self.skip_punct("&")
            entry["interfaces"].append(self.expect_name("an interface name"))
            while self.skip_punct("&"):
                entry["interfaces"].append(self.expect_name("an interface name"))
        self._parse_directives()
        if not self.skip_punct("{"):
            return
        fields = entry["input_fields"] if keyword == "input" else entry["fields"]
        while not self.skip_punct("}"):
            if self.peek().kind == "EOF":
                raise self.error(f"Unterminated {keyword} '{name}'")
            field_description = self.skip_description()
            field_name = self.expect_name("a field name")
            args: dict[str, Any] = {}
            if keyword != "input" and self.skip_punct("("):
                args = self._parse_argument_definitions()
            self.expect_punct(":")
            type_ref = self._parse_type_ref()
            default = None
            has_default = False
            if keyword == "input" and self.skip_punct("="):
                default = self._parse_value()
                has_default = True
            directives = self._parse_directives()
            if field_name in fields and not extend:
                self.schema["warnings"].append({
                    "code": "duplicate_graphql_field",
                    "detail": f"{name}.{field_name} is defined more than once; the last definition wins.",
                })
            if len(fields) >= MAX_FIELDS_PER_TYPE:
                raise GraphQLParseError(
                    f"Type '{name}' has more than {MAX_FIELDS_PER_TYPE} fields; refusing it."
                )
            fields[field_name] = {
                "description": field_description,
                "type": type_ref,
                "args": args,
                "default": default,
                "has_default": has_default,
                "directives": directives,
            }

    def _parse_argument_definitions(self) -> dict[str, Any]:
        args: dict[str, Any] = {}
        while not self.skip_punct(")"):
            if self.peek().kind == "EOF":
                raise self.error("Unterminated argument list")
            description = self.skip_description()
            arg_name = self.expect_name("an argument name")
            self.expect_punct(":")
            type_ref = self._parse_type_ref()
            default = None
            has_default = False
            if self.skip_punct("="):
                default = self._parse_value()
                has_default = True
            directives = self._parse_directives()
            args[arg_name] = {
                "description": description,
                "type": type_ref,
                "default": default,
                "has_default": has_default,
                "directives": directives,
            }
        return args

    def _parse_enum(self, description: str, extend: bool) -> None:
        name = self.expect_name("an enum name")
        entry = self._add_type(name, "ENUM", description)
        self._parse_directives()
        if not self.skip_punct("{"):
            return
        while not self.skip_punct("}"):
            if self.peek().kind == "EOF":
                raise self.error(f"Unterminated enum '{name}'")
            value_description = self.skip_description()
            value_name = self.expect_name("an enum value")
            directives = self._parse_directives()
            if value_name not in {v["name"] for v in entry["enum_values"]}:
                entry["enum_values"].append({
                    "name": value_name,
                    "description": value_description,
                    "directives": directives,
                })

    def _parse_union(self, description: str, extend: bool) -> None:
        name = self.expect_name("a union name")
        entry = self._add_type(name, "UNION", description)
        self._parse_directives()
        if self.skip_punct("="):
            self.skip_punct("|")
            entry["possible_types"].append(self.expect_name("a union member type"))
            while self.skip_punct("|"):
                entry["possible_types"].append(self.expect_name("a union member type"))

    def _parse_directive_definition(self, description: str) -> None:
        self.expect_punct("@")
        name = self.expect_name("a directive name")
        args: dict[str, Any] = {}
        if self.skip_punct("("):
            args = self._parse_argument_definitions()
        repeatable = False
        if self.peek().kind == "NAME" and self.peek().value == "repeatable":
            self.advance()
            repeatable = True
        if not (self.peek().kind == "NAME" and self.peek().value == "on"):
            raise self.error(f"Directive '@{name}' is missing its locations ('on ...')")
        self.advance()
        self.skip_punct("|")
        locations = [self.expect_name("a directive location")]
        while self.skip_punct("|"):
            locations.append(self.expect_name("a directive location"))
        self.schema["directive_definitions"].append({
            "name": name,
            "description": description,
            "args": args,
            "repeatable": repeatable,
            "locations": locations,
        })

    def _parse_extension(self) -> None:
        token = self.peek()
        if token.kind != "NAME":
            raise self.error("Expected a definition after 'extend'")
        keyword = token.value
        if keyword == "schema":
            self.advance()
            self._parse_schema_definition(extend=True)
        elif keyword in {"type", "interface", "input"}:
            self.advance()
            self._parse_object_like(keyword, "", extend=True)
        elif keyword == "enum":
            self.advance()
            self._parse_enum("", extend=True)
        elif keyword == "union":
            self.advance()
            self._parse_union("", extend=True)
        elif keyword == "scalar":
            self.advance()
            name = self.expect_name("a scalar name")
            self._parse_directives()
            self._add_type(name, "SCALAR")
        else:
            raise self.error(f"Unsupported extension 'extend {keyword}'")

    def _parse_type_ref(self, depth: int = 0) -> dict[str, Any]:
        if depth > MAX_TYPE_DEPTH:
            raise self.error("Type reference is nested too deeply")
        if self.skip_punct("["):
            inner = self._parse_type_ref(depth + 1)
            self.expect_punct("]")
            ref: dict[str, Any] = {"kind": "LIST", "of_type": inner}
        else:
            ref = {"kind": "NAMED", "name": self.expect_name("a type name")}
        if self.skip_punct("!"):
            ref = {"kind": "NON_NULL", "of_type": ref}
        return ref

    def _parse_directives(self) -> list[dict[str, Any]]:
        directives: list[dict[str, Any]] = []
        while self.skip_punct("@"):
            name = self.expect_name("a directive name")
            args: dict[str, Any] = {}
            if self.skip_punct("("):
                while not self.skip_punct(")"):
                    if self.peek().kind == "EOF":
                        raise self.error(f"Unterminated directive '@{name}' arguments")
                    arg_name = self.expect_name("a directive argument name")
                    self.expect_punct(":")
                    args[arg_name] = self._parse_value()
            directives.append({"name": name, "args": args})
        return directives

    def _parse_value(self, depth: int = 0) -> Any:
        if depth > 32:
            raise self.error("Default value is nested too deeply")
        token = self.advance()
        if token.kind == "STRING":
            return token.value
        if token.kind == "NUMBER":
            try:
                return int(token.value) if re.fullmatch(r"-?[0-9]+", token.value) else float(token.value)
            except ValueError as exc:
                raise GraphQLParseError(f"Bad number {token.value!r} (line {token.line}).") from exc
        if token.kind == "NAME":
            if token.value == "true":
                return True
            if token.value == "false":
                return False
            if token.value == "null":
                return None
            return token.value  # enum value, kept as its name
        if token.kind == "PUNCT" and token.value == "[":
            values = []
            while not self.skip_punct("]"):
                if self.peek().kind == "EOF":
                    raise self.error("Unterminated list value")
                values.append(self._parse_value(depth + 1))
            return values
        if token.kind == "PUNCT" and token.value == "{":
            obj: dict[str, Any] = {}
            while not self.skip_punct("}"):
                if self.peek().kind == "EOF":
                    raise self.error("Unterminated object value")
                key = self.expect_name("an object field name")
                self.expect_punct(":")
                obj[key] = self._parse_value(depth + 1)
            return obj
        if token.kind == "PUNCT" and token.value == "$":
            raise GraphQLParseError(
                f"Variables are not allowed in a schema default value (line {token.line})."
            )
        raise GraphQLParseError(f"Unexpected value {token.value!r} (line {token.line}).")


def parse_graphql_sdl(text: str) -> dict[str, Any]:
    """Parse an SDL schema document into the internal schema dict."""
    if not isinstance(text, str) or not text.strip():
        raise GraphQLParseError("GraphQL schema is empty.")
    return _Parser(text).parse()


def type_ref_to_string(ref: dict[str, Any]) -> str:
    kind = ref.get("kind")
    if kind == "NON_NULL":
        return type_ref_to_string(ref["of_type"]) + "!"
    if kind == "LIST":
        return "[" + type_ref_to_string(ref["of_type"]) + "]"
    return str(ref.get("name", "String"))


def named_type(ref: dict[str, Any]) -> str:
    while ref.get("kind") in {"NON_NULL", "LIST"}:
        ref = ref["of_type"]
    return str(ref.get("name", ""))


def is_non_null(ref: dict[str, Any]) -> bool:
    return ref.get("kind") == "NON_NULL"


# --------------------------------------------------------------------------
# Introspection JSON
# --------------------------------------------------------------------------

def _introspection_type_ref(node: Any, depth: int = 0) -> dict[str, Any]:
    if depth > MAX_TYPE_DEPTH or not isinstance(node, dict):
        raise GraphQLParseError("Introspection type reference is malformed or nested too deeply.")
    kind = str(node.get("kind", "")).upper()
    if kind in {"NON_NULL", "LIST"}:
        return {"kind": kind, "of_type": _introspection_type_ref(node.get("ofType"), depth + 1)}
    name = node.get("name")
    if not isinstance(name, str) or not name:
        raise GraphQLParseError("Introspection type reference is missing its name.")
    return {"kind": "NAMED", "name": name}


def _introspection_default(raw: Any) -> tuple[Any, bool]:
    """Introspection defaults arrive as GraphQL literals; parse safely."""
    if raw is None:
        return None, False
    if not isinstance(raw, str):
        return None, False
    try:
        parser = _Parser(raw)
        value = parser._parse_value()
        if parser.peek().kind != "EOF":
            return None, False
        return value, True
    except GraphQLParseError:
        return None, False


def parse_graphql_introspection(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Convert an introspection result, or return None if it is not one."""
    schema_node: Any = None
    if isinstance(payload.get("__schema"), dict):
        schema_node = payload["__schema"]
    elif isinstance(payload.get("data"), dict) and isinstance(payload["data"].get("__schema"), dict):
        schema_node = payload["data"]["__schema"]
    if schema_node is None:
        return None
    types_list = schema_node.get("types")
    if not isinstance(types_list, list) or not types_list:
        raise GraphQLParseError("Introspection result has no types.")
    if len(types_list) > MAX_TYPES:
        raise GraphQLParseError(f"Introspection result declares more than {MAX_TYPES} types; refusing it.")

    def root_name(key: str) -> str | None:
        node = schema_node.get(key)
        if isinstance(node, dict) and isinstance(node.get("name"), str):
            return node["name"]
        return None

    schema: dict[str, Any] = {
        "query_type": root_name("queryType"),
        "mutation_type": root_name("mutationType"),
        "subscription_type": root_name("subscriptionType"),
        "types": {},
        "directive_definitions": [],
        "warnings": [],
    }
    for raw_type in types_list:
        if not isinstance(raw_type, dict):
            continue
        name = raw_type.get("name")
        kind = str(raw_type.get("kind", "")).upper()
        if not isinstance(name, str) or name.startswith("__"):
            continue
        if kind not in {"OBJECT", "INPUT_OBJECT", "ENUM", "SCALAR", "INTERFACE", "UNION"}:
            continue
        entry: dict[str, Any] = {
            "kind": kind,
            "description": raw_type.get("description") if isinstance(raw_type.get("description"), str) else "",
            "fields": {},
            "input_fields": {},
            "enum_values": [],
            "possible_types": [],
            "interfaces": [
                item["name"] for item in raw_type.get("interfaces") or []
                if isinstance(item, dict) and isinstance(item.get("name"), str)
            ],
        }
        for raw_field in raw_type.get("fields") or []:
            if not isinstance(raw_field, dict) or not isinstance(raw_field.get("name"), str):
                continue
            args: dict[str, Any] = {}
            for raw_arg in raw_field.get("args") or []:
                if not isinstance(raw_arg, dict) or not isinstance(raw_arg.get("name"), str):
                    continue
                default, has_default = _introspection_default(raw_arg.get("defaultValue"))
                args[raw_arg["name"]] = {
                    "description": raw_arg.get("description") if isinstance(raw_arg.get("description"), str) else "",
                    "type": _introspection_type_ref(raw_arg.get("type")),
                    "default": default,
                    "has_default": has_default,
                    "directives": [],
                }
            directives = []
            if raw_field.get("isDeprecated"):
                directives.append({
                    "name": "deprecated",
                    "args": {"reason": raw_field.get("deprecationReason") or ""},
                })
            entry["fields"][raw_field["name"]] = {
                "description": raw_field.get("description") if isinstance(raw_field.get("description"), str) else "",
                "type": _introspection_type_ref(raw_field.get("type")),
                "args": args,
                "default": None,
                "has_default": False,
                "directives": directives,
            }
        for raw_input in raw_type.get("inputFields") or []:
            if not isinstance(raw_input, dict) or not isinstance(raw_input.get("name"), str):
                continue
            default, has_default = _introspection_default(raw_input.get("defaultValue"))
            entry["input_fields"][raw_input["name"]] = {
                "description": raw_input.get("description") if isinstance(raw_input.get("description"), str) else "",
                "type": _introspection_type_ref(raw_input.get("type")),
                "args": {},
                "default": default,
                "has_default": has_default,
                "directives": [],
            }
        for raw_value in raw_type.get("enumValues") or []:
            if isinstance(raw_value, dict) and isinstance(raw_value.get("name"), str):
                directives = []
                if raw_value.get("isDeprecated"):
                    directives.append({"name": "deprecated", "args": {}})
                entry["enum_values"].append({
                    "name": raw_value["name"],
                    "description": raw_value.get("description") if isinstance(raw_value.get("description"), str) else "",
                    "directives": directives,
                })
        entry["possible_types"] = [
            item["name"] for item in raw_type.get("possibleTypes") or []
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        ]
        schema["types"][name] = entry
    if not schema["query_type"]:
        raise GraphQLParseError("Introspection result has no query root type.")
    return schema
