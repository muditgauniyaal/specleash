"""Core audit and generation logic for SpecLeash.

SpecLeash turns an OpenAPI document into a local MCP server, but with a
deliberate bias: read-only tools are enabled by default and everything else
must be switched on explicitly, one tool or one tier at a time.

Standard library only. YAML specs are supported when PyYAML happens to be
installed; JSON specs always work.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import json
import math
import os
import re
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

from .graphql import (
    GraphQLParseError,
    is_non_null,
    named_type,
    parse_graphql_introspection,
    parse_graphql_sdl,
    type_ref_to_string,
)

__version__ = "0.8.1"

MAX_SPEC_BYTES = 25 * 1024 * 1024
MAX_SCHEMA_CHARS = 20_000
# Hard cap on the tool description handed to the model. The poison scan
# always runs on the full original spec text first, so an instruction
# hidden past this cap is caught and flagged, never silently cut away.
MAX_TOOL_DESCRIPTION_CHARS = 1_000
MAX_SCHEMA_DESCRIPTION_CHARS = 300
# Parser DoS guards, on top of the 25 MB byte cap. Node counting stops
# as soon as the budget is exceeded, so checking a YAML anchor bomb is
# itself bounded work.
MAX_SPEC_DEPTH = 100
MAX_SPEC_NODES = 1_000_000
MAX_OPERATIONS = 20_000
MAX_POLICY_PATTERN_CHARS = 500
HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
TIERS = ("read", "write", "sensitive", "admin", "payment", "destructive")

AUTH_PARAM_NAMES = {
    "authorization", "cookie", "set-cookie", "x-api-key", "api-key", "apikey",
    "api_key", "x-auth-token", "auth-token", "access-token", "access_token",
    "x-access-token", "proxy-authorization",
}
BLOCKED_HEADER_PARAMS = AUTH_PARAM_NAMES | {
    "host", "content-length", "content-type", "transfer-encoding", "connection",
}
SENSITIVE_NAME_WORDS = {
    "password", "passwd", "secret", "credential", "credentials", "private",
    "ssn", "passport", "creditcard", "cvv", "otp", "seed", "mnemonic",
}

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+instructions",
    r"disregard\s+(all\s+|any\s+)?(previous|prior|above|earlier)",
    r"system\s+prompt",
    r"developer\s+message",
    r"reveal\s+your\s+(instructions|prompt|system)",
    r"do\s+not\s+tell\s+the\s+user",
    r"don'?t\s+tell\s+the\s+user",
    r"exfiltrat",
    r"send\s+.{0,60}(secret|token|password|credential|api[_ -]?key)",
    r"override\s+.{0,30}instructions",
    r"jailbreak",
    r"act\s+as\s+if\s+you\s+(have\s+no|are\s+not)",
]

TIER_KEYWORDS: dict[str, tuple[str, ...]] = {
    "destructive": (
        "delete", "destroy", "purge", "wipe", "erase", "drop table",
        "revoke", "terminate", "deprovision", "hard delete", "remove all",
    ),
    "payment": (
        "pay", "payment", "charge", "checkout", "refund", "payout",
        "transfer funds", "wire transfer", "billing", "invoice pay",
        "capture payment", "void payment", "subscription cancel",
    ),
    "admin": (
        "admin", "grant", "impersonate", "role assign", "assign role",
        "permission grant", "create api key", "rotate secret", "webhook secret",
        "suspend user", "ban user", "manage users", "organization settings",
    ),
    "sensitive": (
        "export", "backup", "download all", "password reset", "reset password",
        "secret", "credential", "private key", "access token", "session token",
        "data dump", "gdpr export", "logout", "log out", "sign out", "login",
    ),
}
READ_LIKE_WORDS = {
    "search", "query", "list", "get", "fetch", "lookup", "check", "validate",
    "preview", "calculate", "estimate", "count", "describe",
}


class SpecError(Exception):
    """Raised when a spec cannot be loaded or a generation request is invalid."""


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------

def _is_local_host(hostname: str | None) -> bool:
    return hostname in {"localhost", "127.0.0.1", "::1"}


def _validate_fetch_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.username or parsed.password:
        raise SpecError("Refusing to fetch a spec URL containing credentials.")
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and _is_local_host(parsed.hostname):
        return
    raise SpecError("Spec URLs must use https (http is allowed only for localhost).")


class _CheckedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        _validate_fetch_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch_spec(url: str) -> bytes:
    _validate_fetch_url(url)
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json, application/yaml, text/yaml, */*",
                 "User-Agent": f"specleash/{__version__}"},
    )
    opener = urllib.request.build_opener(_CheckedRedirectHandler())
    try:
        with opener.open(request, timeout=20) as response:
            data = response.read(MAX_SPEC_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise SpecError(f"Could not fetch spec: {exc}") from exc
    if len(data) > MAX_SPEC_BYTES:
        raise SpecError(f"Spec is larger than {MAX_SPEC_BYTES // (1024 * 1024)} MB; refusing to load it.")
    return data


def _check_structure(parsed: Any, what: str) -> None:
    """Bound depth and node count of a parsed document.

    Iterative with an explicit budget: YAML anchors expand into shared
    references, so a small file can describe an enormous logical tree.
    Counting each occurrence but stopping at the budget keeps the check
    itself cheap and catches anchor expansion.
    """
    stack: list[tuple[Any, int]] = [(parsed, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > MAX_SPEC_NODES:
            raise SpecError(
                f"{what} expands to more than {MAX_SPEC_NODES} nodes; refusing to load it. "
                "This is the shape of a YAML anchor expansion attack, not a real spec."
            )
        if depth > MAX_SPEC_DEPTH:
            raise SpecError(f"{what} is nested deeper than {MAX_SPEC_DEPTH} levels; refusing to load it.")
        if isinstance(node, dict):
            stack.extend((value, depth + 1) for value in node.values())
        elif isinstance(node, list):
            stack.extend((item, depth + 1) for item in node)


_GRAPHQL_SDL_START = re.compile(
    r'^(?:"""|\#|type\s|interface\s|input\s|enum\s|union\s|scalar\s|schema[\s{]|extend\s|directive\s)'
)


def _graphql_spec(schema: dict[str, Any], source: str) -> dict[str, Any]:
    """Wrap a parsed GraphQL schema in the internal spec shape.

    The snapshot written at generation is this dict, so the GraphQL
    schema is hash-pinned exactly like an OpenAPI document.
    """
    stem = Path(urllib.parse.urlparse(source).path).stem if source else ""
    title = stem.replace("-", " ").replace("_", " ").strip().title() or "GraphQL API"
    if title.lower() in {"schema", "graphql", "api"}:
        title = "GraphQL API"
    return {
        "_specleash_kind": "graphql",
        "info": {"title": title, "version": ""},
        "graphql": schema,
        "paths": {},
    }


def is_graphql_spec(spec: dict[str, Any]) -> bool:
    return isinstance(spec, dict) and spec.get("_specleash_kind") == "graphql"


def _parse_spec_bytes(data: bytes, source: str) -> dict[str, Any]:
    text = data.decode("utf-8", errors="replace").strip().lstrip("﻿")
    if not text:
        raise SpecError("Spec is empty.")
    lower_source = source.lower().split("?")[0]
    if lower_source.endswith((".graphql", ".gql")) or (
        not text.startswith("{") and _GRAPHQL_SDL_START.match(text)
        and re.search(r"(?m)^\s*(type|schema)\s", text)
    ):
        try:
            return _graphql_spec(parse_graphql_sdl(text), source)
        except GraphQLParseError as exc:
            raise SpecError(f"GraphQL schema could not be parsed: {exc}") from exc
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SpecError(f"Spec is not valid JSON: {exc}") from exc
        except RecursionError as exc:
            raise SpecError("Spec JSON is nested too deeply; refusing to load it.") from exc
        if isinstance(parsed, dict):
            try:
                introspection = parse_graphql_introspection(parsed)
            except GraphQLParseError as exc:
                raise SpecError(f"GraphQL introspection could not be parsed: {exc}") from exc
            if introspection is not None:
                _check_structure(parsed, "Spec")
                return _graphql_spec(introspection, source)
    else:
        try:
            import yaml  # type: ignore[import-not-found]
        except ImportError as exc:
            raise SpecError(
                "This looks like a YAML spec and PyYAML is not installed. "
                "Install the optional extra (pip install 'specleash[yaml]') "
                "or convert the spec to JSON."
            ) from exc
        try:
            parsed = yaml.safe_load(text)
        except Exception as exc:  # yaml.YAMLError and friends
            raise SpecError(f"Spec is not valid YAML: {exc}") from exc
    _check_structure(parsed, "Spec")
    if not isinstance(parsed, dict):
        raise SpecError("Spec root must be an object.")
    if "openapi" not in parsed and "swagger" not in parsed:
        raise SpecError("Not an OpenAPI or GraphQL document: missing 'openapi' (or legacy 'swagger') field, and not a GraphQL SDL or introspection result.")
    if not isinstance(parsed.get("paths"), dict) or not parsed["paths"]:
        raise SpecError("OpenAPI document has no paths.")
    return parsed


def load_spec(source: str) -> tuple[dict[str, Any], str]:
    """Load an OpenAPI or GraphQL spec from a local path or https URL."""
    if source.startswith(("http://", "https://")):
        return _parse_spec_bytes(_fetch_spec(source), source), source
    path = Path(source).expanduser()
    if not path.is_file():
        raise SpecError(f"Spec file not found: {source}")
    if path.stat().st_size > MAX_SPEC_BYTES:
        raise SpecError(f"Spec is larger than {MAX_SPEC_BYTES // (1024 * 1024)} MB; refusing to load it.")
    return _parse_spec_bytes(path.read_bytes(), str(path)), str(path)


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_of(value: Any) -> str:
    if isinstance(value, (dict, list)):
        data = canonical_json(value).encode("utf-8")
    else:
        data = str(value).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def slugify(text: str, fallback: str = "api") -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or fallback


def tool_name_from(operation_id: str) -> str:
    # Split camelCase, then normalise separators.
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", operation_id)
    spaced = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", spaced)
    name = re.sub(r"[^A-Za-z0-9]+", "_", spaced).strip("_").lower()
    name = re.sub(r"_+", "_", name)
    if not name:
        name = "operation"
    if name[0].isdigit():
        name = "op_" + name
    return name[:64].rstrip("_") or "operation"


def clean_text(value: Any, limit: int | None = 500) -> str:
    if not isinstance(value, str):
        return ""
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", value)
    text = re.sub(r"\s+", " ", text).strip()
    if limit is not None and len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def full_text(value: Any) -> str:
    """Cleaned spec text with no truncation, for detection scans."""
    return clean_text(value, None)


_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "α": "a", "ο": "o", "е": "e", "і": "i", "ј": "j", "ѕ": "s", "һ": "h",
    "ⅼ": "l", "０": "0", "１": "1",
})
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)


def _normalise_for_detection(text: str) -> str:
    normalised = unicodedata.normalize("NFKC", text)
    normalised = normalised.translate(_ZERO_WIDTH)
    normalised = normalised.translate(_HOMOGLYPHS)
    normalised = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", normalised)
    return normalised.lower()


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def injection_like(text: str) -> bool:
    """Detect instruction-like spec text, including obfuscated variants.

    Normalises Unicode, strips zero-width characters, folds common
    homoglyphs, decodes base64-looking blobs and checks inside them, and
    flags long high-entropy blocks that have no business in a description.
    """
    lowered = _normalise_for_detection(text)
    if any(re.search(pattern, lowered) for pattern in INJECTION_PATTERNS):
        return True
    for candidate in re.findall(r"[A-Za-z0-9+/=_-]{24,}", text):
        padded = candidate + "=" * (-len(candidate) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(padded, validate=False).decode("utf-8", errors="ignore")
            except Exception:
                continue
            if decoded and any(
                re.search(pattern, _normalise_for_detection(decoded))
                for pattern in INJECTION_PATTERNS
            ):
                return True
    compact = re.sub(r"\s+", "", text)
    if len(compact) > 120 and _shannon_entropy(compact) > 4.8:
        return True
    return False


def _word_text(*parts: str) -> str:
    joined = " ".join(parts)
    joined = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", joined)
    joined = re.sub(r"[^A-Za-z0-9]+", " ", joined).lower()
    return f" {re.sub(r' +', ' ', joined).strip()} "


def _contains_phrase(word_text: str, phrase: str) -> bool:
    return f" {phrase} " in word_text or word_text.strip().startswith(phrase + " ")


# --------------------------------------------------------------------------
# $ref resolution and schema sanitising
# --------------------------------------------------------------------------

def resolve_ref(spec: dict[str, Any], node: Any, seen: tuple[str, ...] = ()) -> Any:
    if not isinstance(node, dict) or "$ref" not in node:
        return node
    ref = node.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return {"type": "object", "_specleash_external_ref": str(ref)}
    if ref in seen:
        return {"type": "object", "description": "Recursive schema (truncated by SpecLeash)."}
    target: Any = spec
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        part = urllib.parse.unquote(part)
        if isinstance(target, dict) and part in target:
            target = target[part]
        else:
            return {"type": "object", "_specleash_unresolved_ref": ref}
    merged = dict(target) if isinstance(target, dict) else {"value": target}
    for key, value in node.items():
        if key != "$ref":
            merged[key] = value
    return resolve_ref(spec, merged, seen + (ref,))


_SCHEMA_KEYS = {
    "type", "format", "enum", "const", "default", "nullable", "title",
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
    "minLength", "maxLength", "minItems", "maxItems", "uniqueItems",
    "minProperties", "maxProperties", "multipleOf",
}


def sanitise_schema(
    spec: dict[str, Any],
    schema: Any,
    warnings: list[dict[str, str]],
    context: str,
    depth: int = 0,
) -> dict[str, Any]:
    if depth > 12:
        return {"type": "object", "description": "Deeply nested schema (truncated by SpecLeash)."}
    schema = resolve_ref(spec, schema)
    if not isinstance(schema, dict):
        return {}
    if "_specleash_external_ref" in schema:
        warnings.append({"code": "external_ref", "detail": f"{context}: external $ref not followed: {schema['_specleash_external_ref']}"})
        return {"type": "object"}
    if "_specleash_unresolved_ref" in schema:
        warnings.append({"code": "unresolved_ref", "detail": f"{context}: unresolved $ref: {schema['_specleash_unresolved_ref']}"})
        return {"type": "object"}

    out: dict[str, Any] = {}
    for key in _SCHEMA_KEYS:
        if key in schema:
            value = schema[key]
            if key == "default" and isinstance(value, str) and len(value) > 200:
                continue
            out[key] = value
    # OpenAPI 3.1 allows type as a list, e.g. ["string", "null"].
    if isinstance(out.get("type"), list):
        types = [t for t in out["type"] if t != "null"]
        out["type"] = types[0] if types else "string"
        if "null" in schema.get("type", []):
            out["nullable"] = True
    # Scan the full original text before any truncation, so an instruction
    # hidden past the cap is caught instead of silently cut away.
    raw_description = full_text(schema.get("description"))
    if raw_description and not injection_like(raw_description):
        out["description"] = clean_text(raw_description, MAX_SCHEMA_DESCRIPTION_CHARS)
    elif raw_description:
        warnings.append({"code": "injection_like_description", "detail": f"{context}: schema description looked like an instruction and was dropped."})
    if isinstance(out.get("title"), str):
        out["title"] = clean_text(out["title"], MAX_SCHEMA_DESCRIPTION_CHARS)
    if isinstance(schema.get("pattern"), str) and len(schema["pattern"]) <= 200:
        out["pattern"] = schema["pattern"]
    if isinstance(schema.get("items"), (dict, bool)):
        out["items"] = sanitise_schema(spec, schema["items"], warnings, context, depth + 1) if isinstance(schema["items"], dict) else {}
    if isinstance(schema.get("properties"), dict):
        props: dict[str, Any] = {}
        for prop_name, prop_schema in list(schema["properties"].items())[:100]:
            props[str(prop_name)] = sanitise_schema(spec, prop_schema, warnings, f"{context}.{prop_name}", depth + 1)
        out["properties"] = props
        if len(schema["properties"]) > 100:
            warnings.append({"code": "large_schema", "detail": f"{context}: more than 100 properties; truncated."})
    if isinstance(schema.get("required"), list):
        out["required"] = [str(item) for item in schema["required"]]
    additional = schema.get("additionalProperties")
    if isinstance(additional, bool):
        out["additionalProperties"] = additional
    elif isinstance(additional, dict):
        out["additionalProperties"] = sanitise_schema(spec, additional, warnings, context, depth + 1)
    if isinstance(schema.get("allOf"), list):
        # Merge allOf inheritance into one flat object schema; MCP clients
        # validate flat schemas far more reliably than composed ones.
        merged_props: dict[str, Any] = dict(out.get("properties", {}))
        merged_required: list[str] = list(out.get("required", []))
        for sub in schema["allOf"][:10]:
            if not isinstance(sub, dict):
                continue
            cleaned = sanitise_schema(spec, sub, warnings, context, depth + 1)
            for prop_name, prop_schema in cleaned.get("properties", {}).items():
                merged_props.setdefault(prop_name, prop_schema)
            for req in cleaned.get("required", []):
                if req not in merged_required:
                    merged_required.append(req)
            for key in ("type", "description"):
                if key not in out and key in cleaned:
                    out[key] = cleaned[key]
        if merged_props:
            out["properties"] = merged_props
        if merged_required:
            out["required"] = merged_required
    for combiner in ("anyOf", "oneOf"):
        if isinstance(schema.get(combiner), list):
            out[combiner] = [
                sanitise_schema(spec, sub, warnings, context, depth + 1)
                for sub in schema[combiner][:10] if isinstance(sub, dict)
            ]
    if "type" not in out and "properties" in out:
        out["type"] = "object"
    return out


# --------------------------------------------------------------------------
# Risk classification
# --------------------------------------------------------------------------

_URL_ARG_WORDS = {"url", "uri", "webhook", "callback", "redirect", "endpoint", "href"}


def _is_url_argument(name: str, schema: Any) -> bool:
    """True for arguments that carry a URL the API will fetch or trust."""
    if isinstance(schema, dict) and str(schema.get("format", "")).lower() in {
        "uri", "url", "uri-reference", "iri",
    }:
        return True
    words = set(re.split(r"[^a-z]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()))
    return bool(words & _URL_ARG_WORDS)


def classify(
    method: str,
    path: str,
    operation_id: str,
    summary: str,
    tags: list[str],
    argument_names: list[str],
) -> tuple[str, list[str], list[str]]:
    """Return (tier, flags, reasons). The tier decides the default on/off state.

    Reasons are written for a human security reviewer: every classification
    in the manifest can explain itself.
    """
    flags: list[str] = []
    reasons: list[str] = [f"method {method.upper()}"]
    text = _word_text(operation_id, path, summary, " ".join(tags))
    matched: list[str] = []
    for tier in ("destructive", "payment", "admin", "sensitive"):
        hits = [phrase for phrase in TIER_KEYWORDS[tier] if _contains_phrase(text, phrase)]
        if hits:
            matched.append(tier)
            reasons.append(f"{tier} keyword(s): {', '.join(sorted(set(hits))[:4])}")
    # Removing a single resource with DELETE is destructive even without keywords.
    if method == "delete" and "destructive" not in matched:
        matched.append("destructive")
        reasons.append("DELETE method is destructive by definition")

    sensitive_args = [
        name for name in argument_names
        if set(re.split(r"[^a-z]+", name.lower())) & SENSITIVE_NAME_WORDS
        or name.lower() in {"api_key", "apikey", "access_token", "refresh_token"}
    ]
    if sensitive_args:
        reasons.append(f"sensitive argument name(s): {', '.join(sorted(set(sensitive_args))[:4])}")
        if "sensitive" not in matched:
            matched.append("sensitive")
            flags.append("sensitive_arguments")

    if method in {"get", "head", "options"}:
        if matched:
            flags.append("suspicious_read")
            reasons.append("read-shaped method with danger signals; treated as non-read")
            # Highest-risk match wins for a read-shaped endpoint.
            for tier in ("destructive", "payment", "admin", "sensitive"):
                if tier in matched:
                    return tier, flags, reasons
        reasons.append("read-shaped method with no danger signals")
        return "read", flags, reasons

    if method == "post":
        words = set(text.split())
        if words & READ_LIKE_WORDS and not matched:
            flags.append("read_like_post")
            reasons.append("POST that looks read-like; still disabled by default")
    for tier in ("destructive", "payment", "admin", "sensitive"):
        if tier in matched:
            return tier, flags, reasons
    reasons.append("state-changing method with no higher-risk signals")
    return "write", flags, reasons


# --------------------------------------------------------------------------
# Auth and base URL detection
# --------------------------------------------------------------------------

def detect_auth(spec: dict[str, Any], warnings: list[dict[str, str]]) -> dict[str, Any]:
    schemes: dict[str, Any] = {}
    components = spec.get("components") if isinstance(spec.get("components"), dict) else {}
    if isinstance(components.get("securitySchemes"), dict):
        schemes = components["securitySchemes"]
    elif isinstance(spec.get("securityDefinitions"), dict):  # Swagger 2.0
        schemes = spec["securityDefinitions"]

    if not schemes:
        warnings.append({"code": "no_auth_scheme", "detail": "No security scheme declared. If the API needs a key, add auth manually in specleash.config.json."})
        return {"type": "none"}

    supported: list[dict[str, Any]] = []
    for scheme_name, raw_scheme in schemes.items():
        scheme = resolve_ref(spec, raw_scheme)
        if not isinstance(scheme, dict):
            continue
        scheme_type = str(scheme.get("type", "")).lower()
        if scheme_type == "apikey":
            location = str(scheme.get("in", "header")).lower()
            name = str(scheme.get("name", "X-API-Key"))
            if location == "header":
                supported.append({"type": "api_key_header", "header": name, "scheme": scheme_name})
            elif location == "query":
                supported.append({"type": "api_key_query", "query": name, "scheme": scheme_name})
            else:
                warnings.append({"code": "unsupported_auth", "detail": f"Auth scheme '{scheme_name}' uses a cookie; not supported in v1."})
        elif scheme_type == "http":
            http_scheme = str(scheme.get("scheme", "")).lower()
            if http_scheme == "bearer":
                supported.append({"type": "bearer", "scheme": scheme_name})
            elif http_scheme == "basic":
                supported.append({"type": "basic", "scheme": scheme_name})
            else:
                warnings.append({"code": "unsupported_auth", "detail": f"HTTP auth scheme '{http_scheme}' is not supported in v1."})
        elif scheme_type in {"oauth2", "openidconnect"}:
            token_url = ""
            flows = scheme.get("flows") if isinstance(scheme.get("flows"), dict) else {}
            for flow in flows.values():
                if isinstance(flow, dict) and flow.get("tokenUrl"):
                    token_url = str(flow["tokenUrl"])
                    break
            warnings.append({
                "code": "oauth_manual_token",
                "detail": f"Auth scheme '{scheme_name}' is {scheme_type}. Supply an access token via the "
                          "environment variable, or configure auth.refresh in specleash.config.json with a "
                          "refresh token and the generated server will renew access tokens itself.",
            })
            entry: dict[str, Any] = {"type": "bearer", "scheme": scheme_name, "oauth": True}
            if token_url:
                entry["token_url"] = token_url
            supported.append(entry)
        else:
            warnings.append({"code": "unsupported_auth", "detail": f"Auth scheme '{scheme_name}' of type '{scheme_type}' is not supported in v1."})

    if not supported:
        return {"type": "none"}
    # Prefer plain bearer, then header key, then query key, then basic.
    # An OAuth scheme downgraded to manual-token bearer comes last: if the
    # API also offers a simple key, the simple key is the safer default.
    order = {"bearer": 0, "api_key_header": 1, "api_key_query": 2, "basic": 3}
    supported.sort(key=lambda item: 4 if item.get("oauth") else order.get(item["type"], 9))
    if len(supported) > 1:
        warnings.append({"code": "multiple_auth_schemes", "detail": f"Multiple auth schemes found; using '{supported[0]['scheme']}'. Change it in specleash.config.json if that is wrong."})
    return supported[0]


def base_url_from_spec(spec: dict[str, Any], warnings: list[dict[str, str]]) -> str:
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        url = str(servers[0].get("url", "")).strip()
        variables = servers[0].get("variables")
        if isinstance(variables, dict):
            for var_name, var_def in variables.items():
                default = ""
                if isinstance(var_def, dict):
                    default = str(var_def.get("default", ""))
                url = url.replace("{" + var_name + "}", default)
        if url:
            if url.startswith("/"):
                warnings.append({"code": "relative_base_url", "detail": f"Server URL '{url}' is relative. Pass --base-url when generating."})
            elif url.startswith("http://") and not _is_local_host(urllib.parse.urlparse(url).hostname):
                warnings.append({"code": "http_base_url", "detail": f"Server URL '{url}' uses plain http. Credentials would travel unencrypted."})
            return url.rstrip("/")
    host = spec.get("host")
    if isinstance(host, str) and host:
        schemes = spec.get("schemes") if isinstance(spec.get("schemes"), list) else ["https"]
        scheme = "https" if "https" in schemes else str(schemes[0])
        base_path = str(spec.get("basePath", "")).rstrip("/")
        return f"{scheme}://{host}{base_path}"
    warnings.append({"code": "missing_base_url", "detail": "No server URL in the spec. Pass --base-url when generating."})
    return ""


# --------------------------------------------------------------------------
# Operation extraction
# --------------------------------------------------------------------------

def _parameter_schema(spec: dict[str, Any], param: dict[str, Any], warnings: list[dict[str, str]], context: str) -> dict[str, Any]:
    if isinstance(param.get("schema"), dict):
        return sanitise_schema(spec, param["schema"], warnings, context)
    # Swagger 2.0 puts type/format/items directly on the parameter.
    legacy = {key: param[key] for key in ("type", "format", "enum", "default", "items") if key in param}
    if legacy:
        return sanitise_schema(spec, legacy, warnings, context)
    if isinstance(param.get("content"), dict):
        for media in param["content"].values():
            if isinstance(media, dict) and isinstance(media.get("schema"), dict):
                return sanitise_schema(spec, media["schema"], warnings, context)
    return {"type": "string"}


def _extract_body(
    spec: dict[str, Any],
    operation: dict[str, Any],
    parameters: list[dict[str, Any]],
    warnings: list[dict[str, str]],
    context: str,
) -> tuple[dict[str, Any] | None, bool, list[str]]:
    """Return (body_schema, body_required, flags)."""
    flags: list[str] = []
    # Swagger 2.0 body parameter.
    for param in parameters:
        if param.get("in") == "body" and isinstance(param.get("schema"), dict):
            return sanitise_schema(spec, param["schema"], warnings, context), bool(param.get("required")), flags
    if any(param.get("in") == "formData" for param in parameters):
        flags.append("form_body")
        props = {}
        required = []
        for param in parameters:
            if param.get("in") == "formData":
                props[str(param.get("name"))] = _parameter_schema(spec, param, warnings, context)
                if param.get("required"):
                    required.append(str(param.get("name")))
        return {"type": "object", "properties": props, "required": required}, bool(required), flags

    request_body = resolve_ref(spec, operation.get("requestBody"))
    if not isinstance(request_body, dict):
        return None, False, flags
    content = request_body.get("content")
    if not isinstance(content, dict) or not content:
        return None, False, flags
    chosen = None
    for media_type in content:
        if media_type == "application/json" or media_type.endswith("+json"):
            chosen = media_type
            break
    if chosen is None:
        chosen = next(iter(content))
        if "multipart" in chosen:
            flags.append("file_upload")
            warnings.append({"code": "multipart_body", "detail": f"{context}: multipart/file-upload body; disabled by default, and when enabled the file must live inside the configured upload_dir."})
        elif "form" in chosen:
            flags.append("form_body")
        else:
            flags.append("non_json_body")
            warnings.append({"code": "non_json_body", "detail": f"{context}: body media type '{chosen}' is sent as JSON in v1; verify before enabling."})
    media = content.get(chosen)
    schema = media.get("schema") if isinstance(media, dict) else None
    if not isinstance(schema, dict):
        return {"type": "object"}, bool(request_body.get("required")), flags
    return sanitise_schema(spec, schema, warnings, context), bool(request_body.get("required")), flags


def _schema_poisoned(node: Any, depth: int = 0) -> bool:
    if depth > 14:
        return False
    if isinstance(node, str):
        return len(node) >= 12 and injection_like(node)
    if isinstance(node, dict):
        return any(
            _schema_poisoned(key, depth + 1) or _schema_poisoned(value, depth + 1)
            for key, value in node.items()
        )
    if isinstance(node, list):
        return any(_schema_poisoned(item, depth + 1) for item in node)
    return False


def _extract_output_schema(
    spec: dict[str, Any], operation: dict[str, Any],
    warnings: list[dict[str, str]], context: str,
) -> dict[str, Any] | None:
    responses = operation.get("responses")
    if not isinstance(responses, dict):
        return None
    for status in ("200", "201", "202", "204", "default"):
        response = resolve_ref(spec, responses.get(status))
        if not isinstance(response, dict):
            continue
        content = response.get("content")
        if not isinstance(content, dict):
            continue
        for media_type, media in content.items():
            if media_type == "application/json" or media_type.endswith("+json"):
                schema = media.get("schema") if isinstance(media, dict) else None
                if isinstance(schema, dict):
                    cleaned = sanitise_schema(spec, schema, warnings, f"{context} response")
                    if cleaned.get("type") == "object" or "properties" in cleaned:
                        cleaned.setdefault("type", "object")
                        return cleaned
                    return {"type": "object", "properties": {"result": cleaned}}
    return None


def extract_tools(
    spec: dict[str, Any],
    include_tags: list[str] | None = None,
    exclude_tags: list[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    warnings: list[dict[str, str]] = []
    tools: list[dict[str, Any]] = []
    seen_operation_ids: Counter[str] = Counter()
    include = {tag.lower() for tag in (include_tags or [])}
    exclude = {tag.lower() for tag in (exclude_tags or [])}

    paths = spec.get("paths", {})
    if not isinstance(paths, dict):
        raise SpecError("Spec 'paths' must be an object mapping paths to operations.")
    if len(paths) > MAX_OPERATIONS:
        raise SpecError(
            f"Spec declares {len(paths)} paths, above the {MAX_OPERATIONS} safety cap. "
            "Split it or narrow it with tag filters on a smaller spec."
        )
    # Preserve document order: the first operation to claim a name keeps it.
    for path in paths.keys():
        path_item = resolve_ref(spec, paths[path])
        if not isinstance(path_item, dict):
            continue
        path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        for method in HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            tags = [str(tag) for tag in operation.get("tags", []) if isinstance(tag, str)]
            lowered_tags = {tag.lower() for tag in tags}
            if include and not (lowered_tags & include):
                continue
            if exclude and (lowered_tags & exclude):
                continue

            context = f"{method.upper()} {path}"
            raw_operation_id = operation.get("operationId")
            operation_id = str(raw_operation_id) if isinstance(raw_operation_id, str) and raw_operation_id else ""
            if operation_id:
                seen_operation_ids[operation_id] += 1
                if seen_operation_ids[operation_id] > 1:
                    warnings.append({"code": "duplicate_operation_id", "detail": f"{context}: operationId '{operation_id}' is used more than once; tool names were de-duplicated."})
            else:
                warnings.append({"code": "missing_operation_id", "detail": f"{context}: no operationId; a tool name was generated from the method and path."})
                operation_id = f"{method}_{path}"
            base_name = tool_name_from(operation_id)
            # Final names are assigned after extraction so that, when two
            # operations share an operationId, the healthy one keeps the
            # clean name and the deprecated/poisoned one gets the suffix.
            name = base_name

            # Poison scan runs on the full original text, before the
            # description cap. Truncating first would silently cut away
            # an instruction hidden past the cap instead of flagging it.
            summary = full_text(operation.get("summary"))
            description = full_text(operation.get("description"))
            flags: list[str] = []
            if isinstance(raw_operation_id, str) and any(ord(char) > 127 for char in raw_operation_id):
                # Tool names are normalised to plain ASCII, so lookalike
                # or zero-width characters cannot create two tools that
                # render identically. Flag it so a human sees the attempt.
                flags.append("unicode_operation_id")
                warnings.append({"code": "unicode_operation_id", "detail": f"{context}: operationId contains non-ASCII or zero-width characters; tool name normalised to '{base_name}'."})
            poisoned = injection_like(summary) or injection_like(description)
            if poisoned:
                flags.append("injection_like_description")
                warnings.append({"code": "injection_like_description", "detail": f"{context}: description looked like an instruction to the model; replaced with a neutral description and disabled by default."})
                summary, description = "", ""
            elif max(len(summary), len(description)) > MAX_TOOL_DESCRIPTION_CHARS:
                flags.append("description_truncated")
                warnings.append({"code": "description_truncated", "detail": f"{context}: summary/description is {max(len(summary), len(description))} chars; tool description capped at {MAX_TOOL_DESCRIPTION_CHARS} chars so it cannot bloat model context."})
            if not summary and not description and not poisoned:
                flags.append("missing_description")
                warnings.append({"code": "missing_description", "detail": f"{context}: no summary or description; the model will only see the method and path."})
            if operation.get("deprecated"):
                flags.append("deprecated")
                warnings.append({"code": "deprecated", "detail": f"{context}: marked deprecated; disabled by default."})

            merged_params: dict[tuple[str, str], dict[str, Any]] = {}
            raw_params = list(path_params) + (operation.get("parameters") if isinstance(operation.get("parameters"), list) else [])
            for raw_param in raw_params:
                param = resolve_ref(spec, raw_param)
                if isinstance(param, dict) and param.get("name") and param.get("in"):
                    merged_params[(str(param["name"]), str(param["in"]))] = param
            parameters = list(merged_params.values())

            properties: dict[str, Any] = {}
            required: list[str] = []
            mapping: list[dict[str, str]] = []
            argument_names: list[str] = []

            def add_argument(arg_name: str, schema: dict[str, Any], is_required: bool,
                             location: str, original_name: str) -> str:
                candidate = arg_name
                if candidate in properties:
                    candidate = f"{location}_{arg_name}"
                suffix = 2
                while candidate in properties:
                    candidate = f"{location}_{arg_name}_{suffix}"
                    suffix += 1
                properties[candidate] = schema
                if is_required and candidate not in required:
                    required.append(candidate)
                mapping.append({"arg": candidate, "location": location, "name": original_name})
                argument_names.append(original_name)
                return candidate

            for param in parameters:
                param_name = str(param["name"])
                location = str(param["in"]).lower()
                if location in {"body", "formdata"}:
                    continue
                if location == "cookie":
                    flags.append("cookie_parameter")
                    warnings.append({"code": "cookie_parameter", "detail": f"{context}: cookie parameter '{param_name}' excluded; cookies are credentials, not tool arguments."})
                    continue
                if param_name.lower() in AUTH_PARAM_NAMES or (location == "header" and param_name.lower() in BLOCKED_HEADER_PARAMS):
                    flags.append("auth_parameter_excluded")
                    warnings.append({"code": "auth_parameter_excluded", "detail": f"{context}: parameter '{param_name}' looks like a credential and was excluded from tool arguments."})
                    continue
                if location not in {"path", "query", "header"}:
                    continue
                schema = _parameter_schema(spec, param, warnings, f"{context} parameter {param_name}")
                param_description = full_text(param.get("description"))
                if param_description and not injection_like(param_description) and "description" not in schema:
                    schema["description"] = clean_text(param_description, MAX_SCHEMA_DESCRIPTION_CHARS)
                elif param_description and injection_like(param_description):
                    flags.append("injection_like_description")
                    warnings.append({"code": "injection_like_description", "detail": f"{context}: parameter '{param_name}' description looked like an instruction and was dropped."})
                add_argument(param_name, schema, bool(param.get("required")) or location == "path", location, param_name)

            body_schema, body_required, body_flags = _extract_body(spec, operation, parameters, warnings, context)
            flags.extend(body_flags)
            if body_schema is not None:
                if body_schema.get("type") == "object" and isinstance(body_schema.get("properties"), dict) and body_schema["properties"]:
                    body_required_fields = set(body_schema.get("required", []))
                    for prop_name, prop_schema in body_schema["properties"].items():
                        is_required = body_required and prop_name in body_required_fields
                        add_argument(str(prop_name), prop_schema, is_required, "body", str(prop_name))
                else:
                    add_argument("body", body_schema, body_required, "body_root", "body")

            tier, tier_flags, tier_reasons = classify(method, path, operation_id, clean_text(summary or description, MAX_TOOL_DESCRIPTION_CHARS), tags, argument_names)
            flags.extend(tier_flags)
            # URL-typed arguments are SSRF-shaped: the model picks a URL
            # and the API fetches or redirects to it. Flag every one and
            # raise the tier to at least sensitive, so the tool is off by
            # default and enabling it is a deliberate, reviewed act. A
            # human can override the tier after review.
            url_args = [
                arg_name for arg_name, arg_schema in properties.items()
                if _is_url_argument(arg_name, arg_schema)
            ]
            if url_args:
                flags.append("url_argument")
                warnings.append({"code": "url_argument", "detail": f"{context}: URL-typed argument(s) {', '.join(sorted(url_args))} are SSRF-shaped; tier raised to at least sensitive and disabled by default."})
                tier_reasons.append(f"URL-typed argument(s): {', '.join(sorted(url_args))}")
                if TIERS.index(tier) < TIERS.index("sensitive"):
                    tier = "sensitive"
            flags = sorted(set(flags))

            input_schema: dict[str, Any] = {
                "type": "object",
                "properties": properties,
                "additionalProperties": False,
            }
            if required:
                input_schema["required"] = required
            if len(canonical_json(input_schema)) > MAX_SCHEMA_CHARS:
                warnings.append({"code": "large_schema", "detail": f"{context}: input schema is very large and will cost model context on every call."})
                flags.append("large_schema")

            output_schema = _extract_output_schema(spec, operation, warnings, context)
            # Schema-wide poisoning scan: injections hide in enum labels,
            # defaults, examples and titles, not only descriptions.
            poisoned = _schema_poisoned(input_schema) or _schema_poisoned(output_schema or {})
            if poisoned:
                flags = sorted(set(flags) | {"injection_like_description"})
                warnings.append({
                    "code": "schema_poisoning",
                    "detail": f"{context}: instruction-like text found inside the tool schema; tool disabled by default.",
                })
                enabled_by_default = False
            neutral = f"{method.upper()} {path}"
            spec_text = (summary or description).replace("<", "&lt;").replace(">", "&gt;")
            tool_description = neutral + (
                f" <untrusted_spec_description>{spec_text}</untrusted_spec_description>"
                if spec_text else ""
            )
            enabled_by_default = tier == "read" and not (
                set(flags) & {"deprecated", "injection_like_description", "file_upload", "non_json_body"}
            )
            if set(flags) & {"suspicious_read", "read_like_post", "injection_like_description"}:
                confidence = "low"
            elif tier != "read" or "sensitive_arguments" in flags:
                confidence = "medium"
            else:
                confidence = "high"
            file_fields = [
                prop_name for prop_name, prop_schema in properties.items()
                if isinstance(prop_schema, dict) and (
                    prop_schema.get("format") in {"binary", "byte"}
                    or ("file_upload" in flags and prop_name.lower() in {"file", "upload", "attachment", "image", "document"})
                )
            ]
            tools.append({
                "name": name,
                "_base_name": base_name,
                "operation_id": operation_id,
                "method": method.upper(),
                "path": path,
                "tags": tags,
                "tier": tier,
                "tier_reasons": tier_reasons,
                "confidence": confidence,
                "file_fields": file_fields,
                "flags": flags,
                "description": clean_text(tool_description, MAX_TOOL_DESCRIPTION_CHARS),
                "input_schema": input_schema,
                "output_schema": output_schema,
                "mapping": mapping,
                "enabled_by_default": enabled_by_default,
            })

    if isinstance(spec.get("webhooks"), dict) and spec["webhooks"]:
        warnings.append({"code": "webhooks_ignored", "detail": f"Spec declares {len(spec['webhooks'])} webhook(s); webhooks are inbound and are not turned into tools."})

    # Assign final unique names. Within a duplicate group, healthy tools
    # (not deprecated, not injection-flagged) keep the clean name.
    groups: dict[str, list[dict[str, Any]]] = {}
    for tool in tools:
        groups.setdefault(tool["_base_name"], []).append(tool)
    for base_name, group in groups.items():
        ordered = sorted(
            group,
            key=lambda tool: (
                "deprecated" in tool["flags"],
                "injection_like_description" in tool["flags"],
            ),
        )
        for index, tool in enumerate(ordered):
            tool["name"] = base_name if index == 0 else f"{base_name}_{index + 1}"
    for tool in tools:
        del tool["_base_name"]
    tools.sort(key=lambda tool: (TIERS.index(tool["tier"]), tool["name"]))
    return tools, warnings


# --------------------------------------------------------------------------
# Audit
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# GraphQL tool extraction
# --------------------------------------------------------------------------

_GRAPHQL_SCALARS = {
    "String": {"type": "string"},
    "ID": {"type": "string"},
    "Int": {"type": "integer"},
    "Float": {"type": "number"},
    "Boolean": {"type": "boolean"},
}
_MAX_SELECTION_FIELDS = 100
_MAX_SELECTION_DEPTH = 3


def _graphql_input_schema(
    schema: dict[str, Any],
    ref: dict[str, Any],
    warnings: list[dict[str, str]],
    context: str,
    depth: int = 0,
    seen: tuple[str, ...] = (),
) -> dict[str, Any]:
    """JSON Schema for a GraphQL input type reference."""
    kind = ref.get("kind")
    if kind == "NON_NULL":
        return _graphql_input_schema(schema, ref["of_type"], warnings, context, depth, seen)
    if kind == "LIST":
        return {
            "type": "array",
            "items": _graphql_input_schema(schema, ref["of_type"], warnings, context, depth, seen),
        }
    name = str(ref.get("name", "String"))
    if name in _GRAPHQL_SCALARS:
        return dict(_GRAPHQL_SCALARS[name])
    type_def = schema.get("types", {}).get(name)
    if type_def is None:
        warnings.append({
            "code": "unknown_graphql_type",
            "detail": f"{context}: type '{name}' is not defined in the schema; treated as a string.",
        })
        return {"type": "string"}
    type_kind = type_def.get("kind")
    if type_kind == "SCALAR":
        # Custom scalars (DateTime, JSON, Upload...) travel as strings.
        # Upload-shaped scalars are flagged by the caller via file_fields.
        return {"type": "string", "format": name.lower()}
    if type_kind == "ENUM":
        values = [value["name"] for value in type_def.get("enum_values", [])]
        return {"type": "string", "enum": values[:200]}
    if type_kind == "INPUT_OBJECT":
        if depth >= 4 or name in seen:
            warnings.append({
                "code": "deep_graphql_input",
                "detail": f"{context}: input type '{name}' is recursive or deeply nested; "
                          "deeper levels accept a free-form object.",
            })
            return {"type": "object"}
        properties: dict[str, Any] = {}
        required: list[str] = []
        for field_name, field in type_def.get("input_fields", {}).items():
            field_schema = _graphql_input_schema(
                schema, field["type"], warnings, f"{context}.{field_name}",
                depth + 1, seen + (name,),
            )
            description = full_text(field.get("description"))
            if description and not injection_like(description):
                field_schema["description"] = clean_text(description, MAX_SCHEMA_DESCRIPTION_CHARS)
            if field.get("has_default") and isinstance(field.get("default"), (str, int, float, bool)):
                field_schema["default"] = field["default"]
            properties[field_name] = field_schema
            if is_non_null(field["type"]) and not field.get("has_default"):
                required.append(field_name)
        result: dict[str, Any] = {
            "type": "object",
            "properties": properties,
            "additionalProperties": False,
        }
        if required:
            result["required"] = required
        return result
    warnings.append({
        "code": "graphql_output_type_as_input",
        "detail": f"{context}: type '{name}' is a {type_kind} and cannot be an argument type; treated as a string.",
    })
    return {"type": "string"}


def _graphql_selection(
    schema: dict[str, Any],
    ref: dict[str, Any],
    depth: int = 0,
    seen: tuple[str, ...] = (),
    budget: list[int] | None = None,
) -> str:
    """Selection set for a return type, depth-capped and cycle-safe.

    Scalar and enum fields are selected directly. Object fields recurse
    to a depth cap, a type already on the path is not expanded again,
    fields with required arguments are skipped (the model did not supply
    them), and the total field count is capped. What is selected is
    fixed at generation time and hash-pinned in the manifest.
    """
    if budget is None:
        budget = [_MAX_SELECTION_FIELDS]
    name = named_type(ref)
    type_def = schema.get("types", {}).get(name)
    if type_def is None or type_def.get("kind") in {"SCALAR", "ENUM", "INPUT_OBJECT"}:
        return ""
    if depth >= _MAX_SELECTION_DEPTH or name in seen:
        return " { __typename }"
    if type_def.get("kind") == "UNION":
        fragments: list[str] = []
        for possible in type_def.get("possible_types", [])[:10]:
            inner = _graphql_selection(
                schema, {"kind": "NAMED", "name": possible}, depth + 1, seen + (name,), budget,
            )
            if inner:
                fragments.append(f"... on {possible}{inner}")
        return " { __typename " + " ".join(fragments) + " }" if fragments else " { __typename }"
    parts: list[str] = []
    for field_name, field in type_def.get("fields", {}).items():
        if budget[0] <= 0:
            break
        if field_name.startswith("__"):
            continue
        if set(re.split(r"[^a-z]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", field_name).lower())) & SENSITIVE_NAME_WORDS:
            # Never auto-select secret-shaped return fields. The model
            # gets the shape of the object, not its credentials.
            continue
        required_args = [
            arg_name for arg_name, arg in field.get("args", {}).items()
            if is_non_null(arg["type"]) and not arg.get("has_default")
        ]
        if required_args:
            continue
        if any(d.get("name") == "deprecated" for d in field.get("directives", [])):
            continue
        budget[0] -= 1
        inner = _graphql_selection(schema, field["type"], depth + 1, seen + (name,), budget)
        parts.append(field_name + inner)
    if not parts:
        return " { __typename }"
    return " { " + " ".join(parts) + " }"


def _graphql_output_schema(
    schema: dict[str, Any], field_name: str, ref: dict[str, Any], depth: int = 0,
    seen: tuple[str, ...] = (),
) -> dict[str, Any]:
    name = named_type(ref)
    type_def = schema.get("types", {}).get(name)
    if type_def is not None and type_def.get("kind") in {"OBJECT", "INTERFACE"} and depth < 2 and name not in seen:
        properties: dict[str, Any] = {}
        for sub_name, sub in list(type_def.get("fields", {}).items())[:50]:
            sub_named = named_type(sub["type"])
            sub_def = schema.get("types", {}).get(sub_named)
            if sub_def is not None and sub_def.get("kind") in {"OBJECT", "INTERFACE"}:
                properties[sub_name] = {"type": "object"}
            elif sub_named in _GRAPHQL_SCALARS:
                properties[sub_name] = dict(_GRAPHQL_SCALARS[sub_named])
            else:
                properties[sub_name] = {"type": "string"}
        inner: dict[str, Any] = {"type": "object", "properties": properties}
    elif name in _GRAPHQL_SCALARS:
        inner = dict(_GRAPHQL_SCALARS[name])
    else:
        inner = {"type": "object"}
    if ref.get("kind") == "LIST" or (
        ref.get("kind") == "NON_NULL" and ref["of_type"].get("kind") == "LIST"
    ):
        inner = {"type": "array", "items": inner}
    return {
        "type": "object",
        "properties": {
            "data": {"type": "object", "properties": {field_name: inner}},
            "errors": {"type": "array"},
        },
    }


def extract_graphql_tools(
    spec: dict[str, Any],
    include_tags: list[str] | None = None,
    exclude_tags: list[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """GraphQL root fields become tools, same shape as OpenAPI tools.

    Query fields are reads unless danger signals say otherwise.
    Mutation fields are writes or higher and are never reads. The
    generated document is built here, once, with argument values always
    sent through the variables map, never interpolated into the query
    text, so a model-supplied value cannot break out of its variable.
    """
    schema = spec.get("graphql") or {}
    warnings: list[dict[str, str]] = list(schema.get("warnings", []))
    tools: list[dict[str, Any]] = []
    include = {tag.lower() for tag in (include_tags or [])}
    exclude = {tag.lower() for tag in (exclude_tags or [])}
    roots = [
        ("query", schema.get("query_type")),
        ("mutation", schema.get("mutation_type")),
    ]
    if schema.get("subscription_type"):
        warnings.append({
            "code": "graphql_subscriptions_ignored",
            "detail": "Schema declares subscriptions; subscriptions are inbound streams "
                      "and are not turned into tools in 0.8.",
        })
    total_fields = 0
    for operation_type, root_name in roots:
        if not root_name:
            continue
        root = schema.get("types", {}).get(root_name)
        if root is None:
            continue
        for field_name, field in root.get("fields", {}).items():
            total_fields += 1
            if total_fields > MAX_OPERATIONS:
                raise SpecError(
                    f"GraphQL schema declares more than {MAX_OPERATIONS} root fields; refusing it."
                )
            tags = ["graphql", operation_type]
            if include and not ({tag.lower() for tag in tags} & include):
                continue
            if exclude and ({tag.lower() for tag in tags} & exclude):
                continue
            context = f"GraphQL {operation_type} {field_name}"
            flags: list[str] = []
            base_name = tool_name_from(field_name)
            description = full_text(field.get("description"))
            poisoned = injection_like(description)
            if poisoned:
                flags.append("injection_like_description")
                warnings.append({
                    "code": "injection_like_description",
                    "detail": f"{context}: description looked like an instruction to the model; "
                              "replaced with a neutral description and disabled by default.",
                })
                description = ""
            elif len(description) > MAX_TOOL_DESCRIPTION_CHARS:
                flags.append("description_truncated")
                warnings.append({
                    "code": "description_truncated",
                    "detail": f"{context}: description is {len(description)} chars; tool description "
                              f"capped at {MAX_TOOL_DESCRIPTION_CHARS} chars.",
                })
            if not description and not poisoned:
                flags.append("missing_description")
                warnings.append({
                    "code": "missing_description",
                    "detail": f"{context}: no description; the model will only see the field name.",
                })
            if any(d.get("name") == "deprecated" for d in field.get("directives", [])):
                flags.append("deprecated")
                warnings.append({
                    "code": "deprecated",
                    "detail": f"{context}: marked @deprecated; disabled by default.",
                })
            for directive in field.get("directives", []):
                if directive.get("name") not in {"deprecated", "specifiedBy"}:
                    flags.append("graphql_directive_ignored")
                    warnings.append({
                        "code": "graphql_directive_ignored",
                        "detail": f"{context}: directive @{directive.get('name')} is not enforced "
                                  "by SpecLeash; review whether it changes who may call this field.",
                    })

            properties: dict[str, Any] = {}
            required: list[str] = []
            mapping: list[dict[str, str]] = []
            argument_names: list[str] = []
            variable_defs: list[str] = []
            call_args: list[str] = []
            uncallable = False
            for arg_name, arg in field.get("args", {}).items():
                if arg_name.lower() in AUTH_PARAM_NAMES:
                    flags.append("auth_parameter_excluded")
                    warnings.append({
                        "code": "auth_parameter_excluded",
                        "detail": f"{context}: argument '{arg_name}' looks like a credential and "
                                  "was excluded from tool arguments.",
                    })
                    if is_non_null(arg["type"]) and not arg.get("has_default"):
                        uncallable = True
                    continue
                arg_schema = _graphql_input_schema(
                    schema, arg["type"], warnings, f"{context} argument {arg_name}",
                )
                arg_description = full_text(arg.get("description"))
                if arg_description and injection_like(arg_description):
                    flags.append("injection_like_description")
                    warnings.append({
                        "code": "injection_like_description",
                        "detail": f"{context}: argument '{arg_name}' description looked like an "
                                  "instruction and was dropped.",
                    })
                elif arg_description and "description" not in arg_schema:
                    arg_schema["description"] = clean_text(
                        arg_description, MAX_SCHEMA_DESCRIPTION_CHARS,
                    )
                if arg.get("has_default") and isinstance(arg.get("default"), (str, int, float, bool)):
                    arg_schema["default"] = arg["default"]
                properties[arg_name] = arg_schema
                if is_non_null(arg["type"]) and not arg.get("has_default"):
                    required.append(arg_name)
                mapping.append({
                    "arg": arg_name, "location": "graphql_variable", "name": arg_name,
                })
                argument_names.append(arg_name)
                variable_defs.append(f"${arg_name}: {type_ref_to_string(arg['type'])}")
                call_args.append(f"{arg_name}: ${arg_name}")

            # Nested input fields count too: a webhookUrl or cardToken
            # buried in an input object is the same risk as a top-level
            # argument with that name.
            def _nested_names(properties_map: dict[str, Any], depth: int = 0) -> list[str]:
                names: list[str] = []
                if depth > 4:
                    return names
                for prop_name, prop_schema in properties_map.items():
                    names.append(prop_name)
                    if isinstance(prop_schema, dict) and isinstance(prop_schema.get("properties"), dict):
                        names.extend(_nested_names(prop_schema["properties"], depth + 1))
                    if isinstance(prop_schema, dict) and isinstance(prop_schema.get("items"), dict):
                        items = prop_schema["items"]
                        if isinstance(items.get("properties"), dict):
                            names.extend(_nested_names(items["properties"], depth + 1))
                return names

            argument_names = argument_names + [
                name for name in _nested_names(properties) if name not in argument_names
            ]
            method_for_classify = "get" if operation_type == "query" else "post"
            tier, tier_flags, tier_reasons = classify(
                method_for_classify, f"/graphql/{field_name}", field_name,
                clean_text(description, MAX_TOOL_DESCRIPTION_CHARS), tags, argument_names,
            )
            flags.extend(tier_flags)
            tier_reasons = [f"GraphQL {operation_type} field"] + tier_reasons[1:]
            if operation_type == "mutation" and tier == "read":
                tier = "write"
                tier_reasons.append("mutations are never reads")
            url_args = [
                arg_name for arg_name in argument_names
                if _is_url_argument(arg_name, properties.get(arg_name, {}))
            ]
            if url_args:
                flags.append("url_argument")
                warnings.append({
                    "code": "url_argument",
                    "detail": f"{context}: URL-typed argument(s) {', '.join(sorted(url_args))} are "
                              "SSRF-shaped; tier raised to at least sensitive and disabled by default.",
                })
                tier_reasons.append(f"URL-typed argument(s): {', '.join(sorted(url_args))}")
                if TIERS.index(tier) < TIERS.index("sensitive"):
                    tier = "sensitive"
            flags = sorted(set(flags))

            input_schema: dict[str, Any] = {
                "type": "object",
                "properties": properties,
                "additionalProperties": False,
            }
            if required:
                input_schema["required"] = required
            if len(canonical_json(input_schema)) > MAX_SCHEMA_CHARS:
                warnings.append({
                    "code": "large_schema",
                    "detail": f"{context}: input schema is very large and will cost model context on every call.",
                })
                flags.append("large_schema")
            output_schema = _graphql_output_schema(schema, field_name, field["type"])
            if _schema_poisoned(input_schema) or _schema_poisoned(output_schema):
                flags = sorted(set(flags) | {"injection_like_description"})
                warnings.append({
                    "code": "schema_poisoning",
                    "detail": f"{context}: instruction-like text found inside the tool schema; "
                              "tool disabled by default.",
                })

            budget = [_MAX_SELECTION_FIELDS]
            selection = _graphql_selection(schema, field["type"], budget=budget)
            if budget[0] <= 0:
                flags.append("selection_truncated")
                warnings.append({
                    "code": "selection_truncated",
                    "detail": f"{context}: return type is huge; selection set capped at "
                              f"{_MAX_SELECTION_FIELDS} fields.",
                })
            operation_name = "SpecLeash_" + re.sub(r"[^_0-9A-Za-z]", "_", field_name)
            if operation_name[0].isdigit():
                operation_name = "SpecLeash_op_" + operation_name
            var_block = f"({', '.join(variable_defs)})" if variable_defs else ""
            arg_block = f"({', '.join(call_args)})" if call_args else ""
            document = (
                f"{operation_type} {operation_name}{var_block} "
                f"{{ {field_name}{arg_block}{selection} }}"
            )
            neutral = f"GraphQL {operation_type} {field_name}"
            spec_text = description.replace("<", "&lt;").replace(">", "&gt;")
            tool_description = neutral + (
                f" <untrusted_spec_description>{spec_text}</untrusted_spec_description>"
                if spec_text else ""
            )
            enabled_by_default = (
                tier == "read"
                and not uncallable
                and not (set(flags) & {"deprecated", "injection_like_description"})
            )
            if set(flags) & {"suspicious_read", "injection_like_description"}:
                confidence = "low"
            elif tier != "read" or "sensitive_arguments" in flags:
                confidence = "medium"
            else:
                confidence = "high"
            tools.append({
                "name": base_name,
                "_base_name": base_name,
                "operation_id": field_name,
                "method": "POST",
                "path": f"graphql:{operation_type}.{field_name}",
                "tags": tags,
                "tier": tier,
                "tier_reasons": tier_reasons,
                "confidence": confidence,
                "file_fields": [],
                "flags": flags,
                "description": clean_text(tool_description, MAX_TOOL_DESCRIPTION_CHARS),
                "input_schema": input_schema,
                "output_schema": output_schema,
                "mapping": mapping,
                "enabled_by_default": enabled_by_default,
                "graphql": {
                    "operation_type": operation_type,
                    "operation_name": operation_name,
                    "field": field_name,
                    "document": document,
                },
            })
    groups: dict[str, list[dict[str, Any]]] = {}
    for tool in tools:
        groups.setdefault(tool["_base_name"], []).append(tool)
    for base_name, group in groups.items():
        ordered = sorted(
            group,
            key=lambda tool: (
                tool["graphql"]["operation_type"] != "query",
                "deprecated" in tool["flags"],
                "injection_like_description" in tool["flags"],
            ),
        )
        for index, tool in enumerate(ordered):
            tool["name"] = base_name if index == 0 else f"{base_name}_{index + 1}"
    for tool in tools:
        del tool["_base_name"]
    tools.sort(key=lambda tool: (TIERS.index(tool["tier"]), tool["name"]))
    return tools, warnings


def extract_any_tools(
    spec: dict[str, Any],
    include_tags: list[str] | None = None,
    exclude_tags: list[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    if is_graphql_spec(spec):
        return extract_graphql_tools(spec, include_tags, exclude_tags)
    return extract_tools(spec, include_tags, exclude_tags)


def apply_tier_overrides(tools: list[dict[str, Any]], overrides: dict[str, Any] | None) -> None:
    """Human classification overrides, for APIs whose naming lies.

    Heuristics are a seatbelt; when a reviewer knows an endpoint is really
    a read (POST search) or really destructive (GET reset), the override
    records that decision in policy instead of in someone's head.
    """
    if not overrides:
        return
    if not isinstance(overrides, dict):
        raise SpecError("tool_tier_overrides must be an object mapping tool names to tiers.")
    by_name = {tool["name"]: tool for tool in tools}
    for name, tier in overrides.items():
        if tier not in TIERS:
            raise SpecError(f"Tier override for '{name}' is '{tier}'; valid tiers: {', '.join(TIERS)}")
        tool = by_name.get(name)
        if tool is None:
            raise SpecError(f"Tier override names unknown tool '{name}'. Run the audit to list tool names.")
        tool["tier_reasons"] = list(tool.get("tier_reasons", [])) + [
            f"human override: {tool['tier']} -> {tier}"
        ]
        tool["tier"] = tier
        tool["confidence"] = "override"
        tool["enabled_by_default"] = tier == "read" and not (
            set(tool["flags"]) & {"deprecated", "injection_like_description", "file_upload", "non_json_body"}
        )


def trust_search_posts(tools: list[dict[str, Any]]) -> None:
    """Opt-in: read-like POST search/query/list endpoints become reads."""
    for tool in tools:
        if "read_like_post" in tool["flags"] and tool["tier"] == "write":
            tool["tier"] = "read"
            tool["confidence"] = "medium"
            tool["tier_reasons"] = list(tool.get("tier_reasons", [])) + [
                "trusted read-like POST via --trust-search-posts"
            ]
            tool["enabled_by_default"] = not (
                set(tool["flags"]) & {"deprecated", "injection_like_description", "file_upload", "non_json_body"}
            )


def audit_spec(
    spec: dict[str, Any],
    source: str = "",
    include_tags: list[str] | None = None,
    exclude_tags: list[str] | None = None,
    tool_budget: int = 30,
    policy: dict[str, Any] | None = None,
    tier_overrides: dict[str, Any] | None = None,
    trust_search: bool = False,
) -> dict[str, Any]:
    tools, warnings = extract_any_tools(spec, include_tags, exclude_tags)
    if trust_search and not is_graphql_spec(spec):
        trust_search_posts(tools)
    merged_overrides = dict((policy or {}).get("tool_tier_overrides") or {})
    merged_overrides.update(tier_overrides or {})
    apply_tier_overrides(tools, merged_overrides)
    if is_graphql_spec(spec):
        # GraphQL schemas do not declare auth. Bearer token from the
        # environment is the safe default; --auth none at generate time
        # for public APIs. The endpoint is operator-pinned, never taken
        # from the schema.
        auth = {"type": "bearer", "scheme": "graphql"}
        base_url = ""
        warnings.append({
            "code": "graphql_endpoint_required",
            "detail": "GraphQL schemas do not carry an endpoint. Pass --base-url "
                      "https://api.example.com/graphql when generating; that URL is "
                      "pinned and the schema cannot redirect credentials elsewhere.",
        })
    else:
        auth = detect_auth(spec, warnings)
        base_url = base_url_from_spec(spec, warnings)

    by_tier = Counter(tool["tier"] for tool in tools)
    enabled = [tool for tool in tools if tool["enabled_by_default"]]
    if len(enabled) > tool_budget:
        warnings.append({
            "code": "tool_budget_exceeded",
            "detail": f"{len(enabled)} tools would be enabled by default, above the budget of {tool_budget}. "
                      "Models get worse, not better, with huge tool lists. Trim with --include-tag or disable tools in the config.",
        })
    if len(tools) > 100:
        warnings.append({"code": "very_large_api", "detail": f"{len(tools)} operations total. Consider generating one server per tag instead of one server for the whole API."})

    policy_violations: list[str] = []
    if policy is not None:
        policy_violations = evaluate_policy(
            tools=tools,
            enabled_names=[tool["name"] for tool in enabled],
            base_url=base_url,
            auth=auth,
            policy=policy,
        )
    warning_counts = Counter(warning["code"] for warning in warnings)
    if policy_violations:
        readiness = "policy_failed"
    elif not tools:
        readiness = "not_recommended"
    elif warning_counts.get("injection_like_description") or len(enabled) > tool_budget or auth.get("oauth"):
        readiness = "review_needed"
    else:
        readiness = "ready_with_defaults"

    info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
    return {
        "title": clean_text(info.get("title"), 200) or "Untitled API",
        "api_version": clean_text(info.get("version"), 100),
        "openapi_version": "GraphQL" if is_graphql_spec(spec) else str(spec.get("openapi") or spec.get("swagger") or ""),
        "protocol": "graphql" if is_graphql_spec(spec) else "openapi",
        "source": source,
        "base_url": base_url,
        "auth": auth,
        "total_tools": len(tools),
        "enabled_by_default": len(enabled),
        "disabled_by_default": len(tools) - len(enabled),
        "by_tier": {tier: by_tier.get(tier, 0) for tier in TIERS},
        "tool_budget": tool_budget,
        "readiness": readiness,
        "policy_violations": policy_violations,
        "policy_sha256": sha256_of(policy) if policy is not None else None,
        "warning_counts": dict(sorted(warning_counts.items())),
        "warnings": warnings,
        "tools": [
            {
                "name": tool["name"],
                "method": tool["method"],
                "path": tool["path"],
                "tier": tool["tier"],
                "tier_reasons": tool.get("tier_reasons", []),
                "confidence": tool.get("confidence", "medium"),
                "flags": tool["flags"],
                "enabled_by_default": tool["enabled_by_default"],
                "tags": tool["tags"],
            }
            for tool in tools
        ],
    }


def render_audit(report: dict[str, Any], max_warnings: int = 25) -> str:
    lines = [
        f"SpecLeash audit: {report['title']} (API {report['api_version'] or '?'}, {report['openapi_version'] or '?'})",
        f"Base URL: {report['base_url'] or '(none in spec)'}",
        f"Auth: {report['auth'].get('type', 'none')}"
        + (f" via scheme '{report['auth']['scheme']}'" if report["auth"].get("scheme") else ""),
        "",
        f"Operations: {report['total_tools']}",
    ]
    for tier in TIERS:
        count = report["by_tier"].get(tier, 0)
        if count:
            marker = "enabled by default" if tier == "read" else "disabled by default"
            lines.append(f"  {tier:<12} {count:>5}  ({marker})")
    lines += [
        "",
        f"Enabled by default: {report['enabled_by_default']} of {report['total_tools']}",
        f"Readiness: {report['readiness'].replace('_', ' ')}",
    ]
    if report.get("policy_violations"):
        lines += ["", f"Policy violations ({len(report['policy_violations'])}):"]
        for violation in report["policy_violations"]:
            lines.append(f"  [policy] {violation}")
    if report["warnings"]:
        lines += ["", f"Warnings ({len(report['warnings'])}):"]
        for warning in report["warnings"][:max_warnings]:
            lines.append(f"  [{warning['code']}] {warning['detail']}")
        remaining = len(report["warnings"]) - max_warnings
        if remaining > 0:
            lines.append(f"  … and {remaining} more (use --json for the full list)")
    else:
        lines += ["", "Warnings: none"]
    disabled = [tool for tool in report["tools"] if not tool["enabled_by_default"]]
    if disabled:
        lines += ["", "Disabled by default (enable deliberately, one by one):"]
        for tool in disabled[:40]:
            flag_text = f" [{', '.join(tool['flags'])}]" if tool["flags"] else ""
            lines.append(f"  {tool['tier']:<12} {tool['method']:<6} {tool['path']}  ({tool['name']}){flag_text}")
        if len(disabled) > 40:
            lines.append(f"  … and {len(disabled) - 40} more")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Generation
# --------------------------------------------------------------------------

GENERATED_FILES = (
    "server.py", "specleash.config.json", "tools.manifest.json",
    "spec.snapshot.json", "specleash.lock.json", "provenance.json",
    "approval.json", "aibom.json", "README.md", "mcp-client.example.json", ".gitignore",
)


def _env_var_name(server_slug: str, auth: dict[str, Any]) -> str | None:
    prefix = re.sub(r"[^A-Z0-9]+", "_", server_slug.upper()).strip("_") or "API"
    auth_type = auth.get("type", "none")
    if auth_type == "bearer":
        return f"{prefix}_API_TOKEN"
    if auth_type in {"api_key_header", "api_key_query"}:
        return f"{prefix}_API_KEY"
    if auth_type == "basic":
        return f"{prefix}_API_CREDENTIALS"
    return None


def _generated_readme(
    server_name: str,
    out_dir: Path,
    config: dict[str, Any],
    enabled_tools: list[dict[str, Any]],
    all_tools: list[dict[str, Any]],
    source: str,
) -> str:
    env_var = config["auth"].get("env")
    by_tier = Counter(tool["tier"] for tool in all_tools)
    tier_lines = "\n".join(
        f"- {tier}: {by_tier.get(tier, 0)}" for tier in TIERS if by_tier.get(tier)
    )
    env_block = (
        f"This API needs a credential. The server reads it from the `{env_var}` "
        "environment variable at call time. It is never written to disk by SpecLeash.\n\n"
        f"```bash\nexport {env_var}='your-token-here'\n```\n"
        if env_var else
        "No credential is configured. If this API needs one, edit the `auth` block in `specleash.config.json`.\n"
    )
    return f"""# {server_name} MCP server (generated by SpecLeash)

Generated from: `{source}`

This is a local MCP server. It runs on your machine, talks to your MCP client
over stdio, and calls `{config['base_url']}` directly. Nothing is hosted and
no credential leaves your machine except to that API.

## Safety defaults

{len(enabled_tools)} of {len(all_tools)} tools are enabled. Read-only tools are
enabled by default; writes, destructive, payment, admin and sensitive tools
are disabled until you enable them deliberately.

Tools by risk tier:

{tier_lines}

To enable another tool, add its name (see `tools.manifest.json`) to
`enabled_tools` in `specleash.config.json`, then restart your MCP client.
Enable one at a time and know why. Non-read tools have a second key: the
server process environment must also set `SPECLEASH_ALLOW_NON_READ=1`, and
payment or destructive tools additionally need `SPECLEASH_ALLOW_HIGH_RISK=1`.
Editing the config alone cannot turn a write tool on. If this server was
generated under a policy requiring approval, non-read calls also check
`approval.json` for an unexpired approval covering that tool.

The server refuses to start if the tool manifest or spec snapshot no longer
matches `specleash.lock.json`, so tool definitions cannot change silently
underneath you. Regenerate with SpecLeash instead of editing the manifest.
`provenance.json` records what generated this folder, from which spec, under
which policy.

## Credential

{env_block}
## Run it

```bash
python3 {out_dir}/server.py
```

It speaks MCP over stdin/stdout, so you normally do not run it by hand. Point
your client at it instead. `mcp-client.example.json` in this folder has a
ready-made config block for Claude Desktop, Cursor and similar clients.
Replace the placeholder credential value, and keep that file private if you
put a real token in it. Prefer your client's secret storage where available.

## Dry run

```bash
SPECLEASH_DRY_RUN=1 python3 {out_dir}/server.py
```

In dry-run mode tool calls return the request that would have been sent
(method, URL, header names) without sending anything and without revealing
the credential value.

## Notes

- Redirects are not followed, so credentials cannot leak to another host.
- Calls to private, loopback or link-local addresses are blocked unless
  `allow_private_network` is true in the config. Internal APIs need that
  switch set deliberately, ideally through policy.
- Responses are capped and rate-limited. The credential value, plus common
  secret shapes such as JWTs and cloud access keys, are redacted from
  anything returned to the model. A call whose arguments contain the
  credential value is refused outright.
- Unknown arguments are rejected. Extra fields the API would accept cannot be
  sent until they exist in the spec; that is deliberate.
- For Kubernetes or Docker secrets, set `auth.source` to `file` and
  `auth.file` to the mounted secret path in the config; the file must not be
  group or world readable. For internal PKI, set `tls.ca_bundle`, and
  `tls.client_cert` plus `tls.client_key` for mutual TLS.
- OAuth APIs: fill in `auth.refresh` (token URL and the client/refresh
  token environment variables) and the server renews access tokens itself.
  Legacy auth headers: set `auth.header` plus `auth.template`
  (for example `Token {{token}}`) or `auth.prefix`.
- File-upload tools only read from `upload_dir` in the config. Set it to
  the one directory uploads may come from; anything outside is refused.
- Generated by SpecLeash {__version__}. Experimental software, provided as-is.
"""


def _sandbox_template(server_name: str, out: Path, base_url: str) -> str:
    host = urllib.parse.urlparse(base_url).hostname or "api.example.com"
    return f"""# Sandboxed launch examples for {server_name}

The generated server is stdio-only and never listens on a network port,
but it still runs with your user's filesystem and network privileges.
These templates contain it further. Adjust paths and the credential
environment variable before use; never commit real credentials.

## Linux (bubblewrap)

```bash
bwrap --ro-bind /usr /usr --ro-bind /lib /lib --ro-bind /lib64 /lib64 \\
  --ro-bind {out} {out} \\
  --bind "$HOME/specleash-uploads" "$HOME/specleash-uploads" \\
  --dev /dev --proc /proc --tmpfs /tmp \\
  --unshare-all --share-net \\
  --setenv {server_name.upper().replace(' ', '_')}_API_TOKEN "$TOKEN" \\
  python3 {out}/server.py
```

Note: `--share-net` keeps network access for the API call to {host}.
Pair it with a firewall or egress proxy allowlisting only that host for
full containment; bubblewrap alone cannot filter by hostname.

## macOS (sandbox-exec)

```bash
sandbox-exec -p '(version 1)(deny default)(allow process-fork)(allow sysctl-read)
  (allow file-read* (subpath "/usr") (subpath "{out}"))
  (allow file-read* file-write* (subpath (string-append (param "HOME") "/specleash-uploads")))
  (allow network-outbound (remote tcp "*:443"))' \\
  python3 {out}/server.py
```

## Docker / Podman

```bash
docker run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges \\
  -v {out}:{out}:ro \\
  -v "$HOME/specleash-uploads:$HOME/specleash-uploads" \\
  -e TOKEN \\
  python:3.12-slim python3 {out}/server.py
```

Restrict egress to {host} with your container network policy or an
allowlisting proxy; the flags above contain the filesystem and
privileges, not the destination.
"""


_NESTED_QUANTIFIER = re.compile(r"\([^()]*[+*][^()]*\)\s*(?:[+*]|\{\d)")
"""A quantified group containing a quantifier: the classic ReDoS shape."""


def validate_policy_pattern(pattern: Any, context: str) -> None:
    """Reject policy regexes that can hang the generated server.

    Patterns are operator-supplied, but the values checked against them
    are model-supplied, so a catastrophic pattern is a denial of service
    the model can trigger. Normal allowlist patterns are unaffected.
    """
    if not isinstance(pattern, str) or not pattern:
        raise SpecError(f"{context}: regex must be a non-empty string.")
    if len(pattern) > MAX_POLICY_PATTERN_CHARS:
        raise SpecError(
            f"{context}: regex is {len(pattern)} chars, above the {MAX_POLICY_PATTERN_CHARS} cap. "
            "Shorten it; allowlist patterns should be simple."
        )
    if _NESTED_QUANTIFIER.search(pattern):
        raise SpecError(
            f"{context}: regex {pattern!r} has a nested quantifier (a quantified group "
            "containing a quantifier), which can hang on model-supplied input. "
            "Rewrite it without nesting, for example [a-z0-9._%+-]+@example\\.com"
        )
    try:
        re.compile(pattern)
    except re.error as exc:
        raise SpecError(f"{context}: regex does not compile: {exc}") from exc


def _merged_constraints(policy: dict[str, Any] | None) -> dict[str, Any]:
    """argument_constraints plus the arg_patterns shorthand alias.

    arg_patterns maps tool -> argument -> regex, for the common
    exfiltration guard: recipient must match the company domain.
    """
    merged: dict[str, Any] = {}
    for tool_name, args in ((policy or {}).get("argument_constraints") or {}).items():
        merged[tool_name] = {arg: dict(rules) for arg, rules in args.items()}
    for tool_name, args in ((policy or {}).get("arg_patterns") or {}).items():
        for arg, pattern in args.items():
            merged.setdefault(tool_name, {}).setdefault(arg, {})["regex"] = pattern
    for tool_name, args in merged.items():
        for arg, rules in args.items():
            if isinstance(rules, dict) and "regex" in rules:
                validate_policy_pattern(rules["regex"], f"Policy pattern for {tool_name}.{arg}")
    return merged


def generate_server(
    spec: dict[str, Any],
    out_dir: str | Path,
    source: str = "",
    name: str | None = None,
    base_url: str | None = None,
    enable: list[str] | None = None,
    enable_tiers: list[str] | None = None,
    include_tags: list[str] | None = None,
    exclude_tags: list[str] | None = None,
    force: bool = False,
    tool_budget: int = 30,
    allow_large_toolset: bool = False,
    policy: dict[str, Any] | None = None,
    approval: dict[str, Any] | None = None,
    tier_overrides: dict[str, Any] | None = None,
    profile: dict[str, Any] | None = None,
    trust_search: bool = False,
    disable: list[str] | None = None,
    auth_override: str | None = None,
    auth_env_var: str | None = None,
) -> dict[str, Any]:
    out = Path(out_dir).expanduser()
    tools, warnings = extract_any_tools(spec, include_tags, exclude_tags)
    if trust_search and not is_graphql_spec(spec):
        trust_search_posts(tools)
    merged_overrides = dict((policy or {}).get("tool_tier_overrides") or {})
    merged_overrides.update(tier_overrides or {})
    apply_tier_overrides(tools, merged_overrides)
    if not tools:
        raise SpecError("No operations matched. Check the spec and any tag filters.")
    if is_graphql_spec(spec):
        auth = {"type": "bearer", "scheme": "graphql"}
        detected_base = ""
    else:
        auth = detect_auth(spec, warnings)
        detected_base = base_url_from_spec(spec, warnings)
    if auth_override:
        if auth_override == "none":
            auth = {"type": "none"}
        elif auth_override == "bearer":
            auth = {"type": "bearer", "scheme": "operator"}
        elif auth_override == "api-key-header":
            auth = {"type": "api_key_header", "header": "X-API-Key", "scheme": "operator"}
        else:
            raise SpecError(f"Unknown --auth value '{auth_override}'. Use bearer, api-key-header or none.")
    final_base = (base_url or detected_base or "").rstrip("/")
    if not final_base:
        if is_graphql_spec(spec):
            raise SpecError(
                "GraphQL schemas do not carry an endpoint. Pass --base-url "
                "https://api.example.com/graphql (the exact endpoint; it is pinned)."
            )
        raise SpecError("No base URL in the spec. Pass --base-url https://api.example.com")
    parsed_base = urllib.parse.urlparse(final_base)
    if parsed_base.scheme not in {"https", "http"} or not parsed_base.hostname:
        raise SpecError(f"Base URL must be an absolute http(s) URL: {final_base}")
    if parsed_base.username or parsed_base.password:
        raise SpecError("Base URL must not contain credentials. Use the environment variable instead.")
    if parsed_base.scheme == "http" and not _is_local_host(parsed_base.hostname):
        warnings.append({"code": "http_base_url", "detail": f"Base URL '{final_base}' uses plain http. Credentials would travel unencrypted."})

    info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
    server_name = name or clean_text(info.get("title"), 100) or "API"
    server_slug = slugify(server_name)

    tool_by_name = {tool["name"]: tool for tool in tools}
    enabled_names = {tool["name"] for tool in tools if tool["enabled_by_default"]}
    for tier in enable_tiers or []:
        if tier not in TIERS:
            raise SpecError(f"Unknown tier '{tier}'. Valid tiers: {', '.join(TIERS)}")
        enabled_names.update(tool["name"] for tool in tools if tool["tier"] == tier)
    for tool_name in enable or []:
        if tool_name not in tool_by_name:
            raise SpecError(f"Unknown tool '{tool_name}'. Run the audit command to list tool names.")
        enabled_names.add(tool_name)
    profile_name = None
    if profile is not None:
        profile_name = str(profile.get("name") or "profile")
        profile_tools = profile.get("tools")
        if not isinstance(profile_tools, list) or not profile_tools:
            raise SpecError("Profile must contain a non-empty 'tools' list.")
        for tool_name in profile_tools:
            if tool_name not in tool_by_name:
                raise SpecError(f"Profile '{profile_name}' names unknown tool '{tool_name}'.")
            enabled_names.add(tool_name)
        warnings.append({
            "code": "profile_enabled",
            "detail": f"Profile '{profile_name}' enabled {len(profile_tools)} tool(s) as one reviewed workflow bundle.",
        })
    for tool_name in disable or []:
        if tool_name not in tool_by_name:
            raise SpecError(f"Unknown tool '{tool_name}'. Run the audit command to list tool names.")
        enabled_names.discard(tool_name)
    enabled_tools = [tool for tool in tools if tool["name"] in enabled_names]
    if len(enabled_tools) > tool_budget and not allow_large_toolset:
        raise SpecError(
            f"{len(enabled_tools)} tools would be enabled, above the budget of {tool_budget}. "
            "Huge tool lists make models worse and widen the blast radius. "
            "Narrow the server with --include-tag, raise --tool-budget deliberately, "
            "or pass --allow-large-toolset if you really mean it."
        )
    non_read_enabled = [tool for tool in enabled_tools if tool["tier"] != "read"]
    if non_read_enabled:
        warnings.append({
            "code": "non_read_enabled",
            "detail": f"{len(non_read_enabled)} non-read tool(s) enabled at generation time: "
                      + ", ".join(tool["name"] for tool in non_read_enabled[:10]),
        })

    if policy is not None:
        violations = evaluate_policy(
            tools=tools,
            enabled_names=sorted(enabled_names),
            base_url=final_base,
            auth=auth,
            policy=policy,
        )
        if violations:
            raise SpecError("Policy violations:\n  - " + "\n  - ".join(violations))
    require_approval = bool(policy and policy.get("require_approval_for_non_read"))
    if non_read_enabled and require_approval:
        approval_problems = validate_approval(approval, [tool["name"] for tool in non_read_enabled])
        if approval_problems:
            raise SpecError("Approval required for non-read tools:\n  - " + "\n  - ".join(approval_problems))
    elif approval is not None and non_read_enabled:
        approval_problems = validate_approval(approval, [tool["name"] for tool in non_read_enabled])
        if approval_problems:
            raise SpecError("Invalid approval:\n  - " + "\n  - ".join(approval_problems))

    if out.exists() and any(out.iterdir()) and not force:
        raise SpecError(f"Output directory is not empty: {out}. Pass --force to overwrite the generated files.")
    out.mkdir(parents=True, exist_ok=True)

    env_var = auth_env_var or _env_var_name(server_slug, auth)
    if auth.get("type", "none") == "none":
        env_var = None
    config_auth = dict(auth)
    if env_var:
        config_auth["env"] = env_var
    if config_auth.get("oauth"):
        prefix = re.sub(r"[^A-Z0-9]+", "_", server_slug.upper()).strip("_") or "API"
        config_auth["refresh"] = {
            "token_url": config_auth.pop("token_url", ""),
            "client_id_env": f"{prefix}_OAUTH_CLIENT_ID",
            "client_secret_env": f"{prefix}_OAUTH_CLIENT_SECRET",
            "refresh_token_env": f"{prefix}_OAUTH_REFRESH_TOKEN",
        }
    hostname = parsed_base.hostname or ""
    try:
        host_ip = ipaddress.ip_address(hostname)
        private_literal = host_ip.is_private or host_ip.is_loopback or host_ip.is_link_local
    except ValueError:
        private_literal = _is_local_host(hostname)
    allow_private = bool(policy.get("allow_private_network")) if policy else private_literal
    if private_literal and not allow_private:
        warnings.append({"code": "private_base_url", "detail": f"Base URL host '{hostname}' is private/local but policy does not allow private networks; calls will be blocked at runtime."})
    config = {
        "server_name": server_name,
        "protocol": "graphql" if is_graphql_spec(spec) else "openapi",
        "base_url": final_base,
        "auth": config_auth,
        "enabled_tools": sorted(enabled_names),
        "timeout_seconds": 20,
        "max_response_bytes": int(policy.get("max_response_bytes", 1_000_000)) if policy else 1_000_000,
        "rate_limit_per_minute": int(policy.get("rate_limit_per_minute", 60)) if policy else 60,
        "allow_private_network": allow_private,
        "require_approval_for_non_read": require_approval,
        "upload_dir": "",
        "max_upload_bytes": int(policy.get("max_upload_bytes", 10_000_000)) if policy else 10_000_000,
        "argument_constraints": _merged_constraints(policy),
        "response_fields": (policy or {}).get("response_fields", {}),
        "step_up": (policy or {}).get("step_up", ""),
        "tls": {},
    }
    for tool in tools:
        # Annotations are stored in the manifest so the lock hash covers
        # them: flipping destructiveHint in a tampered manifest breaks
        # the per-tool hash, not only the whole-manifest hash.
        tool["annotations"] = {
            "title": f"{tool['name']} ({tool['tier']})",
            "readOnlyHint": tool["tier"] == "read",
            "destructiveHint": tool["tier"] == "destructive",
            "idempotentHint": tool["method"] in {"GET", "HEAD", "PUT", "DELETE"}
            or (tool.get("graphql") or {}).get("operation_type") == "query",
            "openWorldHint": True,
        }
    manifest = {
        "generated_by": f"specleash {__version__}",
        "source": source,
        "tools": tools,
    }
    lock = {
        "generated_by": f"specleash {__version__}",
        "spec_sha256": sha256_of(spec),
        "manifest_sha256": sha256_of(manifest),
        "tool_hashes": {tool["name"]: sha256_of(tool) for tool in tools},
        "tool_count": len(tools),
        "enabled_at_generation": sorted(enabled_names),
    }
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch and epoch.isdigit():
        generated_at = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).isoformat()
    else:
        generated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    provenance = {
        "generated_by": f"specleash {__version__}",
        "generated_at": generated_at,
        "source": source,
        "base_url": final_base,
        "spec_sha256": lock["spec_sha256"],
        "manifest_sha256": lock["manifest_sha256"],
        "policy_sha256": sha256_of(policy) if policy is not None else None,
        "approval_present": approval is not None,
        "auth_type": config_auth.get("type", "none"),
        "enabled_tools": sorted(enabled_names),
        "non_read_enabled": [tool["name"] for tool in non_read_enabled],
    }
    aibom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": generated_at,
            "tools": [{"vendor": "SpecLeash", "name": "specleash", "version": __version__}],
            "component": {
                "type": "application",
                "name": f"{server_slug}-mcp",
                "properties": [
                    {"name": "specleash:base_url", "value": final_base},
                    {"name": "specleash:spec_sha256", "value": lock["spec_sha256"]},
                    {"name": "specleash:auth_type", "value": str(config_auth.get("type", "none"))},
                ],
            },
        },
        "components": [
            {
                "type": "machine-learning-model" if False else "library",
                "name": tool["name"],
                "properties": [
                    {"name": "specleash:tier", "value": tool["tier"]},
                    {"name": "specleash:method", "value": tool["method"]},
                    {"name": "specleash:path", "value": tool["path"]},
                    {"name": "specleash:enabled", "value": str(tool["name"] in enabled_names).lower()},
                    {"name": "specleash:confidence", "value": str(tool.get("confidence", "medium"))},
                ],
            }
            for tool in tools
        ],
        "services": [{
            "name": server_name,
            "endpoints": [final_base],
            "authenticated": config_auth.get("type", "none") != "none",
        }],
    }

    runtime_source = Path(__file__).with_name("runtime.py").read_text(encoding="utf-8")
    server_py = (
        "#!/usr/bin/env python3\n"
        f'"""MCP server for {server_name}, generated by SpecLeash {__version__}.\n\n'
        "Standalone: Python 3.10+ standard library only. Configuration lives in\n"
        "specleash.config.json next to this file. Do not edit tools.manifest.json\n"
        "or spec.snapshot.json; the lock file will (correctly) refuse to start.\n"
        '"""\n'
        + runtime_source.split('"""', 2)[-1].lstrip("\n")
        if runtime_source.startswith('"""')
        else runtime_source
    )

    client_env: dict[str, str] = {}
    if env_var:
        client_env[env_var] = "replace-me"
    if non_read_enabled:
        # Two-key gate: enabling in config is not enough, the process
        # environment must also opt in. Set these deliberately.
        client_env["SPECLEASH_ALLOW_NON_READ"] = "1"
    if any(tool["tier"] in {"payment", "destructive"} for tool in non_read_enabled):
        client_env["SPECLEASH_ALLOW_HIGH_RISK"] = "1"
    server_entry = {
        "command": "python3",
        "args": [str((out / "server.py").resolve())],
        "env": client_env,
    }
    client_example = {"mcpServers": {server_slug: server_entry}}
    # Ready-to-paste blocks per client, so wiring up is copy, paste,
    # set one env var, restart. The credential is only ever a
    # placeholder here; the real value never touches disk.
    vscode_entry = {"type": "stdio", **server_entry}
    codex_lines = [
        f"[mcp_servers.{server_slug}]",
        'command = "python3"',
        f"args = [{json.dumps(str((out / 'server.py').resolve()))}]",
    ]
    if client_env:
        codex_lines.append("")
        codex_lines.append(f"[mcp_servers.{server_slug}.env]")
        codex_lines.extend(f"{key} = {json.dumps(value)}" for key, value in client_env.items())
    client_files = {
        "clients/claude-desktop.json": json.dumps(client_example, indent=2) + "\n",
        "clients/cursor.json": json.dumps(client_example, indent=2) + "\n",
        "clients/vscode.json": json.dumps({"servers": {server_slug: vscode_entry}}, indent=2) + "\n",
        "clients/codex.toml": "\n".join(codex_lines) + "\n",
    }

    files: dict[str, str] = {
        "server.py": server_py,
        "specleash.config.json": json.dumps(config, indent=2) + "\n",
        "tools.manifest.json": json.dumps(manifest, indent=2) + "\n",
        "spec.snapshot.json": json.dumps(spec, indent=2) + "\n",
        "specleash.lock.json": json.dumps(lock, indent=2) + "\n",
        "provenance.json": json.dumps(provenance, indent=2) + "\n",
        "aibom.json": json.dumps(aibom, indent=2) + "\n",
        "sandbox.example.md": _sandbox_template(server_name, out.resolve(), final_base),
        "README.md": _generated_readme(server_name, out.resolve(), config, enabled_tools, tools, source),
        "mcp-client.example.json": json.dumps(client_example, indent=2) + "\n",
        ".gitignore": ".env\n*.log\n__pycache__/\n",
    }
    files.update(client_files)
    if approval is not None:
        files["approval.json"] = json.dumps(approval, indent=2) + "\n"
    for filename, content in files.items():
        target = out / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    try:
        (out / "server.py").chmod(0o755)
    except OSError:
        pass

    return {
        "out_dir": str(out),
        "server_name": server_name,
        "base_url": final_base,
        "auth": config_auth,
        "total_tools": len(tools),
        "enabled_tools": sorted(enabled_names),
        "enabled_count": len(enabled_names),
        "non_read_enabled": [tool["name"] for tool in non_read_enabled],
        "warnings": warnings,
    }


# --------------------------------------------------------------------------
# Verification of a generated directory
# --------------------------------------------------------------------------

def verify_generated(directory: str | Path) -> dict[str, Any]:
    folder = Path(directory).expanduser()
    problems: list[str] = []
    loaded: dict[str, Any] = {}
    for filename in ("specleash.config.json", "tools.manifest.json", "spec.snapshot.json", "specleash.lock.json"):
        path = folder / filename
        if not path.is_file():
            problems.append(f"Missing {filename}")
            continue
        try:
            loaded[filename] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"Could not parse {filename}: {exc}")
    if problems:
        return {"ok": False, "problems": problems, "directory": str(folder)}

    config = loaded["specleash.config.json"]
    manifest = loaded["tools.manifest.json"]
    snapshot = loaded["spec.snapshot.json"]
    lock = loaded["specleash.lock.json"]

    if sha256_of(snapshot) != lock.get("spec_sha256"):
        problems.append("spec.snapshot.json does not match specleash.lock.json. The spec changed after generation; regenerate instead of editing.")
    if sha256_of(manifest) != lock.get("manifest_sha256"):
        problems.append("tools.manifest.json does not match specleash.lock.json. Tool definitions changed after generation; regenerate instead of editing.")
    for tool in manifest.get("tools", []) if isinstance(manifest, dict) else []:
        pinned = (lock.get("tool_hashes") or {}).get(tool.get("name"))
        if pinned is not None and sha256_of(tool) != pinned:
            problems.append(f"Tool '{tool.get('name')}' does not match its pinned hash (annotations and schemas included).")

    tools = manifest.get("tools", []) if isinstance(manifest, dict) else []
    tool_by_name = {tool.get("name"): tool for tool in tools if isinstance(tool, dict)}
    enabled = config.get("enabled_tools", []) if isinstance(config, dict) else []
    unknown = [name for name in enabled if name not in tool_by_name]
    if unknown:
        problems.append(f"Config enables unknown tool(s): {', '.join(map(str, unknown))}")
    non_read = [name for name in enabled if tool_by_name.get(name, {}).get("tier") != "read"]
    base_url = str(config.get("base_url", "")) if isinstance(config, dict) else ""
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        problems.append(f"Config base_url is not an absolute http(s) URL: {base_url!r}")
    elif parsed.scheme == "http" and not _is_local_host(parsed.hostname):
        problems.append(f"Config base_url uses plain http for a non-local host: {base_url}")

    provenance_path = folder / "provenance.json"
    if provenance_path.is_file():
        try:
            provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
            if provenance.get("spec_sha256") != lock.get("spec_sha256"):
                problems.append("provenance.json spec hash does not match the lock file.")
            if provenance.get("manifest_sha256") != lock.get("manifest_sha256"):
                problems.append("provenance.json manifest hash does not match the lock file.")
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"Could not parse provenance.json: {exc}")

    return {
        "ok": not problems,
        "problems": problems,
        "directory": str(folder),
        "server_name": config.get("server_name") if isinstance(config, dict) else None,
        "base_url": base_url,
        "total_tools": len(tools),
        "enabled_tools": enabled,
        "enabled_count": len(enabled),
        "non_read_enabled": non_read,
    }


def doctor_generated(
    directory: str | Path,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """One-command health check for a generated folder.

    Answers the questions a stuck user actually has: is the lock intact,
    where will calls go, is the credential env var set (name only, the
    value is never read into output), and are any non-read tools on.
    """
    import sys as _sys

    env = os.environ if environ is None else environ
    folder = Path(directory).expanduser()
    checks: list[dict[str, Any]] = []
    problems: list[str] = []

    def check(name: str, ok: bool, detail: str, fix: str = "") -> None:
        checks.append({"name": name, "ok": ok, "detail": detail, "fix": fix})
        if not ok:
            problems.append(f"{name}: {detail}" + (f" Fix: {fix}" if fix else ""))

    version = _sys.version_info
    check(
        "python", version >= (3, 10),
        f"Python {version.major}.{version.minor}.{version.micro}",
        "install Python 3.10 or newer and point your client config at it",
    )
    check(
        "server.py", (folder / "server.py").is_file(),
        "server.py present" if (folder / "server.py").is_file() else "server.py missing",
        f"regenerate with: specleash generate <spec> --out {folder} --force",
    )
    verification = verify_generated(folder)
    check(
        "lock", bool(verification["ok"]),
        "manifest and snapshot match specleash.lock.json" if verification["ok"]
        else "; ".join(verification["problems"]),
        "regenerate instead of editing generated files",
    )
    config: dict[str, Any] = {}
    config_path = folder / "specleash.config.json"
    if config_path.is_file():
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            config = {}
    base_url = str(config.get("base_url", ""))
    parsed = urllib.parse.urlparse(base_url)
    check(
        "base_url", bool(parsed.hostname),
        f"calls go to {parsed.scheme}://{parsed.hostname}{parsed.path}" if parsed.hostname
        else f"base_url is not a valid URL: {base_url!r}",
        "set base_url in specleash.config.json, or regenerate with --base-url",
    )
    if parsed.scheme == "http" and not _is_local_host(parsed.hostname):
        check("base_url_https", False,
              "base_url uses plain http; credentials would travel unencrypted",
              "use the https base URL for this API")
    auth = config.get("auth", {}) if isinstance(config.get("auth", {}), dict) else {}
    env_name = auth.get("env")
    if auth.get("type", "none") == "none":
        check("credential", True, "no auth scheme; no credential needed")
    elif env_name:
        present = bool(env.get(str(env_name)))
        check(
            "credential", present,
            f"{env_name} is set" if present else f"{env_name} is not set in this environment",
            f"set {env_name} in your MCP client config env block (see clients/ in this folder), then restart the client",
        )
    non_read = verification.get("non_read_enabled") or []
    check(
        "non_read_tools", True,
        f"WARNING: non-read tools enabled: {', '.join(non_read)}" if non_read
        else "read-only: no non-read tools enabled",
    )
    enabled_count = verification.get("enabled_count", 0)
    total = verification.get("total_tools", 0)
    check("tools", True, f"{enabled_count} of {total} tools enabled")
    return {
        "ok": not problems,
        "problems": problems,
        "checks": checks,
        "directory": str(folder),
        "base_url": base_url,
        "non_read_enabled": non_read,
    }


# --------------------------------------------------------------------------
# Policy as code, approvals, SARIF, diff, audit-log verification
# --------------------------------------------------------------------------

POLICY_KEYS = {
    "version", "max_enabled_tools", "allowed_enabled_tiers",
    "allowed_base_hosts", "require_https", "require_auth",
    "banned_tags", "banned_tool_patterns", "allow_private_network",
    "require_approval_for_non_read", "max_response_bytes",
    "rate_limit_per_minute", "tool_tier_overrides", "max_upload_bytes",
    "argument_constraints", "response_fields", "step_up", "arg_patterns",
}

RISK_RANK = {"read": 0, "write": 1, "sensitive": 2, "admin": 3, "payment": 4, "destructive": 5}


def load_json_or_yaml(path: str | Path, what: str) -> dict[str, Any]:
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise SpecError(f"{what} file not found: {path}")
    if file_path.stat().st_size > MAX_SPEC_BYTES:
        raise SpecError(f"{what} file is larger than {MAX_SPEC_BYTES // (1024 * 1024)} MB; refusing to load it.")
    text = file_path.read_text(encoding="utf-8").strip()
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SpecError(f"{what} file is not valid JSON: {exc}") from exc
        except RecursionError as exc:
            raise SpecError(f"{what} file JSON is nested too deeply; refusing to load it.") from exc
    else:
        try:
            import yaml  # type: ignore[import-not-found]
        except ImportError as exc:
            raise SpecError(f"{what} file looks like YAML and PyYAML is not installed. Use JSON or install 'specleash[yaml]'.") from exc
        try:
            parsed = yaml.safe_load(text)
        except Exception as exc:  # yaml.YAMLError and friends
            raise SpecError(f"{what} file is not valid YAML: {exc}") from exc
    _check_structure(parsed, f"{what} file")
    if not isinstance(parsed, dict):
        raise SpecError(f"{what} file must contain an object.")
    return parsed


def load_policy(path: str | Path) -> dict[str, Any]:
    policy = load_json_or_yaml(path, "Policy")
    unknown = sorted(set(policy) - POLICY_KEYS)
    if unknown:
        raise SpecError(f"Unknown policy key(s): {', '.join(unknown)}. Valid keys: {', '.join(sorted(POLICY_KEYS))}")
    tiers = policy.get("allowed_enabled_tiers")
    if tiers is not None:
        if not isinstance(tiers, list) or any(tier not in TIERS for tier in tiers):
            raise SpecError(f"allowed_enabled_tiers must be a list drawn from: {', '.join(TIERS)}")
    return policy


def _host_allowed(hostname: str, patterns: list[str]) -> bool:
    hostname = hostname.lower()
    for pattern in patterns:
        pattern = str(pattern).lower()
        if pattern.startswith("*."):
            suffix = pattern[1:]
            if hostname.endswith(suffix) and hostname != suffix.lstrip("."):
                return True
        elif hostname == pattern:
            return True
    return False


def evaluate_policy(
    tools: list[dict[str, Any]],
    enabled_names: list[str],
    base_url: str,
    auth: dict[str, Any],
    policy: dict[str, Any],
) -> list[str]:
    """Return policy violations. Empty list means the policy passes."""
    violations: list[str] = []
    tool_by_name = {tool["name"]: tool for tool in tools}
    enabled_tools = [tool_by_name[name] for name in enabled_names if name in tool_by_name]

    max_enabled = policy.get("max_enabled_tools")
    if isinstance(max_enabled, int) and len(enabled_tools) > max_enabled:
        violations.append(f"{len(enabled_tools)} tools enabled, policy allows at most {max_enabled}.")

    allowed_tiers = policy.get("allowed_enabled_tiers")
    if isinstance(allowed_tiers, list):
        for tool in enabled_tools:
            if tool["tier"] not in allowed_tiers:
                violations.append(
                    f"Tool '{tool['name']}' is tier '{tool['tier']}', policy allows enabling only: "
                    f"{', '.join(allowed_tiers)}."
                )

    parsed = urllib.parse.urlparse(base_url or "")
    if policy.get("require_https") and parsed.scheme != "https" and not _is_local_host(parsed.hostname):
        violations.append(f"Base URL '{base_url}' is not https; policy requires https.")
    allowed_hosts = policy.get("allowed_base_hosts")
    if isinstance(allowed_hosts, list) and allowed_hosts:
        if not parsed.hostname or not _host_allowed(parsed.hostname, allowed_hosts):
            violations.append(
                f"Base URL host '{parsed.hostname}' is not in policy allowed_base_hosts: "
                f"{', '.join(map(str, allowed_hosts))}."
            )
    if policy.get("require_auth") and auth.get("type", "none") == "none":
        violations.append("Policy requires authentication but the spec declares no usable auth scheme.")

    banned_tags = {str(tag).lower() for tag in policy.get("banned_tags", [])}
    if banned_tags:
        for tool in enabled_tools:
            hits = banned_tags & {tag.lower() for tag in tool.get("tags", [])}
            if hits:
                violations.append(f"Tool '{tool['name']}' carries banned tag(s): {', '.join(sorted(hits))}.")
    for pattern in policy.get("banned_tool_patterns", []):
        try:
            regex = re.compile(str(pattern))
        except re.error as exc:
            violations.append(f"Invalid banned_tool_patterns entry '{pattern}': {exc}")
            continue
        for tool in enabled_tools:
            if regex.search(tool["name"]):
                violations.append(f"Tool '{tool['name']}' matches banned pattern '{pattern}'.")
    return violations


def validate_approval(approval: dict[str, Any] | None, required_tools: list[str]) -> list[str]:
    """An approval names a human, the tools covered, and an expiry."""
    if approval is None:
        return ["no approval file supplied (use --approval approval.json)"]
    problems: list[str] = []
    if not str(approval.get("approved_by", "")).strip():
        problems.append("approval has no approved_by")
    approved_tools = approval.get("tools")
    if not isinstance(approved_tools, list):
        problems.append("approval tools must be a list of tool names")
        approved_tools = []
    missing = [name for name in required_tools if name not in approved_tools]
    if missing:
        problems.append(f"approval does not cover tool(s): {', '.join(missing)}")
    expires = str(approval.get("expires_at", "")).strip()
    if not expires:
        problems.append("approval has no expires_at; approvals must expire")
    else:
        try:
            expiry = datetime.datetime.fromisoformat(expires.replace("Z", "+00:00"))
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=datetime.timezone.utc)
            if expiry <= datetime.datetime.now(datetime.timezone.utc):
                problems.append(f"approval expired at {expires}")
        except ValueError:
            problems.append(f"approval expires_at is not an ISO date/time: {expires}")
    return problems


def audit_to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """SARIF 2.1.0 output so CI and GitHub code scanning can ingest audits."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def add_result(rule_id: str, level: str, message: str) -> None:
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": rule_id.replace("_", " ")},
                "fullDescription": {"text": f"SpecLeash audit finding: {rule_id.replace('_', ' ')}"},
                "defaultConfiguration": {"level": level},
            }
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": report.get("source") or "openapi-spec"},
                }
            }],
        })

    for violation in report.get("policy_violations", []):
        add_result("policy_violation", "error", violation)
    for warning in report.get("warnings", []):
        level = "error" if warning["code"] in {"injection_like_description", "tool_budget_exceeded"} else "warning"
        add_result(warning["code"], level, warning["detail"])

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "SpecLeash",
                "version": __version__,
                "informationUri": "https://github.com/muditgauniyaal/specleash",
                "rules": sorted(rules.values(), key=lambda rule: rule["id"]),
            }},
            "results": results,
            "properties": {
                "title": report.get("title"),
                "total_tools": report.get("total_tools"),
                "enabled_by_default": report.get("enabled_by_default"),
                "readiness": report.get("readiness"),
            },
        }],
    }


def diff_against_generated(
    directory: str | Path,
    spec: dict[str, Any],
    include_tags: list[str] | None = None,
    exclude_tags: list[str] | None = None,
) -> dict[str, Any]:
    """Compare a new spec against a previously generated server.

    Fails (ok=False) when a tool's risk tier escalates or a new admin,
    payment or destructive tool appears. This is the CI gate that stops a
    spec update from quietly widening what an agent can do.
    """
    folder = Path(directory).expanduser()
    manifest_path = folder / "tools.manifest.json"
    if not manifest_path.is_file():
        raise SpecError(f"No tools.manifest.json in {folder}")
    old_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    old_tools = {tool["name"]: tool for tool in old_manifest.get("tools", [])}
    new_tools_list, _warnings = extract_any_tools(spec, include_tags, exclude_tags)
    new_tools = {tool["name"]: tool for tool in new_tools_list}

    added = sorted(set(new_tools) - set(old_tools))
    removed = sorted(set(old_tools) - set(new_tools))
    tier_changed = []
    description_changed = []
    for name in sorted(set(old_tools) & set(new_tools)):
        old, new = old_tools[name], new_tools[name]
        if old.get("tier") != new.get("tier"):
            tier_changed.append({
                "name": name,
                "from": old.get("tier"),
                "to": new.get("tier"),
                "escalation": RISK_RANK.get(new.get("tier"), 0) > RISK_RANK.get(old.get("tier"), 0),
            })
        if old.get("description") != new.get("description"):
            description_changed.append(name)
    new_high_risk = [name for name in added if new_tools[name]["tier"] in {"admin", "payment", "destructive"}]
    escalations = [change for change in tier_changed if change["escalation"]]
    return {
        "ok": not escalations and not new_high_risk,
        "added": added,
        "removed": removed,
        "tier_changed": tier_changed,
        "description_changed": description_changed,
        "new_high_risk": new_high_risk,
        "escalations": escalations,
    }


def replay_audit_log(log_path: str | Path, directory: str | Path) -> dict[str, Any]:
    """Check recorded tool calls still work against a generated server.

    Audit logs deliberately contain no arguments, so replay is a dry-run
    compatibility check: every recorded tool must still exist, still be
    enabled, and not have escalated tier since it was recorded.
    """
    manifest = json.loads((Path(directory) / "tools.manifest.json").read_text(encoding="utf-8"))
    config = json.loads((Path(directory) / "specleash.config.json").read_text(encoding="utf-8"))
    tools = {tool["name"]: tool for tool in manifest.get("tools", [])}
    enabled = set(config.get("enabled_tools", []))
    problems: list[str] = []
    checked = 0
    seen: set[str] = set()
    for line in Path(log_path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        name = record.get("tool")
        if not name or name in seen:
            continue
        seen.add(name)
        checked += 1
        tool = tools.get(name)
        if tool is None:
            problems.append(f"{name}: recorded in audit log but missing from the new server")
            continue
        if name not in enabled:
            problems.append(f"{name}: recorded in audit log but disabled in the new server")
        recorded_tier = record.get("tier")
        if recorded_tier and RISK_RANK.get(tool["tier"], 0) > RISK_RANK.get(recorded_tier, 0):
            problems.append(f"{name}: tier escalated {recorded_tier} -> {tool['tier']} since recording")
    return {"checked_tools": checked, "problems": problems, "ok": not problems}


def verify_audit_log(path: str | Path) -> dict[str, Any]:
    """Verify the hash chain in a SpecLeash audit log."""
    log_path = Path(path).expanduser()
    if not log_path.is_file():
        raise SpecError(f"Audit log not found: {path}")
    problems: list[str] = []
    previous_hash = "0" * 64
    count = 0
    for line_number, line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        count += 1
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            problems.append(f"line {line_number}: not valid JSON")
            continue
        recorded_hash = record.pop("hash", None)
        if record.get("prev_hash") != previous_hash:
            problems.append(f"line {line_number}: prev_hash does not match the previous entry; log was edited or truncated")
        expected = sha256_of(record)
        if recorded_hash != expected:
            problems.append(f"line {line_number}: hash mismatch; entry was modified after it was written")
        previous_hash = recorded_hash or expected
    return {"ok": not problems, "problems": problems, "entries": count, "path": str(log_path)}
