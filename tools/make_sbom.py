"""Generate sbom.cdx.json: a CycloneDX SBOM for SpecLeash itself.

SpecLeash generates an AI-BOM for every server it produces; this is the
same dogfood for the tool. Runtime dependencies: none, standard library
only. The optional PyYAML extra is listed as optional. Output is
deterministic (no timestamp) so diffs mean something.

Usage: python3 tools/make_sbom.py
"""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from specleash import __version__  # noqa: E402


def main() -> int:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'https://github.com/muditgauniyaal/specleash')}",
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "SpecLeash", "name": "make_sbom.py", "version": __version__}],
            "component": {
                "type": "application",
                "name": "specleash",
                "version": __version__,
                "description": "Turn an OpenAPI spec into a local MCP server, safe by default.",
                "licenses": [{"license": {"id": "MIT"}}],
                "externalReferences": [
                    {"type": "vcs", "url": "https://github.com/muditgauniyaal/specleash"},
                ],
                "properties": [
                    {"name": "specleash:runtime_dependencies", "value": "none, Python 3.10+ standard library only"},
                    {"name": "specleash:generated_server_dependencies", "value": "none, standard library only"},
                ],
            },
        },
        "components": [
            {
                "type": "library",
                "name": "PyYAML",
                "scope": "optional",
                "description": "Only needed to read YAML specs: pip install 'specleash[yaml]'. JSON specs need nothing.",
                "licenses": [{"license": {"id": "MIT"}}],
                "purl": "pkg:pypi/pyyaml",
            },
        ],
        "dependencies": [
            {"ref": "specleash", "dependsOn": []},
        ],
    }
    out = ROOT / "sbom.cdx.json"
    out.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out.relative_to(ROOT)} for specleash {__version__}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
