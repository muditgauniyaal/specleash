"""Python 3.10 compatibility regression tests.

README promises Python 3.10+, but the dev machine runs newer. The
v0.7.0 CI failure: generated server.py used a backslash inside an
f-string expression, legal only from 3.12 (PEP 701), so every test
that spawned the generated server died on 3.10/3.11 while passing
locally. ast.parse(feature_version=(3, 10)) does NOT catch that on
a 3.12 host, so these tests also scan f-string expression parts for
backslashes with tokenize, which works on any host version.
"""

import ast
import io
import sys
import tempfile
import tokenize
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from specleash.core import generate_server  # noqa: E402
from tests.test_adversarial import base_spec, read_operation  # noqa: E402

REPO = Path(__file__).resolve().parent.parent


def fstring_backslash_violations(source):
    """(line, token) for backslashes inside f-string expression parts.

    Pre-3.12 that is a SyntaxError. Handles both token shapes: 3.12+
    emits FSTRING_START/MIDDLE/END with expression tokens between
    braces; older versions emit the whole f-string as one STRING.
    """
    violations = []
    fstring_depth = 0
    brace_depth = 0
    tokens = tokenize.generate_tokens(io.StringIO(source).readline)
    for tok in tokens:
        tname = tokenize.tok_name.get(tok.type, "")
        if tname == "FSTRING_START":
            fstring_depth += 1
        elif tname == "FSTRING_END":
            fstring_depth -= 1
        elif fstring_depth and tname == "OP" and tok.string == "{":
            brace_depth += 1
        elif fstring_depth and tname == "OP" and tok.string == "}":
            brace_depth -= 1
        elif fstring_depth and brace_depth and "\\" in tok.string:
            violations.append((tok.start[0], tok.string))
        elif tname == "STRING" and tok.string[:1] in "fF":
            depth = 0
            for ch in tok.string:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                elif ch == "\\" and depth:
                    violations.append((tok.start[0], tok.string[:80]))
                    break
    return violations


def assert_py310_clean(testcase, source, label):
    ast.parse(source, filename=label, feature_version=(3, 10))
    testcase.assertEqual(
        fstring_backslash_violations(source), [],
        f"{label}: backslash inside f-string expression breaks Python 3.10/3.11",
    )


class Python310CompatTests(unittest.TestCase):
    def test_scanner_catches_the_original_bug(self):
        bs = chr(92)
        bad = "x = f'{\" a=" + bs + "\"true" + bs + "\"\" if True else \"\"}'\n"
        self.assertTrue(fstring_backslash_violations(bad))

    def test_package_sources_compile_for_310(self):
        for path in sorted((REPO / "specleash").glob("*.py")):
            with self.subTest(path=path.name):
                assert_py310_clean(self, path.read_text(encoding="utf-8"), path.name)

    def test_generated_server_compiles_for_310(self):
        spec = base_spec({"/widgets": {"get": read_operation("listWidgets")}})
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "server"
            generate_server(spec, out, base_url="https://api.example.com/v1")
            source = (out / "server.py").read_text(encoding="utf-8")
        assert_py310_clean(self, source, "generated server.py")


if __name__ == "__main__":
    unittest.main()
