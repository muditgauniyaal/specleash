# Contributing

SpecLeash is small on purpose. The scope is: audit an OpenAPI spec, classify
its operations by risk, generate a local read-only-by-default MCP server.
Features that move credentials or execution onto a hosted service are out of
scope, permanently.

## Ground rules

- **Safe defaults are the product.** A change that enables more tools by
  default needs a strong argument and tests.
- **Classification changes need a test case** in `tests/test_specleash.py`
  showing the endpoint shape and the expected tier.
- **The generated server stays dependency-free.** `specleash/runtime.py` is
  copied into every generated folder and must run on the Python 3.10+
  standard library alone, with no imports from the `specleash` package.
- **No real credentials, client names or private specs** in issues, tests or
  examples. Fictional APIs only.
- Run the tests before opening a pull request:

```bash
python3 -m unittest discover -s tests -v
```

## Good first contributions

- A classification miss: an endpoint shape that should not be a default read.
- A spec quirk from a real API (redacted) that breaks extraction.
- Documentation fixes where the README promises more than the code does.
