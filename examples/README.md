# Examples

`messy-api.json` is a fictional spec with the problems real specs have: a
delete hiding behind GET, a payment endpoint, an admin grant, an export, a
description that tries to instruct the model, duplicate operationIds, a
deprecated endpoint, a cookie parameter, a credential passed as a parameter
and a multipart upload.

```bash
python3 -m specleash audit examples/messy-api.json
python3 -m specleash generate examples/messy-api.json --out /tmp/messy-mcp
python3 -m specleash verify /tmp/messy-mcp
```

Only the plain reads come out enabled. Everything else is generated,
classified, and off until you turn it on deliberately.
