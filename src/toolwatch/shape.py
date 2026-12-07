"""Response-shape fingerprints and a small JSON Schema subset.

Supported schema keywords: type, properties, required, items, additionalProperties, enum.
This is not a full JSON Schema implementation.
"""


def fingerprint(data):
    if isinstance(data, dict):
        return {
            "type": "object",
            "keys": sorted(data),
            "properties": {key: fingerprint(data[key]) for key in sorted(data)},
        }
    if isinstance(data, list):
        return {"type": "array", "items": fingerprint(data[0]) if data else {"type": "empty"}}
    if isinstance(data, bool):
        return {"type": "boolean"}
    if isinstance(data, int):
        return {"type": "integer"}
    if isinstance(data, float):
        return {"type": "number"}
    if isinstance(data, str):
        return {"type": "string"}
    if data is None:
        return {"type": "null"}
    return {"type": "unknown"}


def diff_shape(expected, actual, path="$"):
    details = []
    if not isinstance(expected, dict) or not isinstance(actual, dict):
        return [f"{path}: shape is not an object fingerprint"]
    if expected.get("type") != actual.get("type"):
        return [f"{path}: type {actual.get('type')} != {expected.get('type')}"]
    if expected.get("type") == "non-json":
        if expected.get("media_type") != actual.get("media_type"):
            return [f"{path}: media type {actual.get('media_type')} != {expected.get('media_type')}"]
        return []
    if expected.get("type") == "object":
        expected_keys = set(expected.get("keys", []))
        actual_keys = set(actual.get("keys", []))
        for key in sorted(expected_keys - actual_keys):
            details.append(f"{path}: missing key {key}")
        for key in sorted(actual_keys - expected_keys):
            details.append(f"{path}: unexpected key {key}")
        properties = expected.get("properties") or {}
        actual_properties = actual.get("properties") or {}
        for key in sorted(expected_keys & actual_keys):
            if key in properties:
                details.extend(diff_shape(properties[key], actual_properties.get(key, {}), f"{path}.{key}"))
    if expected.get("type") == "array" and expected.get("items") and actual.get("items"):
        details.extend(diff_shape(expected["items"], actual["items"], path + "[]"))
    return details


def validate_schema(data, schema, path="$"):
    if not isinstance(schema, dict):
        return [f"{path}: schema must be an object"]
    errors = []
    expected = schema.get("type")
    if expected and not _type_ok(data, expected):
        return [f"{path}: expected {expected}"]
    if expected == "object" or "properties" in schema or "required" in schema:
        if not isinstance(data, dict):
            return [f"{path}: expected object"]
        properties = schema.get("properties") or {}
        for key in schema.get("required") or []:
            if key not in data:
                errors.append(f"{path}: missing required {key}")
        for key, sub in properties.items():
            if key in data:
                errors.extend(validate_schema(data[key], sub, f"{path}.{key}"))
        if schema.get("additionalProperties") is False:
            for key in sorted(set(data) - set(properties)):
                errors.append(f"{path}: unexpected property {key}")
    if expected == "array" or "items" in schema:
        if not isinstance(data, list):
            return errors + [f"{path}: expected array"]
        if "items" in schema:
            for index, item in enumerate(data):
                errors.extend(validate_schema(item, schema["items"], f"{path}[{index}]"))
    if "enum" in schema and data not in schema["enum"]:
        errors.append(f"{path}: value not in enum")
    return errors


def _type_ok(data, expected):
    if expected == "object":
        return isinstance(data, dict)
    if expected == "array":
        return isinstance(data, list)
    if expected == "string":
        return isinstance(data, str)
    if expected == "integer":
        return isinstance(data, int) and not isinstance(data, bool)
    if expected == "number":
        return isinstance(data, (int, float)) and not isinstance(data, bool)
    if expected == "boolean":
        return isinstance(data, bool)
    if expected == "null":
        return data is None
    return False
