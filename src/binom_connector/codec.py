"""Exact JSON wire encoding. Decimal strings are interpreted only by a declared numeric schema."""

import json
from decimal import Decimal

from .errors import ConnectorError


def dumps(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ConnectorError("api_number_invalid")
        return str(value)
    if isinstance(value, float):
        raise ConnectorError("api_decimal_string_required")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(dumps(v) for v in value) + "]"
    if isinstance(value, dict) and all(isinstance(k, str) for k in value):
        return "{" + ",".join(dumps(k) + ":" + dumps(v) for k, v in value.items()) + "}"
    raise ConnectorError("api_json_value_invalid")


def json_bytes(value):
    try:
        return dumps(value).encode("utf-8")
    except (UnicodeError, RecursionError):
        raise ConnectorError("api_json_value_invalid") from None
