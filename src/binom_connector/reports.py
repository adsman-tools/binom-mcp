import re
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .errors import ConnectorError
from .security import identifier

MAX_REPORT_ROWS = 10_000
REPORT_TIME_BASES = ("clicked_at", "conversed_at")
MAX_REPORT_LEVELS = 4
REPORT_POST = "post_v1_report_post"
REPORT_FILTER_FIELDS = frozenset({"nameFilter", "markFilter", "simpleFilterId", "simpleFilter"})


def query(date_from, date_to, timezone, *, limit=50, offset=0, sort_column="clicks", sort_type="desc"):
    try:
        a, b = datetime.fromisoformat(date_from), datetime.fromisoformat(date_to)
        if a.tzinfo is not None or b.tzinfo is not None or a.microsecond or b.microsecond:
            raise ValueError()
        if timezone != "UTC":
            ZoneInfo(timezone)
    except (ValueError, TypeError, ZoneInfoNotFoundError):
        raise ConnectorError("invalid_report_scope") from None
    if (b < a or type(limit) is not int or not 1 <= limit <= MAX_REPORT_ROWS or type(offset) is not int or offset < 0
            or not isinstance(sort_column, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", sort_column)
            or sort_type not in {"asc", "desc"}):
        raise ConnectorError("invalid_report_scope")
    return [("datePreset", "custom_time"), ("dateFrom", a.strftime("%Y-%m-%d %H:%M:%S")),
            ("dateTo", b.strftime("%Y-%m-%d %H:%M:%S")),
            ("timezone", timezone), ("sortColumn", sort_column), ("sortType", sort_type),
            ("limit", str(limit)), ("offset", str(offset))]


def page(value, kind, *, limit, offset):
    if kind == "stats":
        if not isinstance(value, list) or not value or not isinstance(value[-1], dict):
            raise ConnectorError("stats_shape_changed")
        rows, totals = value[:-1], value[-1]
        if totals.get("id") != "totals":
            raise ConnectorError("stats_totals_missing")
    else:
        if not isinstance(value, dict) or not isinstance(value.get("totals"), dict):
            raise ConnectorError("report_shape_changed")
        if any(value.get(key) for key in ("partial", "error", "errors")):
            raise ConnectorError("report_partial_page", offset=offset)
        rows, totals = value.get("report"), value["totals"]
    count = totals.get("total_count")
    if isinstance(count, str) and re.fullmatch(r"[0-9]{1,100}", count):
        count = int(count)
    if (not isinstance(rows, list) or type(count) is not int or count < 0 or len(rows) > limit
            or any(not isinstance(r, dict) or r.get("id") == "totals" or "total_count" in r for r in rows)):
        raise ConnectorError("report_count_or_rows_invalid")
    if offset + len(rows) > count or any("costs" in r for r in rows):
        raise ConnectorError("report_contract_changed")
    if len(rows) < limit and offset + len(rows) < count:
        raise ConnectorError("report_partial_page", next_offset=offset + len(rows))
    if kind == "report" and value.get("has_more", False) and offset + len(rows) == count:
        raise ConnectorError("report_partial_page", next_offset=offset + len(rows))
    return {"rows": rows, "totals": totals, "total_count": count, "offset": offset,
            "next_offset": offset + len(rows), "has_more": offset + len(rows) < count,
            "coverage": "single_page", "consistency": "not_snapshot_isolated",
            "attribution": "raw_tracker_rows; parent_child_overlap_not_resolved",
            "date_boundary_semantics": "unverified"}


def report_params(campaign_ids, groupings, *, date_from, date_to, timezone, limit=50, offset=0,
                  sort_column="clicks", sort_type="desc", filters=None, http_method="GET", time_basis=None):
    if http_method not in ("GET", "POST"):
        raise ConnectorError("invalid_report_method")
    if time_basis is not None:
        if time_basis not in REPORT_TIME_BASES:
            raise ConnectorError("invalid_report_time_basis", allowed=REPORT_TIME_BASES)
        if http_method != "POST":
            raise ConnectorError("report_time_basis_requires_post")
    max_levels = MAX_REPORT_LEVELS if http_method == "POST" else 3
    if (not isinstance(campaign_ids, list) or not 1 <= len(campaign_ids) <= 100
            or not isinstance(groupings, list) or not 1 <= len(groupings) <= max_levels
            or any(not isinstance(g, str) or not re.fullmatch(r"[A-Za-z0-9_]{1,80}", g)
                   for g in groupings)):
        raise ConnectorError("invalid_report_scope")
    ids = [identifier(i) for i in campaign_ids]
    if len(set(ids)) != len(ids) or len(set(groupings)) != len(groupings):
        raise ConnectorError("invalid_report_scope")
    filters = {} if filters is None else filters
    if (not isinstance(filters, dict) or not set(filters) <= REPORT_FILTER_FIELDS
            or any(not isinstance(value, str) for value in filters.values())
            or {"simpleFilterId", "simpleFilter"} <= set(filters)):
        raise ConnectorError("invalid_report_filters")
    parameters = query(date_from, date_to, timezone, limit=limit, offset=offset,
                       sort_column=sort_column, sort_type=sort_type) + [
                           ("ids[]", i) for i in ids] + [("groupings[]", g) for g in groupings] + sorted(filters.items())
    if time_basis is not None:
        parameters.append(("timeBasis", time_basis))
    return parameters


def report_scope(parameters):
    fields = dict(parameters)
    return {"date_from": fields["dateFrom"], "date_to": fields["dateTo"], "timezone": fields["timezone"],
            "groupings": [value for key, value in parameters if key == "groupings[]"],
            "time_basis": fields.get("timeBasis", "tracker_default")}


def report_body(parameters):
    """Official reportRequestBody: JSON array names omit the GET [] suffix."""
    body = {}
    for name, value in parameters:
        if name == "ids[]":
            if not value.isdecimal() or int(value) <= 0:
                raise ConnectorError("invalid_report_scope")
            body.setdefault("ids", []).append(int(value))
        elif name == "groupings[]":
            body.setdefault("groupings", []).append(value)
        else:
            body[name] = int(value) if name in {"limit", "offset"} else value
    return body


def declared_report_body(parameters, contract_sha256=None, *, catalog=None):
    from .catalog import ApiCatalog

    catalog = ApiCatalog(contract_sha256) if catalog is None else catalog
    body = report_body(parameters)
    if REPORT_POST not in catalog.operations:
        raise ConnectorError("report_post_contract_unsupported", contract_sha256=catalog.sha256)
    declaration = catalog.resolve(catalog.operations[REPORT_POST]["declaration"].get("requestBody", {}))
    schema = catalog.resolve(declaration["content"]["application/json"]["schema"]).get("properties", {})
    if "timeBasis" in body and body["timeBasis"] not in schema.get("timeBasis", {}).get("enum", ()):
        raise ConnectorError("report_time_basis_contract_unsupported", contract_sha256=catalog.sha256)
    return catalog.build(REPORT_POST, path_parameters={"page": "campaign"}, body=body).body
