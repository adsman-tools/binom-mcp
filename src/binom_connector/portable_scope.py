"""Bound declared reads to task targets. Check campaign selectors on approved writes."""

import re

from .costs import request_targets
from .errors import ConnectorError
from .scoped_catalog import IDENTITY, REPORT_GET, REPORT_POST
from .state import digest

CAMPAIGN_ID = re.compile(r"[1-9][0-9]{0,19}\Z")
REPORTS = {REPORT_GET, REPORT_POST}


def campaign_ids(values):
    if (not isinstance(values, list) or not 1 <= len(values) <= 100
            or any(type(v) not in {int, str} or not CAMPAIGN_ID.fullmatch(str(v)) for v in values)
            or len({str(v) for v in values}) != len(values)):
        raise ConnectorError("grant_campaign_scope_required")
    return {str(v) for v in values}


def read_permissions(catalog, operations, wide_reads, read_targets):
    allowed = set(operations)
    wide = sorted(set(wide_reads))
    if set(wide) - allowed:
        raise ConnectorError("grant_read_target_not_declared")
    paths = {}
    for key, address in read_targets:
        if key not in allowed:
            raise ConnectorError("grant_read_target_not_declared")
        declaration = catalog.operations[key]["path"].removeprefix("/public/api/v1")
        if not re.search(r"\{[A-Za-z0-9_]+\}", declaration) or not isinstance(address, str):
            raise ConnectorError("grant_read_target_invalid")
        pattern = r"[^/?#\\]+".join(re.escape(p) for p in re.split(r"\{[A-Za-z0-9_]+\}", declaration))
        if len(address) > 1000 or not re.fullmatch(pattern, address, re.ASCII) or any(ord(c) < 32 for c in address):
            raise ConnectorError("grant_read_target_invalid")
        paths.setdefault(key, set()).add(digest(address))
    return {"wide_reads": wide, "read_paths": {k: sorted(v) for k, v in paths.items()}}


def request_campaigns(request):
    target_rows = request_targets(request)
    if target_rows is not None:
        return {row["campaign_id"] for row in target_rows}
    key, wire = request.operation_id, request.original
    path, query, body = wire["path_parameters"], wire["query"], request.body
    body = body if isinstance(body, dict) else {}
    if key in REPORTS:
        fields = query if key == REPORT_GET else body
        values = fields.get("ids[]" if key == REPORT_GET else "ids")
        return campaign_ids(values) if path.get("page") == "campaign" and values else set()
    # Campaign endpoints use a generic id in the URL. Other families' ids
    # identify different objects and must not acquire campaign authority.
    ids = []
    for section in (path, query, body):
        for name in ("campaignId", "campaignIds", "campaignIds[]"):
            if section.get(name) is not None:
                value = section[name]
                ids.extend(value if isinstance(value, list) else [value])
        if request.path.startswith("/campaign/"):
            for name in ("ids", "ids[]"):
                if section.get(name) is not None:
                    value = section[name]
                    ids.extend(value if isinstance(value, list) else [value])
    if request.path.startswith(("/campaign/", "/report/mark/campaign/")) and "id" in path:
        ids.append(path["id"])
    if path.get("subject") in {"campaign", "campaigns"} and "id" in path:
        ids.append(path["id"])
    return campaign_ids(ids) if ids else set()


def authorize_read(request, grant):
    key = request.operation_id
    if key == IDENTITY:
        return
    targets = request_campaigns(request)
    allowed = set(grant["campaign_ids"])
    if targets and allowed:
        if not targets <= allowed:
            raise ConnectorError("grant_target_denied")
        return
    if (key in REPORTS and allowed) or key not in grant.get("wide_reads", ()) and (
            digest(request.path) not in grant.get("read_paths", {}).get(key, ())):
        raise ConnectorError("grant_read_target_required")


def authorize_write_targets(request, grant):
    targets = request_campaigns(request)
    allowed = set(grant["campaign_ids"])
    if targets and not targets <= allowed:
        raise ConnectorError("grant_target_denied")
    if allowed and not targets and request.path.startswith(("/campaign/", "/clicks/campaign")):
        raise ConnectorError("grant_campaign_scope_required")
