"""Historical cost targets and conservative no-resend guards, not a completion verifier."""
from collections import defaultdict

from .errors import ConnectorError
from .reports import query

COST_OPERATIONS = {"put_v1_campaign_clicks_update_cost", "get_v1_campaign_clicks_get_update_cost",
                   "put_v1_campaigns_clicks_update_cost_batch"}
PENDING_COST_STATES = {"sending", "outcome_unknown", "verification_failed", "unresolved", "accepted_async"}


def target(campaign_id, values):
    identity = str(campaign_id)
    if not identity.isdecimal() or int(identity) <= 0:
        raise ConnectorError("invalid_campaign_scope")
    item = {"campaign_id": str(int(identity)), "timezone": values.get("timezone")}
    if values.get("datePreset") == "custom_time" and all(values.get(k) for k in ("dateFrom", "dateTo", "timezone")):
        dates = dict(query(values["dateFrom"], values["dateTo"], values["timezone"]))
        item.update(date_from=dates["dateFrom"], date_to=dates["dateTo"])
    return item


def overlaps(left, right):
    if left["campaign_id"] != right["campaign_id"]:
        return False
    if (left.get("timezone") != right.get("timezone")
            or not all(left.get(k) and right.get(k) for k in ("date_from", "date_to"))):
        return True  # Relative/unknown windows or different zones cannot prove isolation.
    # DateTo inclusion is not proven. Touching boundaries are conservatively overlapping.
    return left["date_from"] <= right["date_to"] and right["date_from"] <= left["date_to"]


def request_targets(request):
    if request.operation_id not in COST_OPERATIONS:
        return None
    if request.operation_id == "put_v1_campaigns_clicks_update_cost_batch":
        tasks = request.body.get("tasks") if isinstance(request.body, dict) else None
        if not isinstance(tasks, list) or not tasks:
            raise ConnectorError("explicit_recalculation_scope_required")
        required = {"campaignId", "dateFrom", "dateTo", "timezone", "model", "currency", "cost"}
        for row in tasks:
            if (not required <= set(row) or row.get("datePreset") != "custom_time"
                    or not row.get("currency") or not row.get("timezone")
                    or "tokenFilters" in row and ("tokenId" in row or "tokenValue" in row)):
                raise ConnectorError("explicit_recalculation_scope_required")
        items = [target(row["campaignId"], row) for row in tasks]
    else:
        values = dict(request.params) if request.method == "GET" else request.body
        items = [target(request.original["path_parameters"]["id"], values)]
    grouped = defaultdict(list)
    for item in items:
        grouped[item["campaign_id"]].append(item)
    for group in grouped.values():
        if len(group) < 2:
            continue
        if len({item.get("timezone") for item in group}) > 1 or any("date_from" not in item for item in group):
            raise ConnectorError("batch_cost_targets_overlap")
        ordered = sorted(group, key=lambda item: (item["date_from"], item["date_to"]))
        if any(overlaps(a, b) for a, b in zip(ordered, ordered[1:])):
            raise ConnectorError("batch_cost_targets_overlap")
    return items


def guard_pending(session, targets, *, except_id=None, resolve_targets=None):
    if targets is None:
        return
    for operation in session.data["operations"].values():
        if (operation.get("id") == except_id or operation.get("operation_id") not in COST_OPERATIONS
                or operation.get("state") not in PENDING_COST_STATES):
            continue
        previous = resolve_targets(session, operation) if resolve_targets else operation.get("cost_targets")
        if previous is None or any(overlaps(a, b) for a in previous for b in targets):
            raise ConnectorError("historical_cost_requires_reconciliation")


def batch_body(campaign_ids, payload):
    if not isinstance(payload, dict) or set(payload) != {"tasks"} or not isinstance(payload["tasks"], list) or not payload["tasks"]:
        raise ConnectorError("explicit_recalculation_scope_required")
    tasks = []
    required = {"campaignId", "dateFrom", "dateTo", "timezone", "model", "currency", "cost"}
    for row in payload["tasks"]:
        if (not isinstance(row, dict) or not required <= set(row)
                or row.get("datePreset", "custom_time") != "custom_time"
                or "tokenFilters" in row and ("tokenId" in row or "tokenValue" in row)):
            raise ConnectorError("explicit_recalculation_scope_required")
        scope = dict(query(row["dateFrom"], row["dateTo"], row["timezone"]))
        tasks.append(row | {key: scope[key] for key in ("dateFrom", "dateTo", "timezone", "datePreset")})
    actual = {target(row["campaignId"], row)["campaign_id"] for row in tasks}
    if actual != {str(int(key)) for key in campaign_ids}:
        raise ConnectorError("batch_cost_target_scope_mismatch")
    return {"tasks": tasks}
