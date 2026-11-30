"""Offline async cost closure. Completion is distinct from requested-cost success."""
import base64
from collections import Counter
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from zoneinfo import ZoneInfo

from cryptography.fernet import InvalidToken

from .costs import COST_OPERATIONS, overlaps
from .errors import ConnectorError
from .reports import page, query
from .security import json_value
from .security import operation_id as uuid_value
from .state import digest, now


def require(value, code):
    if not value:
        raise ConnectorError(code)


def stamp(value, timezone="UTC"):
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.replace(tzinfo=ZoneInfo(timezone)).astimezone(UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    except (TypeError, ValueError, KeyError):
        raise ConnectorError("cost_evidence_time_invalid") from None


def observation(api, session, request_id, *, path=None, query_hash=None):
    request_id = uuid_value(request_id)
    matches = [(i, r) for i, r in enumerate(session.data["requests"]) if r["id"] == request_id]
    require(len(matches) == 1, "cost_observation_not_found")
    index, record = matches[0]
    require(record.get("state") == "received" and 200 <= record.get("http_status", 0) < 300
            and record.get("freshness_accepted"), "cost_observation_not_accepted")
    try:
        envelope = json_value(api.client.state.cipher().decrypt(
            (api.client.state.root / "observations" / (request_id + ".fernet")).read_bytes()))
        require(envelope["request_id"] == request_id and envelope["path"] == record["path"]
                and envelope["query_hash"] == record["query_hash"], "cost_observation_binding_invalid")
        if path is not None:
            require(record["path"] == path, "cost_observation_path_mismatch")
        if query_hash is not None:
            require(record["query_hash"] == query_hash, "cost_observation_scope_mismatch")
        data = json_value(base64.b64decode(envelope["body"], validate=True))
    except (OSError, ValueError, KeyError, InvalidToken):
        raise ConnectorError("cost_observation_invalid") from None
    return index, record, envelope, data


def receipt(api, session, op, intent):
    matches = [r for r in session.data["requests"] if r.get("command_id") == op["id"]]
    require(len(matches) == 1, "cost_command_receipt_not_unique")
    index, record, envelope, data = observation(api, session, matches[0]["id"],
        path=op["operation_id"], query_hash=digest(intent["request"]))
    require(envelope.get("command_id") == op["id"] and envelope.get("grant_id") == op.get("grant_id")
            and envelope.get("method") == record.get("method")
            and record.get("method") == api.catalog.policy[op["operation_id"]]["method"],
            "cost_receipt_binding_invalid")
    grant = session.data["grants"].get(op.get("grant_id"), {})
    require(grant.get("binding") == api.client.state.binding
            and grant.get("commands", {}).get(op["id"]) == op["fingerprint"], "cost_receipt_authority_invalid")
    if isinstance(data, dict):
        require(not any(data.get(k) for k in ("failed", "errors", "rejected", "partial")),
                "cost_partial_acknowledgement_unresolved")
    return index, record, data


def monitor_jobs(api, session, op, targets, evidence, ack_index):
    monitor_request = evidence.get("monitor_request")
    require(isinstance(monitor_request, dict), "cost_monitor_request_required")
    declared = api._request("get_v1_monitor_get_background_tasks", **monitor_request)
    index, record, _, data = observation(api, session, evidence["monitor_request_id"],
                                         path="get_v1_monitor_get_background_tasks", query_hash=digest(declared.original))
    require(index > ack_index and isinstance(data, list), "cost_monitor_not_after_submission")
    job_ids = evidence.get("job_ids")
    require(isinstance(job_ids, list) and job_ids and len(set(job_ids)) == len(job_ids), "cost_job_ids_required")
    for identity in job_ids:
        uuid_value(identity)
    sent_at = stamp(op["sent_at"]).replace(microsecond=0)
    monitor_at = stamp(record["started_at"])
    zone = evidence.get("monitor_timezone")
    require(isinstance(zone, str) and zone and dict(declared.params).get("timezone") == zone,
            "monitor_timezone_required")
    monitor_scope = dict(declared.params)
    require(not monitor_scope.get("statuses[]") and monitor_scope.get("datePreset") == "custom_time",
            "cost_monitor_must_include_all_statuses")
    require(stamp(monitor_scope.get("dateFrom"), zone) <= sent_at and
            stamp(monitor_scope.get("dateTo"), zone) >= monitor_at.replace(microsecond=0),
            "cost_monitor_window_incomplete")
    campaigns = {t["campaign_id"] for t in targets}
    next_send = {}
    for candidate in session.data["operations"].values():
        if candidate.get("id") == op["id"] or candidate.get("operation_id") not in COST_OPERATIONS or not candidate.get("sent_at"):
            continue
        later = stamp(candidate["sent_at"])
        if later <= stamp(op["sent_at"]):
            continue
        other_targets = api.cost_targets(session, candidate)
        for target in other_targets or []:
            if target["campaign_id"] in campaigns:
                next_send[target["campaign_id"]] = min(next_send.get(target["campaign_id"], later), later)
    eligible = []
    for job in data:
        if not isinstance(job, dict) or job.get("type") != "update_cost":
            continue
        subjects = {str(x) for x in job.get("subjectIds", [])}
        if not subjects or not subjects <= campaigns:
            continue
        started = stamp(job.get("startedAt"), zone)
        if started < sent_at or started > monitor_at:
            continue
        if any(c in next_send and started >= next_send[c].replace(microsecond=0) for c in subjects):
            continue
        eligible.append(job)
    require({j["id"] for j in eligible} == set(job_ids), "cost_job_binding_ambiguous")
    require(all(j.get("status") == "finished" and not j.get("errorMessage") for j in eligible),
            "cost_job_not_finished")
    counts = Counter(str(c) for j in eligible for c in j["subjectIds"])
    needed = Counter(t["campaign_id"] for t in targets)
    require(counts == needed, "cost_jobs_do_not_cover_all_targets")
    return index, {"request_id": record["id"], "job_ids": job_ids,
                   "binding": "unique campaign/type/start interval bounded by original and next sealed sends",
                   "observed_at": record["started_at"]}


def report_result(api, session, item, target, task, monitor_index):
    parameters = item.get("parameters")
    require(isinstance(parameters, list) and all(isinstance(x, (list, tuple)) and len(x) == 2 for x in parameters),
            "cost_report_parameters_required")
    scope = dict(parameters)
    keys = [k for k, _ in parameters]
    allowed = {"datePreset", "dateFrom", "dateTo", "timezone", "sortColumn", "sortType", "limit", "offset",
               "status", "ids[]", "groupings[]"}
    require(set(keys) <= allowed and all(keys.count(k) == 1 for k in keys if k not in {"ids[]", "groupings[]"}),
            "cost_report_scope_unsupported")
    require(scope.get("datePreset") == "custom_time" and scope.get("timezone") == target["timezone"]
            and isinstance(scope.get("dateFrom"), str) and isinstance(scope.get("dateTo"), str)
            and scope["dateFrom"] <= target["date_from"] and scope["dateTo"] >= target["date_to"],
            "cost_report_period_mismatch")
    period_exact = scope["dateFrom"] == target["date_from"] and scope["dateTo"] == target["date_to"]
    path = "/stats/campaign" if item.get("kind") == "stats" else "/report/campaign" if item.get("kind") == "report" else None
    require(path is not None, "cost_report_kind_unsupported")
    index, record, _, data = observation(api, session, item["request_id"], path=path, query_hash=digest(parameters))
    require(index > monitor_index, "cost_report_not_after_finished_monitor")
    try:
        normalized = dict(query(scope["dateFrom"], scope["dateTo"], scope["timezone"],
                                limit=int(scope["limit"]), offset=int(scope["offset"]),
                                sort_column=scope["sortColumn"], sort_type=scope["sortType"]))
        require(all(scope.get(k) == v for k, v in normalized.items()), "cost_report_parameters_not_canonical")
        parsed = page(data, item["kind"], limit=int(scope["limit"]), offset=int(scope["offset"]))
    except (ValueError, KeyError):
        raise ConnectorError("cost_report_paging_required") from None
    require(parsed["offset"] == 0 and not parsed["has_more"], "cost_report_incomplete")
    if item["kind"] == "stats":
        selected = [row for row in parsed["rows"] if str(row.get("id")) == target["campaign_id"]]
        # A whole-campaign amount may verify the aggregate, not a token-filter subset.
        selector_verified = not task.get("tokenFilters") and not task.get("tokenId") and not task.get("uniqueness")
    else:
        ids = [str(v) for k, v in parameters if k == "ids[]"]
        groups = [str(v) for k, v in parameters if k == "groupings[]"]
        require(ids == [target["campaign_id"]] and len(groups) == 1, "cost_report_campaign_or_grouping_mismatch")
        filters = task.get("tokenFilters") or []
        require(len(filters) == 1 and not task.get("uniqueness"), "cost_filtered_verification_unsupported")
        token = filters[0]
        require(groups == ["token" + str(token["tokenId"])], "cost_report_token_mismatch")
        selected = [r for r in parsed["rows"] if r.get("name") == token["tokenValue"] and str(r.get("level")) == "1"]
        selector_verified = True
    require(len(selected) == 1, "cost_report_target_row_not_unique")
    try:
        actual, requested = Decimal(str(selected[0]["cost"])), Decimal(str(task["cost"]))
        require(actual.is_finite() and requested.is_finite(), "cost_report_amount_invalid")
    except (KeyError, InvalidOperation, ValueError):
        raise ConnectorError("cost_report_amount_invalid") from None
    return {"campaign_id": target["campaign_id"], "request_id": record["id"],
            "requested": str(requested), "actual": str(actual), "currency": task.get("currency"),
            "selector_verified": selector_verified, "period_exact": period_exact, "model": task.get("model"),
            "scope": {k: scope[k] for k in ("dateFrom", "dateTo", "timezone")},
            "matches_requested": task.get("model") == "COSTS" and selector_verified and period_exact and actual == requested,
            "currency_semantics": "original requested currency; report does not independently disclose currency",
            "observed_at": record["started_at"]}


def reconcile_cost(api, session, command_id, evidence, *, apply=False):
    require(type(apply) is bool, "cost_completion_apply_must_be_boolean")
    require(isinstance(evidence, dict), "cost_completion_evidence_required")
    op, intent = api._load(session, command_id)
    require(op["operation_id"] in COST_OPERATIONS and op["state"] not in {"prepared", "cancelled", "rejected"},
            "cost_command_not_submitted")
    require(evidence.get("command_id") == op["id"] and evidence.get("fingerprint") == op["fingerprint"],
            "cost_completion_intent_mismatch")
    require(isinstance(evidence.get("authorization_ref"), str) and evidence["authorization_ref"].strip(),
            "cost_completion_authority_required")
    mode = evidence.get("outcome")
    require(mode in {"finished", "superseded"}, "cost_completion_outcome_invalid")
    evidence_pin = digest(evidence)
    if op.get("cost_completion"):
        require(op["cost_completion"]["evidence_fingerprint"] == evidence_pin, "cost_completion_evidence_conflict")
        return api._view(op, intent) | {"dry_run": not apply, "state_changed": False}
    ack_index, _, _ = receipt(api, session, op, intent)
    targets = api.cost_targets(session, op)
    require(targets and all("date_from" in t for t in targets), "cost_completion_explicit_scope_required")
    monitor_index, monitor = monitor_jobs(api, session, op, targets, evidence, ack_index)
    request = api._request(op["operation_id"], **intent["request"])
    tasks = request.body["tasks"] if "tasks" in (request.body or {}) else [
        dict(request.params) if request.method == "GET" else request.body]
    items = evidence.get("reports")
    require(isinstance(items, list) and len(items) == len(targets), "cost_report_per_target_required")
    require([x.get("target_index") for x in items] == list(range(len(targets))), "cost_report_target_order_invalid")
    reports = [report_result(api, session, item, target, task, monitor_index)
               for item, target, task in zip(items, targets, tasks)]
    superseding = None
    if mode == "superseded":
        successor_id = uuid_value(evidence.get("superseded_by"))
        successor = session.data["operations"].get(successor_id, {})
        require(successor_id != op["id"] and successor.get("state") in {"finished", "succeeded"}
                and successor.get("completion_verified") and stamp(successor["sent_at"]) > stamp(op["sent_at"]),
                "cost_successor_not_completed")
        next_targets = api.cost_targets(session, successor)
        require(all(any(overlaps(t, n) for n in next_targets or []) for t in targets), "cost_successor_scope_mismatch")
        superseding = {"command_id": successor_id, "fingerprint": successor["fingerprint"],
                       "coverage": "later completed correction overlaps original; full supersession not asserted"}
    completion = {"evidence_fingerprint": evidence_pin, "evidence": evidence,
                  "monitor": monitor, "reports": reports, "superseding": superseding,
                  "job_finished": True, "cost_matches_requested": all(r["matches_requested"] for r in reports),
                  "provider_requests": 0, "recorded_at": now().isoformat(),
                  "business_verification": "not asserted; completion and scoped report comparison only"}
    updated = op | {"state": mode, "completion_verified": True, "cost_targets": targets, "cost_completion": completion}
    if apply:
        session.data["operations"][op["id"]] = updated
        session.save()
    return api._view(updated, intent) | {"dry_run": not apply, "state_changed": apply}
