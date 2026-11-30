"""Exact report marks with independent scoped report verification."""

from ._deployment import PRESERVED_MARK_STATE
from .api import ApiService
from .errors import ConnectorError
from .security import identifier, json_value

REPORT = "post_v1_report_post"
WRITE = "post_v1_report_mark_set"


def require(condition, code):
    if not condition:
        raise ConnectorError(code)


def scope(value):
    require(
        isinstance(value, dict)
        and not set(value) - {"campaign_id", "token", "token_value", "timezone", "page_size", "max_pages"},
        "mark_scope_invalid",
    )
    result = dict(value)
    result["campaign_id"] = identifier(result.get("campaign_id"))
    require(
        result["campaign_id"].isascii()
        and result["campaign_id"].isdigit()
        and str(int(result["campaign_id"])) == result["campaign_id"]
        and int(result["campaign_id"]) > 0,
        "mark_campaign_id_invalid",
    )
    require(type(result.get("token")) is int and 1 <= result["token"] <= 30, "mark_token_invalid")
    raw = result.get("token_value")
    require(isinstance(raw, str) and 1 <= len(raw) <= 128 and raw.isprintable(), "mark_token_value_invalid")
    result["token_value"] = raw
    require(isinstance(result.get("timezone"), str) and result["timezone"], "mark_timezone_required")
    require(
        type(result.get("page_size")) is int and 1 <= result["page_size"] <= 10000, "mark_page_size_invalid"
    )
    require(type(result.get("max_pages")) is int and result["max_pages"] > 0, "mark_page_limit_invalid")
    return result


def observe(value, read):
    value = scope(value)
    seen, count, matches, receipts = set(), None, [], []
    offset = 0
    for _ in range(value["max_pages"]):
        body = {
            "ids": [int(value["campaign_id"])],
            "groupings": ["token_" + str(value["token"])],
            "datePreset": "all_time",
            "timezone": value["timezone"],
            "sortColumn": "name",
            "sortType": "asc",
            "limit": value["page_size"],
            "offset": offset,
            "nameFilter": value["token_value"],
        }
        payload, receipt = read(REPORT, path_parameters={"page": "campaign"}, body=body)
        receipts.append(receipt)
        require(
            isinstance(payload, dict) and isinstance(payload.get("report"), list), "mark_report_shape_unknown"
        )
        total = payload.get("totals", {}).get("total_count")
        require(type(total) in (int, str) and str(total).isdigit(), "mark_report_coverage_unknown")
        if count is None:
            count = int(total)
        require(count == int(total), "mark_report_pagination_drift")
        rows = payload["report"]
        for row in rows:
            require(isinstance(row, dict) and "name" in row, "mark_report_row_invalid")
            name = str(row["name"])
            require(name not in seen, "mark_report_duplicate_row")
            seen.add(name)
            require(row.get("level", 1) in (1, "1"), "mark_report_wrong_level")
            if name == value["token_value"]:
                matches.append(row.get("mark"))
        offset += len(rows)
        if offset == count:
            break
        require(rows and offset < count, "mark_report_incomplete")
    require(offset == count and len(matches) == 1, "mark_target_missing_ambiguous_or_incomplete")
    require(matches[0] in (None, "", "none", "minus", "close"), "mark_existing_disposition_required")
    return {"mark": matches[0], "scope": value, "readbacks": receipts}


class Marks:
    def __init__(self, client):
        self.client, self.api = client, ApiService(client)

    def read(self, grant_id, target):
        def read(operation, **parameters):
            receipt = self.api.read(grant_id, operation, **parameters)
            data = receipt.get("data")
            if data is None:
                ref = receipt["result_ref"]
                data = json_value(
                    self.api.objects.get(ref["ref"] if isinstance(ref, dict) else ref, kind="result")["body"]
                )
            return data, {k: receipt[k] for k in ("request_id", "result_ref", "fetched_at")}

        return observe(target, read)

    def prepare(self, grant_id, command_id, target, *, _observed=None):
        target = scope(target)
        selected = self.api.for_contract(command_id=command_id)
        with self.client.state.session() as session:
            if command_id in session.data["operations"]:
                command, intent = selected._load(session, command_id)
                require(intent.get("verification", {}).get("scope") == target, "mark_command_scope_conflict")
                return selected._view(command, intent)
        before = self.read(grant_id, target) if _observed is None else _observed
        require(before.get("scope") == target and before.get("readbacks"), "mark_observation_scope_invalid")
        if before["mark"] == "close":
            return {"id": command_id, "state": PRESERVED_MARK_STATE, "business_verified": True, **before}
        if before["mark"] == "minus":
            return {"id": command_id, "state": "unchanged_verified", "business_verified": True, **before}
        plan = {
            "kind": "report_mark",
            "scope": target,
            "before_mark": before["mark"],
            "read_count": target["max_pages"],
        }
        command = self.api.prepare(
            command_id,
            WRITE,
            path_parameters={"id": target["campaign_id"]},
            body={"token": target["token"], "tokenValue": target["token_value"], "mark": "minus"},
            _verification=plan,
        )
        return command | {
            "diff": {"mark": {"before": before["mark"], "after": "minus"}},
            "readbacks": before["readbacks"],
            "scope": target,
        }


def verify(api, session, grant_id, command, intent, *, before):
    if getattr(api, "_mark_batch_window", None) is not None:
        return api._mark_batch_window.verify(session, grant_id, command, intent, before=before)
    plan = intent["verification"]
    if not before and "receipt" not in command:
        return False

    def read(operation, **parameters):
        receipt, _ = api.client.declared(session, grant_id, api._request(operation, **parameters))
        return json_value(receipt["body"]), {"request_id": receipt["request_id"]}

    result = observe(plan["scope"], read)
    valid = result["mark"] == (plan["before_mark"] if before else "minus")
    command["mark_preflight" if before else "verification_result"] = {
        "kind": "exact_report_mark",
        "matches": valid,
        **result,
    }
    if not valid:
        if not before:
            command["state"] = "verification_failed"
            session.save()
        raise ConnectorError("mark_precondition_changed" if before else "mark_verification_failed")
    return not before
