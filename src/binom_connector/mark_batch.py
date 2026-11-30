"""Shared complete report observations and sequential exact mark commands."""

from ._deployment import PRESERVED_MARK_STATE
from .api import guard_unresolved
from .marks import REPORT, Marks, require, scope
from .security import json_value


def observe_targets(targets, read):
    targets = [scope(target) for target in targets]
    first = targets[0]
    common = {key: value for key, value in first.items() if key != "token_value"}
    require(
        all(all(target[key] == value for key, value in common.items()) for target in targets),
        "mark_batch_scope_mismatch",
    )
    require(len({target["token_value"] for target in targets}) == len(targets), "mark_batch_duplicate_target")
    rows, receipts, total = complete_report(first, read)
    result = {}
    for target in targets:
        value = target["token_value"]
        mark = rows.get(value)
        require(mark in (None, "", "none", "minus", "close"), "mark_existing_disposition_required")
        result[value] = {
            "mark": mark,
            "present": value in rows,
            "scope": target,
            "readbacks": receipts,
            "coverage": {"total_count": total, "pages": len(receipts), "date_preset": "all_time"},
        }
    return result


def complete_report(value, read):
    first = scope(value)
    rows, receipts, total = {}, [], None
    for _ in range(first["max_pages"]):
        data, receipt = read(
            REPORT,
            path_parameters={"page": "campaign"},
            body={
                "ids": [int(first["campaign_id"])],
                "groupings": ["token_" + str(first["token"])],
                "datePreset": "all_time",
                "timezone": first["timezone"],
                "sortColumn": "name",
                "sortType": "asc",
                "limit": first["page_size"],
                "offset": len(rows),
            },
        )
        require(isinstance(data, dict) and isinstance(data.get("report"), list), "mark_report_shape_unknown")
        count = data.get("totals", {}).get("total_count")
        require(
            type(count) in {str, int} and str(count).isascii() and str(count).isdigit(),
            "mark_report_coverage_unknown",
        )
        require(total is None or total == int(count), "mark_report_pagination_drift")
        total = int(count)
        page = data["report"]
        require(len(page) <= first["page_size"] and len(rows) + len(page) <= total, "mark_report_incomplete")
        for row in page:
            require(
                isinstance(row, dict) and "name" in row and row.get("level", 1) in (1, "1"),
                "mark_report_row_invalid",
            )
            name = str(row["name"])
            require(name not in rows, "mark_report_duplicate_row")
            rows[name] = row.get("mark")
        receipts.append(receipt)
        if len(rows) == total:
            break
        require(bool(page), "mark_report_incomplete")
    require(len(rows) == total, "mark_report_incomplete")
    return rows, receipts, total


class MarkBatch(Marks):
    def read(self, grant_id, targets):
        if isinstance(targets, dict):
            return super().read(grant_id, targets)

        def read(operation, **parameters):
            receipt = self.api.read(grant_id, operation, **parameters)
            data = json_value(self.api.objects.get(receipt["result_ref"]["ref"], kind="result")["body"])
            return data, {key: receipt[key] for key in ("request_id", "result_ref", "fetched_at")}

        return observe_targets(targets, read)

    def read_all(self, grant_id, report_scope):
        require(
            isinstance(report_scope, dict) and "token_value" not in report_scope, "mark_report_scope_invalid"
        )
        value = scope(report_scope | {"token_value": "__all__"})

        def read(operation, **parameters):
            receipt = self.api.read(grant_id, operation, **parameters)
            data = json_value(self.api.objects.get(receipt["result_ref"]["ref"], kind="result")["body"])
            return data, {key: receipt[key] for key in ("request_id", "result_ref", "fetched_at")}

        rows, receipts, total = complete_report(value, read)
        return {
            "rows": [{"raw": raw, "mark": mark} for raw, mark in rows.items()],
            "scope": report_scope,
            "readbacks": receipts,
            "coverage": {"total_count": total, "pages": len(receipts), "date_preset": "all_time"},
        }

    def execute_group(self, grant_id, entries, *, checkpoint=None):
        require(isinstance(entries, list) and bool(entries), "mark_batch_targets_required")
        commands = [entry["command"] for entry in entries if entry.get("command")]
        api = (
            self.api.for_contract(command_id=commands[0]["id"])
            if commands
            else self.api.for_contract(grant_id=grant_id)
        )
        targets = [scope(entry["before"]["scope"]) for entry in entries]
        with self.client.state.session() as session:
            grant = session.grant(grant_id, "api_read")
            require(grant["contract_sha256"] == api.catalog.sha256, "api_contract_grant_mismatch")
            require(
                {"get_v1_license_tracker_id", REPORT} <= set(grant["operation_ids"]),
                "api_verification_scope_required",
            )
            required = 1 + targets[0]["max_pages"] + len(commands) * (1 + targets[0]["max_pages"])
            require(
                grant["remaining_requests"] >= required and grant["remaining_bytes"] > 0,
                "insufficient_write_verification_budget",
            )
            for entry in entries:
                if not entry.get("command"):
                    continue
                command = entry["command"]
                operation, intent = api._load(session, command["id"])
                session.grant(grant_id, "api_write")
                require(
                    operation["state"] == "prepared"
                    and operation["fingerprint"]
                    == command["fingerprint"]
                    == grant.get("commands", {}).get(command["id"]),
                    "api_command_approval_mismatch",
                )
                require(
                    intent.get("verification", {}).get("kind") == "report_mark"
                    and intent["verification"]["scope"] == scope(entry["before"]["scope"]),
                    "mark_batch_command_scope_mismatch",
                )
            api._identity(session, grant_id)

            def read(operation, **parameters):
                receipt, _ = api.client.declared(session, grant_id, api._request(operation, **parameters))
                return json_value(receipt["body"]), {"request_id": receipt["request_id"]}

            window = Window(targets, read, grant_id)
            window.actual = observe_targets(targets, read)
            results = []
            api._mark_batch_window = window
            try:
                for entry in entries:
                    before = entry["before"]
                    identity = before["scope"]["token_value"]
                    actual = window.actual[identity]
                    command = entry.get("command")
                    if not before["present"]:
                        require(not actual["present"], "mark_batch_missing_row_appeared")
                        result = {"state": "no_row_verified", "proof": actual}
                    elif actual["mark"] in {"close", "minus"}:
                        result = {
                            "state": PRESERVED_MARK_STATE if actual["mark"] == "close" else "verified",
                            "proof": actual,
                        }
                    else:
                        require(command is not None and actual["present"], "mark_batch_target_unverified")
                        operation, intent = api._load(session, command["id"])
                        guard_unresolved(session, except_id=operation["id"])
                        api._pending_cost_guard(
                            session, api.cost_targets(session, operation), except_id=operation["id"]
                        )
                        api._check(session, grant_id, operation, intent, before=True)
                        current = api._send(session, grant_id, operation, intent)
                        require(
                            current["state"] == "succeeded" and current["business_verified"],
                            "mark_verification_failed",
                        )
                        result = {"state": "verified", "proof": current}
                    results.append(result)
                    if checkpoint:
                        checkpoint(entry, result)
            finally:
                del api._mark_batch_window
            return results


class Window:
    def __init__(self, targets, read, grant):
        self.targets, self.read, self.grant = targets, read, grant
        self.actual = {}

    def verify(self, session, grant, command, intent, *, before):
        require(
            grant == self.grant and intent["verification"]["scope"] in self.targets,
            "mark_batch_verification_scope_mismatch",
        )
        if not before:
            if "receipt" not in command:
                return False
            self.actual = observe_targets(self.targets, self.read)
        target = intent["verification"]["scope"]
        observed = self.actual[target["token_value"]]
        expected = intent["verification"]["before_mark"] if before else "minus"
        valid = observed["present"] and observed["mark"] == expected
        command["mark_preflight" if before else "verification_result"] = {
            "kind": "exact_report_mark",
            "matches": valid,
            **observed,
        }
        if not valid:
            if not before:
                command["state"] = "verification_failed"
                session.save()
            require(False, "mark_precondition_changed" if before else "mark_verification_failed")
        return not before
