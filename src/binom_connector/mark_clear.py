"""Clear minus marks by exact DELETE and an independent report per campaign."""

from ._deployment import PRESERVED_MARK_STATE
from .api import UNKNOWN, ApiService, guard_unresolved
from .errors import ConnectorError
from .mark_batch import observe_targets
from .marks import REPORT, require, scope
from .security import json_value
from .state import digest, now
from .wave import IDENTITY

DELETE = "delete_v1_report_mark_delete"
KIND = "report_mark_clear"
CLEAR = (None, "", "none")
PENDING = UNKNOWN | {"acknowledged_unverified"}


def reader(api, session, grant):
    def read(operation, **params):
        request = api._request(operation, **params)
        raw, secret = api.client.declared(session, grant, request)
        result = api._output(request, raw, secret)
        return json_value(raw["body"]), {key: result[key] for key in ("request_id", "result_ref", "fetched_at")}

    return read


def dispatch(session, grant, command, intent):
    requests = [record for record in session.data["requests"] if record.get("command_id") == command["id"]]
    if not requests:
        return None
    require(len(requests) == 1, "mark_clear_dispatch_ambiguous")
    record = requests[0]
    code = record.get("http_status")
    require(command.get("grant_id") == record["grant_id"] == grant
            and record["path"] == DELETE and record["method"] == "DELETE"
            and record["query_hash"] == digest(intent["request"]), "mark_clear_dispatch_binding_mismatch")
    return record if code is None or 200 <= code < 300 else None


def check_after(session, grant, command, intent, actual):
    recorded = dispatch(session, grant, command, intent)
    valid = bool(recorded) and actual["present"] and actual["mark"] in CLEAR
    command["verification_result"] = {
        "kind": "exact_report_mark_clear", "matches": valid, **actual,
        "dispatch_request_id": recorded["id"] if recorded else None, "ack_observed": "receipt" in command,
    }
    return valid


def verify(api, session, grant, command, intent, *, before):
    target = intent["verification"]["scope"]
    actual = observe_targets([target], reader(api, session, grant))[target["token_value"]]
    if before:
        require(actual["present"] and actual["mark"] == "minus", "mark_clear_precondition_changed")
        command["mark_preflight"] = actual
        return False
    return check_after(session, grant, command, intent, actual)


def request_bound(command, intent, target):
    return (command["operation_id"] == DELETE and intent["verification"].get("kind") == KIND
            and intent["verification"].get("scope") == target
            and intent["request"]["path_parameters"] == {"id": target["campaign_id"]}
            and intent["request"]["body"] == {"token": target["token"], "tokenValue": target["token_value"]})


class MarkClear:
    def __init__(self, client):
        self.client = client
        self.api = ApiService(client)

    def prepare(self, entries):
        result = {}
        with self.client.state.session() as session:
            for command_id, before in entries:
                target = scope(before["scope"])
                require(before.get("present") is True and before.get("mark") == "minus"
                        and bool(before.get("readbacks"))
                        and before.get("coverage", {}).get("date_preset") == "all_time",
                        "mark_clear_observation_required")
                result[command_id] = self.api._prepare(
                    session, command_id, DELETE, path_parameters={"id": target["campaign_id"]},
                    body={"token": target["token"], "tokenValue": target["token_value"]},
                    verification={"kind": KIND, "scope": target, "before_readbacks": before["readbacks"],
                                  "read_count": target["max_pages"]}, save=False,
                )
            if result:
                session.save()
        return result

    def open_group(self, session, grant, entries):
        prepared, sent, finished = [], [], {}
        for item in entries:
            command_id = item["command"]["id"]
            command, intent = self.api._load(session, command_id)
            target = scope(item["before"]["scope"])
            require(command["fingerprint"] == item["command"]["fingerprint"] == grant["commands"].get(command_id)
                    and request_bound(command, intent, target)
                    and target["campaign_id"] in grant["campaign_ids"], "mark_clear_approval_mismatch")
            if command["state"] in {"succeeded", "cancelled"}:
                require(bool(command.get("verification_result")), "mark_clear_terminal_proof_missing")
                finished[command_id] = self.api._view(command, intent)
            elif command["state"] == "prepared":
                prepared.append((command, intent, target))
            else:
                require(command["state"] in PENDING and command.get("grant_id") == grant["id"],
                        "mark_clear_original_grant_required")
                sent.append((command, intent, target))
        return prepared, sent, finished

    def reserve(self, grant_id, groups):
        with self.client.state.session() as session:
            grant = session.grant(grant_id, "api_write")
            self.check_grant(session, grant_id, grant)
            required = 0
            for entries in groups:
                prepared, sent, _ = self.open_group(session, grant, entries)
                pending = prepared or sent
                if pending:
                    pages = pending[0][2]["max_pages"]
                    required += pages + (pages + len(prepared) if prepared else 0)
            return required + bool(required), grant["remaining_requests"], grant["remaining_bytes"]

    def check_grant(self, session, grant_id, grant):
        read = session.grant(grant_id, "api_read")
        require(grant["contract_sha256"] == self.api.catalog.sha256
                and {IDENTITY, REPORT} <= set(read["operation_ids"]), "mark_clear_read_scope_required")

    def clear_group(self, grant_id, entries, wave):
        with self.client.state.session() as session:
            grant = session.grant(grant_id, "api_write")
            self.check_grant(session, grant_id, grant)
            prepared, sent, finished = self.open_group(session, grant, entries)
            pending = prepared + sent
            if not pending:
                return finished
            pages = pending[0][2]["max_pages"]
            required = pages + (wave.proof is None)
            require(grant["remaining_requests"] >= required and grant["remaining_bytes"] > 0,
                    "insufficient_write_verification_budget")
            wave.identity(self.api, session, grant_id)
            read = reader(self.api, session, grant_id)
            previous = observe_targets([target for _, _, target in pending], read)
            unresolved = self.settle(session, grant_id, sent, previous, finished)
            if unresolved:
                raise ConnectorError("mark_clear_original_outcome_unverified")
            require(not prepared or (grant["remaining_requests"] >= pages + len(prepared)
                                     and grant["remaining_bytes"] > 0), "insufficient_write_verification_budget")
            written = []
            for command, intent, target in prepared:
                current = previous[target["token_value"]]
                if current["mark"] != "minus" or not current["present"]:
                    disposition = (PRESERVED_MARK_STATE if current["mark"] == "close"
                                   else "already_clear" if current["present"] else "mark_scope_changed")
                    command.update(state="cancelled", verification_result={"disposition": disposition, **current})
                    finished[command["id"]] = self.api._view(command, intent)
                    continue
                guard_unresolved(session, except_id=command["id"])
                self.api._pending_cost_guard(session, self.api.cost_targets(session, command), except_id=command["id"])
                command["mark_preflight"] = current
                self.api._send(session, grant_id, command, intent, defer_mark_check=True)
                written.append((command, intent, target))
            if written:
                final = observe_targets([target for _, _, target in written], read)
                if self.settle(session, grant_id, written, final, finished):
                    raise ConnectorError("mark_clear_original_outcome_unverified")
            elif prepared:
                session.save()
            return finished

    def settle(self, session, grant, pending, observed, finished):
        unresolved = False
        for command, intent, target in pending:
            if check_after(session, grant, command, intent, observed[target["token_value"]]):
                command.update(state="succeeded", verified_at=now().isoformat())
                finished[command["id"]] = self.api._view(command, intent)
            else:
                command["state"] = "unresolved"
                unresolved = True
        if pending:
            session.save()
        return unresolved
