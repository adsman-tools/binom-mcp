import json
from copy import deepcopy

from cryptography.fernet import InvalidToken

from .errors import ConnectorError
from .security import clean, identifier, operation_id
from .state import digest, now, typed


class RenameService:
    def __init__(self, client):
        self.client = client

    def _view(self, op, intent):
        view = {k: op[k] for k in ["id", "campaign_id", "state", "before_hash", "after_hash"]} | {
            "allowed_diff": ["/name"], "server_cas": False}
        view["proposed_change"] = {"path": "/name", "before": intent["before_name"],
                                   "after": intent["new_name"]}
        if "error_code" in op:
            view["error_code"] = op["error_code"]
        return clean(view, self.client.secrets.read())

    def _load(self, s, op_id):
        op = s.data["operations"].get(operation_id(op_id))
        if not op or op.get("kind") == "api":
            raise ConnectorError("operation_not_found")
        try:
            intent = json.loads(self.client.state.cipher().decrypt(op["sealed"].encode()))
        except (InvalidToken, ValueError, OSError):
            raise ConnectorError("operation_payload_invalid") from None
        if (intent["id"] != op["id"] or intent["campaign_id"] != op["campaign_id"]
                or intent["fingerprint"] != op["fingerprint"]
                or intent["before_hash"] != op["before_hash"] or intent["after_hash"] != op["after_hash"]):
            raise ConnectorError("operation_payload_mismatch")
        if intent["tracker_id"] != self.client.profile.tracker_id:
            raise ConnectorError("operation_source_mismatch")
        return op, intent

    def _read_campaign(self, s, grant_id, campaign_id):
        value, _ = self.client._request(grant_id, "GET", "/campaign/" + campaign_id, session=s)
        if not isinstance(value, dict) or not isinstance(value.get("name"), str):
            raise ConnectorError("campaign_shape_changed")
        if "id" in value and str(value["id"]) != campaign_id:
            raise ConnectorError("campaign_identity_mismatch")
        return value

    def prepare(self, grant_id, op_id, campaign_id, new_name):
        op_id, campaign_id = operation_id(op_id), identifier(campaign_id)
        if not isinstance(new_name, str) or not new_name.strip() or len(new_name) > 1000:
            raise ConnectorError("invalid_campaign_name")
        if not self.client.profile.tracker_id:
            raise ConnectorError("tracker_binding_required")
        fingerprint = digest({"origin": self.client.profile.origin,
                              "campaign_id": campaign_id, "new_name": new_name})
        with self.client.state.session() as s:
            s.grant(grant_id)
            existing = s.data["operations"].get(op_id)
            if existing:
                if existing["fingerprint"] != fingerprint:
                    raise ConnectorError("operation_id_conflict")
                existing, intent = self._load(s, op_id)
                return self._view(existing, intent)
            if any((o.get("kind") == "api" or o.get("campaign_id") == campaign_id) and o["state"] in {
                    "sending", "outcome_unknown", "verification_failed", "unresolved"}
                   for o in s.data["operations"].values()):
                raise ConnectorError("resource_has_unresolved_operation")
            before = self._read_campaign(s, grant_id, campaign_id)
            if self.client.secrets.read() in new_name:
                raise ConnectorError("credential_in_request_parameters")
            after = deepcopy(before)
            after["name"] = new_name  # No trim, full edit or inferred fields.
            intent = {"id": op_id, "campaign_id": campaign_id, "new_name": new_name,
                      "before_name": before["name"],
                      "before_typed": typed(before), "fingerprint": fingerprint,
                      "before_hash": digest(before), "after_hash": digest(after),
                      "tracker_id": self.client.profile.tracker_id}
            op = {"id": op_id, "campaign_id": campaign_id, "fingerprint": fingerprint,
                  "state": "prepared", "before_hash": digest(before), "after_hash": digest(after),
                  "created_at": now().isoformat(),
                  "sealed": self.client.state.cipher().encrypt(json.dumps(intent).encode()).decode()}
            s.data["operations"][op_id] = op
            s.save()
            return self._view(op, intent)

    def commit(self, grant_id, op_id):
        with self.client.state.session() as s:
            op, intent = self._load(s, op_id)
            grant = s.grant(grant_id, "rename", op["campaign_id"])
            if op["state"] == "succeeded":
                return self._view(op, intent)
            if op["state"] != "prepared":
                raise ConnectorError("operation_requires_reconciliation")
            if grant["remaining_requests"] < 4 or grant["remaining_bytes"] < 1:
                raise ConnectorError("insufficient_write_verification_budget")
            if not self.client.profile.tracker_id:
                raise ConnectorError("tracker_binding_required")
            tracker, _ = self.client._request(grant_id, "GET", "/license/tracker_id", session=s)
            if tracker != self.client.profile.tracker_id:
                raise ConnectorError("tracker_identity_mismatch")
            current = self._read_campaign(s, grant_id, op["campaign_id"])
            if digest(current) != op["before_hash"]:
                op["state"] = "conflict"
                s.save()
                raise ConnectorError("operation_conflict")
            # No second prepared command can bypass another ambiguous write to the same resource.
            if any(o["id"] != op["id"] and (o.get("kind") == "api" or o.get("campaign_id") == op["campaign_id"])
                   and o["state"] in {"sending", "outcome_unknown", "verification_failed", "unresolved"}
                   for o in s.data["operations"].values()):
                raise ConnectorError("resource_has_unresolved_operation")
            op.pop("error_code", None)
            op.update(state="sending", grant_id=grant_id, sent_at=now().isoformat())
            s.save()  # A crash after this point requires reconciliation, never another PUT.
            send_completed = False
            try:
                self.client._request(grant_id, "PUT", "/campaign/" + op["campaign_id"] + "/rename",
                                     body={"name": intent["new_name"]}, action="rename",
                                     campaign_id=op["campaign_id"], session=s, command_id=op["id"])
                send_completed = True
                after = self._read_campaign(s, grant_id, op["campaign_id"])
                if digest(after) != op["after_hash"]:
                    op["state"] = "verification_failed"
                    s.save()
                    raise ConnectorError("verification_failed")
                op.update(state="succeeded", verified_at=now().isoformat())
                s.save()
            except ConnectorError as exc:
                if exc.code == "grant_expired" and not send_completed:
                    op.update(state="prepared", error_code=exc.code)
                    op.pop("grant_id")
                    op.pop("sent_at")
                    s.save()
                    raise
                if op["state"] != "verification_failed":
                    op["state"] = "outcome_unknown"
                    try:
                        s.save()
                    except ConnectorError:
                        pass  # The persisted sending marker also forbids another PUT after restart.
                    reason = {"reason": exc.code} if exc.code == "grant_expired" else {}
                    raise ConnectorError("operation_outcome_unknown", operation_id=op["id"], **reason) from None
                raise exc
            return self._view(op, intent)

    def reconcile(self, grant_id, op_id):
        with self.client.state.session() as s:
            op, intent = self._load(s, op_id)
            s.grant(grant_id)
            if op["state"] == "prepared":
                raise ConnectorError("operation_not_sent")
            after = self._read_campaign(s, grant_id, op["campaign_id"])
            actual = digest(after)
            if actual == op["after_hash"]:
                op.update(state="succeeded", verified_at=now().isoformat())
            elif actual == op["before_hash"]:
                op.update(state="unresolved", observation="matches_before; not proof of no earlier effect")
            else:
                op.update(state="verification_failed", observation="unexpected_configuration")
            s.save()
            return self._view(op, intent)
