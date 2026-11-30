"""Shared declared API reads and durable prepare/execute/reconcile commands."""

import base64

from cryptography.fernet import InvalidToken

from ._deployment import PRESERVED_MARK_STATE
from .codec import json_bytes
from .costs import guard_pending, request_targets
from .errors import ConnectorError
from .portable_scope import authorize_write_targets
from .private_objects import PrivateObjects
from .security import clean, json_value
from .security import operation_id as uuid_value
from .state import digest, now, typed, untyped

UNKNOWN = {"sending", "outcome_unknown", "verification_failed", "unresolved"}
TERMINAL = {"succeeded", "acknowledged_unverified", "accepted_async", "cancelled", "rejected",
            "finished", "superseded"}


def guard_unresolved(session, *, except_id=None):
    if any(op["id"] != except_id and op["state"] in UNKNOWN for op in session.data["operations"].values()):
        raise ConnectorError("resource_has_unresolved_operation")


class ApiService:
    def __init__(self, client, *, catalog=None):
        self.client = client
        self.catalog = client.catalog() if catalog is None else catalog
        self.objects = PrivateObjects(client)

    def for_contract(self, *, grant_id=None, command_id=None):
        """Route saved work to its immutable known pin, without rewriting approvals or budgets."""
        with self.client.state.session() as session:
            selector = None
            if command_id is not None:
                selector = self.client.state.command_contract(
                    session.data["operations"].get(uuid_value(command_id), {}))
            elif grant_id is not None:
                selector = session.data["grants"].get(uuid_value(grant_id), {}).get("contract_sha256")
        return self if selector is None or selector == self.catalog.sha256 else ApiService(
            self.client, catalog=self.client.catalog(selector))

    def _request(self, key, **kwargs):
        return self.catalog.build(key, resolve_secret=self.objects.secret, **kwargs)

    def cost_targets(self, session, operation):
        """Derive guard scope from validated sealed intent, including legacy immutable pins."""
        from .costs import COST_OPERATIONS
        if operation.get("operation_id") not in COST_OPERATIONS:
            return None
        selector = self.client.state.command_contract(operation)
        selected = self if selector == self.catalog.sha256 else ApiService(
            self.client, catalog=self.client.catalog(selector))
        _, intent = selected._load(session, operation["id"])
        return request_targets(selected._request(operation["operation_id"], **intent["request"]))

    def _pending_cost_guard(self, session, targets, *, except_id=None):
        def derive(s, op):
            try:
                return self.cost_targets(s, op)
            except ConnectorError:
                return None  # Corrupt/unrecognized legacy evidence cannot prove isolation.
        guard_pending(session, targets, except_id=except_id, resolve_targets=derive)

    def reconcile_cost(self, command_id, evidence, *, apply=False):
        """Offline closure using immutable saved request/Monitor/report evidence; never HTTP."""
        selected = self.for_contract(command_id=command_id)
        if selected is not self:
            return selected.reconcile_cost(command_id, evidence, apply=apply)
        from .cost_completion import reconcile_cost
        with self.client.state.session() as session:
            return reconcile_cost(self, session, command_id, evidence, apply=apply)

    def _output(self, request, receipt, secret, *, local_read=False):
        body = receipt["body"]
        private_output = self.catalog.policy[request.operation_id]["private_output"]
        # Trusted local consumers use the receipt to verify ordinary internal reads.
        local_integrity = (local_read and self.client.profile.legacy and request.effect == "read"
                           and not private_output and not request.sensitive_values)
        ref = self.objects.put(body, kind="result", content_type=receipt["content_type"],
                               include_result_integrity=local_integrity)
        result = {"operation_id": request.operation_id, "origin": self.client.profile.origin,
                  "tracker_id": self.client.profile.tracker_id, "fetched_at": now().isoformat(),
                  "http_status": receipt["http_status"], "request_id": receipt["request_id"],
                  "result_ref": ref, "content_type": receipt["content_type"], "fresh": True}
        if not private_output and body:
            if receipt["content_type"] == "application/json" or receipt["content_type"].endswith("+json"):
                value = json_value(body)
                # Unknown sensitive strings/fields never become arguments or stdout.
                value = clean(value, secret, mask_url_key=not self.client.profile.legacy)
                for private in request.sensitive_values:
                    if private:
                        value = clean(value, private)
                if len(json_bytes(value)) <= 256 * 1024:
                    result["data"] = value
                else:
                    result["inline_omitted"] = "response_over_256_KiB; use private CLI export"
        return result

    def read(self, grant_id, operation_id, *, path_parameters=None, query=None, body=None, files=None):
        selected = self.for_contract(grant_id=grant_id)
        if selected is not self:
            return selected.read(grant_id, operation_id, path_parameters=path_parameters, query=query, body=body, files=files)
        if self.catalog.describe(operation_id)["effect"] not in {"read", "sensitive_read"}:
            raise ConnectorError("api_prepared_command_required")
        request = self._request(operation_id, path_parameters=path_parameters, query=query, body=body, files=files)
        with self.client.state.session() as session:
            receipt, secret = self.client.declared(session, grant_id, request)
            return self._output(request, receipt, secret, local_read=True)

    def _load(self, session, command_id):
        op = session.data["operations"].get(uuid_value(command_id), {})
        if op.get("kind") != "api":
            raise ConnectorError("api_command_not_found")
        try:
            intent = untyped(json_value(self.client.state.cipher().decrypt(op["sealed"].encode())))
        except (InvalidToken, ValueError, OSError):
            raise ConnectorError("operation_payload_invalid") from None
        if (intent.get("id") != op["id"] or intent.get("origin") != self.client.profile.origin
                or intent.get("tracker_id") != self.client.profile.tracker_id
                or digest(intent) != op["fingerprint"] or intent.get("contract_sha256") != self.catalog.sha256
                or (self.client.profile.portable and intent.get("profile_binding") != digest(self.client.profile.binding))):
            raise ConnectorError("operation_payload_mismatch")
        return op, intent

    def _save_intent(self, session, op, intent, *, save=True):
        op["sealed"] = self.client.state.cipher().encrypt(json_bytes(typed(intent))).decode()
        if save:
            session.save()

    def _view(self, op, intent):
        result = {k: op[k] for k in ("id", "fingerprint", "operation_id", "state", "created_at")}
        result.update(effect=self.catalog.policy[op["operation_id"]]["effect"],
                      risks=self.catalog.policy[op["operation_id"]]["risks"],
                      business_verified=op["state"] == "succeeded", server_cas=False,
                      request=intent["request"], verification=intent.get("verification", {}).get("kind", "none"))
        for key in ("receipt", "verification_result", "mark_preflight", "error_code", "sent_at", "verified_at",
                    "completion_verified", "cost_completion", "cost_preflight", "rotation_recovery", "rotation_retry"):
            if key in op:
                result[key] = op[key]
        verification = result.get("verification_result")
        if (result["verification"] == "report_mark_clear" and op["state"] == "cancelled"
                and isinstance(verification, dict) and "disposition" in verification
                and verification.get("mark") == "close"):
            result["verification_result"] = verification | {"disposition": PRESERVED_MARK_STATE}
        return clean(result, self.client.secrets.read(), mask_url_key=not self.client.profile.legacy)

    def inspect(self, command_id):
        selected = self.for_contract(command_id=command_id)
        if selected is not self:
            return selected.inspect(command_id)
        with self.client.state.session() as s:
            op, intent = self._load(s, command_id)
            return self._view(op, intent)

    def prepare(self, command_id, operation_id, *, path_parameters=None, query=None, body=None, files=None,
                _verification=None):
        selected = self.for_contract(command_id=command_id)
        if selected is not self:
            return selected.prepare(command_id, operation_id, path_parameters=path_parameters, query=query,
                                    body=body, files=files, _verification=_verification)
        with self.client.state.session() as session:
            return self._prepare(session, command_id, operation_id, path_parameters=path_parameters, query=query,
                                 body=body, files=files, verification=_verification)

    def _prepare(self, session, command_id, operation_id, *, path_parameters=None, query=None, body=None, files=None,
                 verification=None, save=True):
        command_id = uuid_value(command_id)
        if not self.client.profile.tracker_id:
            raise ConnectorError("tracker_binding_required")
        request = self._request(operation_id, path_parameters=path_parameters, query=query, body=body, files=files)
        if request.effect not in {"write", "probe"}:
            raise ConnectorError("api_read_does_not_need_prepare")
        # Check that upload refs are valid BEFORE approving/sending any command.
        for ref in request.files.values():
            self.objects.get(ref, kind="file")
        intent = {"id": command_id, "operation_id": operation_id, "request": request.original,
                  "contract_sha256": self.catalog.sha256, "origin": self.client.profile.origin,
                  "tracker_id": self.client.profile.tracker_id, "verification": verification or {}}
        if self.client.profile.portable:
            intent["profile_binding"] = digest(self.client.profile.binding)
        fingerprint = digest(intent)
        targets = request_targets(request)
        old = session.data["operations"].get(command_id)
        if old:
            if old.get("fingerprint") != fingerprint:
                raise ConnectorError("operation_id_conflict")
            op, intent = self._load(session, command_id)
            return self._view(op, intent)
        guard_unresolved(session)
        self._pending_cost_guard(session, targets)
        op = {"id": command_id, "kind": "api", "campaign_id": None, "operation_id": operation_id,
              "fingerprint": fingerprint, "request_hash": digest({"operation_id": operation_id,
              "request": request.original, "contract_sha256": self.catalog.sha256}),
              "state": "prepared", "created_at": now().isoformat()}
        if targets is not None:
            op["cost_targets"] = targets
        session.data["operations"][command_id] = op
        self._save_intent(session, op, intent, save=save)
        return self._view(op, intent)

    def cancel(self, command_id):
        selected = self.for_contract(command_id=command_id)
        if selected is not self:
            return selected.cancel(command_id)
        with self.client.state.session() as s:
            op, intent = self._load(s, command_id)
            if op["state"] != "prepared":
                raise ConnectorError("only_unsent_commands_can_be_cancelled")
            op["state"] = "cancelled"
            s.save()
            return self._view(op, intent)

    def _identity(self, session, grant_id):
        receipt, _ = self.client.declared(session, grant_id, self._request("get_v1_license_tracker_id"))
        if self.client.profile.legacy and json_value(receipt["body"]) != self.client.profile.tracker_id:
            raise ConnectorError("tracker_identity_mismatch")
        return {"request_id": receipt["request_id"]}

    def _check(self, session, grant_id, op, intent, *, before=False, wave=None):
        if not intent.get("verification"):
            return False
        if intent["verification"].get("kind") == "report_mark":
            from .marks import verify
            return verify(self, session, grant_id, op, intent, before=before)
        if intent["verification"].get("kind") == "report_mark_clear":
            from .mark_clear import verify
            return verify(self, session, grant_id, op, intent, before=before)
        if intent["verification"].get("kind") == "campaign_group_batch":
            from .campaign_groups import verify

            return verify(self, session, grant_id, op, intent, before=before, wave=wave)
        if intent["verification"].get("kind") == "domain_change":
            from .domains import verify_change
            return verify_change(self, session, grant_id, op, intent, before=before)
        if intent["verification"].get("kind") in {"rotation_edit", "protect_change"}:
            from .configuration_batch import verify
            return verify(self, session, grant_id, op, intent, before=before, wave=wave)
        if intent["verification"].get("kind") == "rotation_binding":
            from .rotation_binding import verify

            return verify(self, session, grant_id, op, intent, before=before, wave=wave)
        if intent["verification"].get("kind") == "cost_recalculation" and not before:
            return False
        from .campaigns import verify_campaign
        return verify_campaign(self, session, grant_id, op, intent, before=before)

    def execute(self, grant_id, command_id, *, wave=None):
        selected = self.for_contract(command_id=command_id)
        if selected is not self:
            return selected.execute(grant_id, command_id, wave=wave)
        with self.client.state.session() as s:
            op, intent = self._load(s, command_id)
            grant = s.grant(grant_id, "api_write")
            if grant.get("contract_sha256") != self.catalog.sha256:
                raise ConnectorError("api_contract_grant_mismatch")
            if grant.get("commands", {}).get(op["id"]) != op["fingerprint"]:
                raise ConnectorError("api_command_approval_mismatch")
            if self.client.profile.portable:
                authorize_write_targets(self._request(op["operation_id"], **intent["request"]), grant)
            if op["state"] in TERMINAL:
                return self._view(op, intent)
            if op["state"] != "prepared":
                raise ConnectorError("operation_requires_reconciliation")
            guard_unresolved(s, except_id=op["id"])
            self._pending_cost_guard(s, self.cost_targets(s, op), except_id=op["id"])
            verification = intent.get("verification", {})
            if verification.get("configuration_bindings"):
                raise ConnectorError("cost_wave_preflight_required")
            read_grant = s.grant(grant_id, "api_read")
            required_reads = {"get_v1_license_tracker_id"}
            if verification:
                required_reads.add({
                    "report_mark": "post_v1_report_post",
                    "report_mark_clear": "post_v1_report_post",
                    "campaign_group_batch": "get_v1_campaign_info",
                    "domain_change": "get_v1_domains_get",
                    "rotation_edit": "get_v1_rotation_get",
                    "protect_change": "get_v1_binom_protect_settings_get",
                }.get(verification.get("kind"), "get_v1_campaign_get"))
                required_reads.update(verification.get("extra_reads", []))
            if not required_reads <= set(read_grant.get("operation_ids", [])):
                raise ConnectorError("api_verification_scope_required")
            if (self.client.profile.portable and verification.get("kind") == "campaign_create"
                    and "get_v1_campaign_get" not in read_grant.get("wide_reads", ())):
                raise ConnectorError("campaign_create_readback_scope_required")
            # No send if the exact identity/preflight/readback budget cannot be reserved.
            read_count = (2 if verification.get("kind") == "domain_change"
                          else len(verification.get("before", {})) + len(verification.get("expected", {})))
            if verification.get("kind") in {"report_mark", "report_mark_clear"}:
                read_count = 2 * verification["read_count"]
            if verification.get("kind") == "campaign_group_batch":
                read_count = verification["max_pages"]
                if wave is None or getattr(wave, "group_preflight", None) is None:
                    read_count += 1 + verification["max_pages"]
            if verification.get("kind") == "campaign_create":
                read_count += 1
            if verification.get("kind") in {"rotation_edit", "protect_change"}:
                from .configuration_batch import verification_reads
                read_count = verification_reads(self, verification, wave)
            if verification.get("kind") == "rotation_binding":
                # Two sides of the binding, with an independent tag lookup when needed.
                read_count = 8
            identity_count = 0 if wave is not None and wave.proof is not None else 1
            if grant["remaining_requests"] < 1 + identity_count + read_count or grant["remaining_bytes"] < 1:
                raise ConnectorError("insufficient_write_verification_budget")
            if wave is None:
                self._identity(s, grant_id)
            else:
                wave.identity(self, s, grant_id)
            self._check(s, grant_id, op, intent, before=True, wave=wave)
            return self._send(s, grant_id, op, intent)

    def _send(self, session, grant_id, op, intent, *, defer_mark_check=False):
        """Send an authorized, preflight-checked command under the owning session."""
        if defer_mark_check and intent.get("verification", {}).get("kind") != "report_mark_clear":
            raise ConnectorError("mark_clear_batch_command_required")
        request = self._request(op["operation_id"], **intent["request"])
        if self.client.profile.portable:
            authorize_write_targets(request, session.grant(grant_id, "api_write"))
        before_dispatch = op.copy()
        if op.get("error_code") == "grant_expired":
            op.pop("error_code")
        op.update(state="sending", sent_at=now().isoformat(), grant_id=grant_id)
        if not defer_mark_check:
            session.save()
        # The request reservation persists the sending state before contacting Binom.
        # A mark group can then seal the acknowledgements with its independent report.
        send_completed = False
        try:
            receipt, secret = self.client.declared(session, grant_id, request, command_id=op["id"])
            send_completed = True
            op["receipt"] = self._output(request, receipt, secret)
            if defer_mark_check:
                op["state"] = "acknowledged_unverified"
                return self._view(op, intent)
            session.save()  # Preserve acknowledgement before independent verification.
            verified = self._check(session, grant_id, op, intent)
            if op["state"] != "unresolved":
                op["state"] = "succeeded" if verified else "accepted_async" if self.catalog.policy[
                    op["operation_id"]]["verification"] == "async_acceptance" else "acknowledged_unverified"
            if verified:
                op["verified_at"] = now().isoformat()
            session.save()
        except BaseException as exc:
            expired = isinstance(exc, ConnectorError) and exc.code == "grant_expired"
            if expired and not send_completed:
                op.clear()
                op.update(before_dispatch, error_code=exc.code)
                session.save()
                raise
            if op["state"] != "verification_failed":
                op["state"] = "outcome_unknown"
            try:
                session.save()
            except ConnectorError:
                pass  # The durable sending marker still prevents a resend.
            reason = {"reason": exc.code} if expired else {}
            raise ConnectorError("operation_outcome_unknown", operation_id=op["id"], **reason) from None
        return self._view(op, intent)

    def reconcile(self, grant_id, command_id):
        selected = self.for_contract(command_id=command_id)
        if selected is not self:
            return selected.reconcile(grant_id, command_id)
        with self.client.state.session() as s:
            op, intent = self._load(s, command_id)
            grant = s.grant(grant_id, "api_read")
            if grant.get("contract_sha256") != self.catalog.sha256:
                raise ConnectorError("api_contract_grant_mismatch")
            if self.client.profile.portable:
                authorize_write_targets(self._request(op["operation_id"], **intent["request"]), grant)
            if op["state"] in {"prepared", "cancelled"}:
                raise ConnectorError("operation_not_sent")
            from .rotation_recovery import observe as observe_rotation
            from .rotation_recovery import standalone

            if standalone(op, intent):
                if op["state"] == "succeeded" and op.get("rotation_recovery", {}).get("state") == "verified":
                    return self._view(op, intent)
                identity = self._identity(s, grant_id)
                return observe_rotation(self, s, grant_id, op, intent, identity)
            self._identity(s, grant_id)
            if intent.get("verification", {}).get("kind") in {"rotation_edit", "protect_change"}:
                from .configuration_batch import reconcile
                return reconcile(self, s, grant_id, op, intent)
            if intent.get("verification", {}).get("kind") == "rotation_binding":
                from .rotation_binding import reconcile

                return reconcile(self, s, grant_id, op, intent)
            if "receipt" not in op:
                self._recover_receipt(s, op, intent)
            if intent.get("verification", {}).get("kind") == "campaign_create" and "receipt" not in op:
                from .campaigns import reconcile_empty_path_rejection
                if reconcile_empty_path_rejection(self, s, grant_id, op, intent):
                    s.save()
                    return self._view(op, intent)
            if self._check(s, grant_id, op, intent):
                op.update(state="succeeded", verified_at=now().isoformat())
            elif op["state"] in UNKNOWN:
                if "receipt" in op and (not intent.get("verification") or
                        intent["verification"].get("kind") == "cost_recalculation"):
                    op["state"] = "accepted_async" if self.catalog.policy[op["operation_id"]][
                        "verification"] == "async_acceptance" else "acknowledged_unverified"
                else:
                    op["state"] = "unresolved"
            s.save()
            return self._view(op, intent)
    def retry_rotation(self, grant_id, retry_grant_id, command_id, confirmation):
        selected = self.for_contract(command_id=command_id)
        if selected is not self:
            return selected.retry_rotation(grant_id, retry_grant_id, command_id, confirmation)
        from .rotation_recovery import retry_once

        with self.client.state.session() as session:
            op, intent = self._load(session, command_id)
            return retry_once(self, session, grant_id, retry_grant_id, op, intent, confirmation)

    def _recover_receipt(self, session, op, intent, *, dispatch_id=None):
        matches = [
            r for r in session.data["requests"] if r.get("command_id") == op["id"]
            and (dispatch_id is None or r["id"] == dispatch_id)
        ]
        if len(matches) != 1:
            return
        record = matches[0]
        if (record.get("state") != "received" or not 200 <= record.get("http_status", 0) < 300
                or not record.get("freshness_accepted") or record.get("path") != op["operation_id"]
                or record.get("query_hash") != digest(intent["request"])):
            return
        try:
            path = self.client.state.root / "observations" / (uuid_value(record["id"]) + ".fernet")
            envelope = json_value(self.client.state.cipher().decrypt(path.read_bytes()))
            if (envelope["request_id"] != record["id"] or envelope["path"] != record["path"]
                    or envelope["query_hash"] != record["query_hash"] or envelope.get("command_id") != op["id"]
                    or envelope.get("method") != self.catalog.policy[op["operation_id"]]["method"]
                    or envelope.get("grant_id") != op.get("grant_id")):
                raise ConnectorError("observation_binding_invalid")
            body = base64.b64decode(envelope["body"], validate=True)
        except (OSError, ValueError, InvalidToken, KeyError):
            raise ConnectorError("observation_unavailable") from None
        receipt = {"body": body, "http_status": record["http_status"], "request_id": record["id"],
                   "content_type": record.get("content_type", "application/octet-stream")}
        request = self._request(op["operation_id"], **intent["request"])
        op["receipt"] = self._output(request, receipt, self.client.secrets.read())
        op["receipt_recovered_from_observation"] = True
        session.save()
