"""Finite, resumable split operations through the declared campaign API."""

from copy import deepcopy
from datetime import datetime
from decimal import Decimal
from time import monotonic
from uuid import UUID, uuid4, uuid5

from .api import ApiService, guard_unresolved
from .campaigns import full_body, updated
from .security import json_value, operation_id
from .split_model import display, require, transform, validate
from .split_store import SplitJournal
from .state import digest, now

READS = ["get_v1_license_tracker_id", "get_v1_campaign_get", "get_v1_offer_get", "get_v1_rotation_get"]
DONE = {"succeeded", "unchanged"}


def data(api, receipt):
    if "data" in receipt:
        return receipt["data"]
    ref = receipt["result_ref"]
    return json_value(api.objects.get(ref["ref"] if isinstance(ref, dict) else ref, kind="result")["body"])


def metadata(receipt):
    return {
        key: receipt[key]
        for key in ("request_id", "result_ref", "http_status", "fetched_at")
        if key in receipt
    }


def derived(job_id, name):
    return str(uuid5(UUID(job_id), name))


def elapsed(job, phase, started):
    previous = Decimal(job["timings"].get(phase, "0"))
    job["timings"][phase] = str(previous + Decimal(str(monotonic() - started)))


class SplitService:
    def __init__(self, client):
        self.client, self.api = client, ApiService(client)
        self.journal = SplitJournal(client.state)

    def _load(self, job_id):
        job = self.journal.load(job_id)
        require(job["spec_fingerprint"] == digest(job["spec"]), "split_saved_spec_changed")
        if job.get("fingerprint"):
            require(job["fingerprint"] == digest(job["plan"]), "split_saved_plan_changed")
            require(
                job["plan"]["before"] == {cid: digest(value) for cid, value in job["before"].items()}
                and job["plan"]["expected"] == {cid: digest(value) for cid, value in job["expected"].items()},
                "split_saved_snapshot_changed",
            )
        return job

    def inspect(self, job_id):
        return self._view(self._load(job_id), replay=True)

    def _view(self, job, *, replay=False):
        campaigns = {}
        for cid, snapshot in job.get("before", {}).items():
            expected = job.get("expected", {}).get(cid, snapshot)
            campaigns[cid] = {
                "name": snapshot.get("name"),
                "rotation_id": snapshot.get("rotationId"),
                "before": display(snapshot["customRotation"]) if snapshot.get("customRotation") else None,
                "expected": display(expected["customRotation"]) if expected.get("customRotation") else None,
                "shared": job.get("shared", {}).get(cid),
                "no_op": cid in job.get("no_ops", []),
            }
        commands = []
        for item in job.get("commands", []):
            commands.append(
                {
                    key: item[key]
                    for key in (
                        "id",
                        "fingerprint",
                        "campaign_ids",
                        "operation_id",
                        "state",
                        "business_verified",
                        "receipt",
                        "after",
                        "error_code",
                    )
                    if key in item
                }
            )
        return {
            "job_id": job["id"],
            "fingerprint": job.get("fingerprint"),
            "state": job["state"],
            "tracker_id": job["spec"]["tracker_id"],
            "campaigns": campaigns,
            "commands": commands,
            "offers": job.get("offer_cards", {}),
            "no_ops": job.get("no_ops", []),
            "error_code": job.get("error_code"),
            "metrics": self._metrics(job),
            "journal": str(self.journal.path(job["id"])),
            **({"read_grant_id": job["read_grant"], "write_grant_id": job["write_grant"]}
               if self.client.profile.portable else {}),
            **({"provider_requests": 0} if replay else {}),
        }

    def _metrics(self, job):
        grants = {job["read_grant"], job["write_grant"]}
        with self.client.state.session() as session:
            rows = [row for row in session.data["requests"] if row.get("grant_id") in grants]
        timings = []
        for item in job.get("commands", []):
            receipt = item.get("receipt", {})
            if item.get("sent_at") and receipt.get("fetched_at"):
                timings.append(
                    {
                        "command_id": item["id"],
                        "write_to_ack_seconds": str(
                            (
                                datetime.fromisoformat(receipt["fetched_at"])
                                - datetime.fromisoformat(item["sent_at"])
                            ).total_seconds()
                        ),
                        "send_to_verified_seconds": str(
                            (
                                datetime.fromisoformat(item["verified_at"])
                                - datetime.fromisoformat(item["sent_at"])
                            ).total_seconds()
                        )
                        if item.get("verified_at")
                        else None,
                    }
                )
        return {
            "provider_requests": len(rows),
            "business_writes": sum(row["method"] in {"PUT", "PATCH", "POST", "DELETE"} for row in rows),
            "reads": sum(row["method"] == "GET" for row in rows),
            "phase_seconds": job.get("timings", {}),
            "total_wall_seconds": str(
                (
                    datetime.fromisoformat(job.get("updated_at", job["created_at"]))
                    - datetime.fromisoformat(job["created_at"])
                ).total_seconds()
            ),
            "command_execute_verify_seconds": job.get("write_seconds", []),
            "command_timings": timings,
        }

    def _read(self, grant, operation, **parameters):
        receipt = self.api.read(grant, operation, **parameters)
        return data(self.api, receipt), metadata(receipt)

    def prepare(self, spec, *, view=False, read_grant_id=None):
        spec = validate(spec, self.client.profile.tracker_id, view=view)
        portable = self.client.profile.portable
        if portable:
            require(read_grant_id is not None, "split_read_grant_required")
            read_grant_id = operation_id(read_grant_id)
            with self.client.state.session() as session:
                grant = session.grant(read_grant_id, "api_read")
                require(set(spec["campaign_ids"]) <= set(grant["campaign_ids"]), "grant_target_denied")
        job_id = spec.get("job_id")
        if view and not job_id:
            job_id = str(uuid4())
        spec["job_id"] = operation_id(job_id)
        identity = spec["job_id"]
        with self.journal.lock(identity):
            if self.journal.path(identity).exists():
                job = self._load(identity)
                require(job["spec_fingerprint"] == digest(spec), "split_job_id_conflict")
                if portable:
                    require(job["read_grant"] == read_grant_id, "split_read_grant_conflict")
                if job["state"] != "preparing":
                    return self._view(job, replay=True)
            else:
                job = {
                    "id": identity,
                    "binding": self.client.state.binding,
                    "spec": spec,
                    "spec_fingerprint": digest(spec),
                    "state": "preparing",
                    "created_at": now().isoformat(),
                    "read_grant": read_grant_id if portable else derived(identity, "read-grant"),
                    "write_grant": derived(identity, "write-grant"),
                    "before": {},
                    "expected": {},
                    "commands": [],
                    "offer_cards": {},
                    "shared": {},
                    "timings": {},
                }
                self.journal.save(job)
            started = monotonic()
            budget = spec.get("budget", {})
            require(
                isinstance(budget, dict) and not set(budget) - {"requests", "response_bytes", "seconds"},
                "split_budget_invalid",
            )
            limits = job.get("limits") or {
                "max_requests": budget.get("requests", max(30, 4 * len(spec["campaign_ids"]) + 2)),
                "max_bytes": budget.get("response_bytes", 8_000_000),
                "ttl_seconds": budget.get("seconds", 3600),
            }
            job["limits"] = limits
            if not portable:
                self.client.state.create_grant(
                    job["read_grant"],
                    authorization_ref=spec["authorization_ref"],
                    actions=["api_read"],
                    campaign_ids=spec["campaign_ids"],
                    operation_ids=READS,
                    **limits,
                )
            if not job.get("identity"):
                tracker, receipt = self._read(job["read_grant"], "get_v1_license_tracker_id")
                if portable and isinstance(tracker, dict):
                    tracker = tracker.get("trackerId")
                require(tracker == spec["tracker_id"], "tracker_identity_mismatch")
                job["identity"] = receipt
                self.journal.save(job)
            for cid in spec["campaign_ids"]:
                if cid in job["before"]:
                    continue
                snapshot, receipt = self._read(
                    job["read_grant"], "get_v1_campaign_get", path_parameters={"id": cid}
                )
                require(
                    isinstance(snapshot, dict) and str(snapshot.get("id")) == cid,
                    "campaign_identity_mismatch",
                )
                job["before"][cid] = snapshot
                job.setdefault("before_receipts", {})[cid] = receipt
                self.journal.save(job)
            for cid, snapshot in job["before"].items():
                if snapshot.get("rotationId") is not None:
                    if cid not in job["shared"]:
                        rotation, receipt = self._read(
                            job["read_grant"],
                            "get_v1_rotation_get",
                            path_parameters={"id": str(snapshot["rotationId"])},
                        )
                        job["shared"][cid] = {
                            "campaign_ids": [str(row["id"]) for row in rotation["campaigns"]],
                            "paths": display(rotation),
                            "receipt": receipt,
                        }
                        self.journal.save(job)
                    require(view, "split_shared_rotation_write_not_supported")
            if view:
                job["state"] = "viewed"
                elapsed(job, "view", started)
                self.journal.save(job)
                return self._view(job)
            for offer_id in spec.get("offer_ids", []):
                if offer_id in job["offer_cards"]:
                    continue
                card, receipt = self._read(
                    job["read_grant"], "get_v1_offer_get", path_parameters={"id": offer_id}
                )
                require(isinstance(card, dict) and isinstance(card.get("offer"), dict), "split_offer_unknown")
                offer = card["offer"]
                job["offer_cards"][offer_id] = {
                    "name": offer.get("name"),
                    "affiliate_network_id": offer.get("affiliateNetworkId"),
                    "payout_auto": offer.get("payout", {}).get("isAuto"),
                    "payout_upsell": offer.get("payout", {}).get("isUpsell"),
                    "receipt": receipt,
                }
                self.journal.save(job)
            for cid, snapshot in job["before"].items():
                require(
                    snapshot.get("rotationId") is None and snapshot.get("customRotation"),
                    "split_custom_rotation_required",
                )
                rotation, changes = transform(snapshot["customRotation"], cid, spec)
                job["expected"][cid] = deepcopy(snapshot) | {"customRotation": rotation}
                if not changes:
                    job.setdefault("no_ops", [])
                    if cid not in job["no_ops"]:
                        job["no_ops"].append(cid)
            self.journal.save(job)
            with self.client.state.session() as session:
                guard_unresolved(session)
            self._commands(job)
            if job["commands"] and not portable:
                self.client.state.create_grant(
                    job["write_grant"],
                    authorization_ref=spec["authorization_ref"],
                    actions=["api_read", "api_write"],
                    campaign_ids=spec["campaign_ids"],
                    operation_ids=READS,
                    commands={row["id"]: row["fingerprint"] for row in job["commands"]},
                    **limits,
                )
            job["plan"] = {
                "spec_fingerprint": job["spec_fingerprint"],
                "before": {cid: digest(row) for cid, row in job["before"].items()},
                "expected": {cid: digest(row) for cid, row in job["expected"].items()},
                "commands": [
                    {key: row[key] for key in ("id", "fingerprint", "campaign_ids", "operation_id")}
                    for row in job["commands"]
                ],
                "no_ops": job.get("no_ops", []),
            }
            job["fingerprint"] = digest(job["plan"])
            job["state"] = "prepared" if job["commands"] else "unchanged"
            elapsed(job, "prepare", started)
            self.journal.save(job)
            return self._view(job)

    def _commands(self, job):
        spec = job["spec"]
        changed = [cid for cid in spec["campaign_ids"] if cid not in job.get("no_ops", [])]
        bulk = (
            spec["action"] in {"pause", "unpause"}
            and len(spec["offer_ids"]) == 1
            and spec["scope"] == {"all_paths": True}
        )
        groups = [changed] if bulk and changed else [[cid] for cid in changed]
        for index, campaigns in enumerate(groups):
            command_id = derived(job["id"], "command/" + str(index))
            if bulk:
                operation = "put_v1_campaign_offer_" + spec["action"]
                body = {"campaignIds": [int(cid) for cid in campaigns], "offerId": int(spec["offer_ids"][0])}
                parameters = {}
                expected = {cid: job["expected"][cid] for cid in campaigns}
            else:
                cid = campaigns[0]
                operation = "put_v1_campaign_edit"
                parameters = {"id": cid}
                body = full_body(self.api.catalog, job["before"][cid])
                schema = self.api.catalog.describe(operation)["request_body"]["content"]["application/json"][
                    "schema"
                ]["properties"]["customRotation"]
                from .campaigns import project

                body["customRotation"] = project(
                    self.api.catalog, job["expected"][cid]["customRotation"], schema
                )
                body = self.api._request(operation, path_parameters=parameters, body=body).body
                expected = {cid: updated(job["before"][cid], body)}
            original = self.api.prepare(
                command_id,
                operation,
                path_parameters=parameters,
                body=body,
                _verification={
                    "kind": "campaign_change",
                    "before": {cid: job["before"][cid] for cid in campaigns},
                    "expected": expected,
                    "derived_fields": [],
                    "project_rotation": not bulk,
                },
            )
            previous = next((item for item in job["commands"] if item["id"] == command_id), None)
            require(
                previous is None or previous["fingerprint"] == original["fingerprint"],
                "split_saved_command_conflict",
            )
            if previous is None:
                job["commands"].append(
                    {
                        "id": command_id,
                        "fingerprint": original["fingerprint"],
                        "operation_id": operation,
                        "campaign_ids": campaigns,
                        "state": "prepared",
                    }
                )
            self.journal.save(job)

    def execute(self, job_id, fingerprint):
        with self.journal.lock(job_id):
            job = self._load(job_id)
            require(job.get("fingerprint") == fingerprint, "split_job_fingerprint_mismatch")
            if job["state"] in DONE:
                return self._view(job, replay=True)
            require(job["state"] in {"prepared", "partial", "executing"}, "split_job_not_prepared")
            if self.client.profile.portable and job["state"] == "prepared":
                with self.client.state.session() as session:
                    grant = session.grant(job["write_grant"], "api_write")
                    require(all(grant.get("commands", {}).get(item["id"]) == item["fingerprint"]
                                for item in job["commands"]), "api_command_approval_mismatch")
            started = monotonic()
            job["state"] = "executing"
            self.journal.save(job)
            for item in job["commands"]:
                original = self.api.inspect(item["id"])
                require(original["fingerprint"] == item["fingerprint"], "split_command_fingerprint_mismatch")
                try:
                    sent = monotonic()
                    if original["state"] == "prepared":
                        original = self.api.execute(job["write_grant"], item["id"])
                    elif original["state"] != "succeeded":
                        original = self.api.reconcile(job["read_grant"], item["id"])
                    item["state"] = original["state"]
                    item["business_verified"] = original["business_verified"]
                    item["receipt"] = metadata(original.get("receipt", {}))
                    item["sent_at"] = original.get("sent_at")
                    item["verified_at"] = original.get("verified_at")
                    item["after"] = original.get("verification_result", {}).get("readbacks", {})
                    require(
                        original["state"] == "succeeded" and original["business_verified"],
                        "split_original_outcome_unverified",
                    )
                    job.setdefault("write_seconds", []).append(str(monotonic() - sent))
                except Exception as error:
                    observed = self.api.inspect(item["id"])
                    item["state"] = observed["state"]
                    item["error_code"] = getattr(error, "code", "split_execution_failed")
                    item["after"] = observed.get("verification_result", {}).get("readbacks", {})
                    job.update(state="partial", error_code=item["error_code"])
                    elapsed(job, "execute", started)
                    self.journal.save(job)
                    return self._view(job)
                self.journal.save(job)
            job["state"] = "succeeded"
            job.pop("error_code", None)
            elapsed(job, "execute", started)
            self.journal.save(job)
            return self._view(job)

    def dispatch(self, phase, *, spec=None, job_id=None, fingerprint=None, read_grant_id=None):
        require(phase in {"view", "prepare", "run", "execute", "inspect", "resume"}, "split_phase_invalid")
        if self.client.profile.portable:
            require(phase != "run", "portable_split_requires_prepare_and_approval")
        if phase in {"view", "prepare", "run"}:
            plan = self.prepare(spec, view=phase == "view", read_grant_id=read_grant_id)
            if phase == "run" and plan["state"] in {"prepared", "partial", "executing"}:
                return self.execute(plan["job_id"], plan["fingerprint"])
            return plan
        if phase == "inspect":
            return self.inspect(job_id)
        return self.execute(job_id, fingerprint)
