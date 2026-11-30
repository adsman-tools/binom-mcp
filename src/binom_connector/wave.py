"""An invocation-local Binom identity and fresh read set for exact commands."""

from .domains import require
from .security import json_value
from .state import digest

IDENTITY = "get_v1_license_tracker_id"


class VerifiedWave:
    def __init__(self, api):
        self.api = api
        self.pool = api.client.http.client
        require(self.pool is not None, "binom_wave_requires_http_pool")
        self.proof = None
        self.observed = {}

    def check(self, api):
        require(api.client is self.api.client and api.catalog.sha256 == self.api.catalog.sha256
                and api.client.http.client is self.pool, "binom_wave_binding_changed")

    def identity(self, api, session, grant_id):
        self.check(api)
        grant = session.grant(grant_id, "api_read")
        require(grant["contract_sha256"] == api.catalog.sha256 and IDENTITY in grant["operation_ids"],
                "api_verification_scope_required")
        if self.proof is None:
            self.proof = api._identity(session, grant_id)
        return self.proof

    def bind(self, grant_id):
        with self.api.client.state.session() as session:
            return self.identity(self.api, session, grant_id)

    def effective_read(self, operation, **args):
        receipt = self.api.read(args.pop("grant_id"), operation, **args)
        raw = self.api.objects.get(receipt["result_ref"]["ref"], kind="result")["body"]
        return json_value(raw), {
            key: receipt[key] for key in ("request_id", "result_ref", "fetched_at", "http_status")
        }

    def record_before(self, operation, params, value, proof):
        self.check(self.api)
        request = self.api._request(operation, **params)
        self.observed[(operation, digest(request.original))] = (value, proof)

    def take_before(self, api, operation, params):
        self.check(api)
        request = api._request(operation, **params)
        return self.observed.pop((operation, digest(request.original)), None)
