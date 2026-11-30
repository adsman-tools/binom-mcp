import re
import ssl
from contextlib import nullcontext
from threading import Lock
from time import perf_counter
from uuid import uuid4

import httpx

from . import __version__
from ._deployment import legacy_status
from .codec import json_bytes
from .errors import ConnectorError
from .http_session import HttpSessions
from .portable_catalog import portable_catalog
from .portable_scope import authorize_read, authorize_write_targets
from .portable_scope import campaign_ids as portable_campaign_ids
from .reports import declared_report_body, page, query, report_body, report_params, report_scope
from .scoped_catalog import (
    IDENTITY,
    REPORT_FIELDS,
    REPORT_GET,
    REPORT_POST,
    check_report_scope,
    scoped_catalog,
)
from .security import FileSecretProvider, clean, identifier, json_value, operation_id
from .state import StateStore, digest, now, require_active_grant

PREFIX = "/public/api/v1"
GUIDE_RESOURCE = "binom_connector/data/guide.md"
STATIC = {"identity": "/license/tracker_id", "role": "/user/role", "info": "/settings/info",
          "stats_settings": "/settings/stats", "columns": "/columns"}
MAX_RESPONSE = 4 * 1024 * 1024


class ProfileCatalog:
    """One checked catalog for the lifetime of a selected non-legacy profile."""

    def __init__(self, profile):
        self.profile = profile
        self._cached = None
        self._lock = Lock()

    def get(self, profile, pin):
        if profile != self.profile:
            raise ConnectorError("profile_changed_restart_required")
        build = portable_catalog if profile.portable else scoped_catalog
        with self._lock:
            self._cached = build(profile, pin, cached=self._cached)
            return self._cached


class BinomClient:
    def __init__(self, profile, *, transport=None, catalog_cache=None):
        self.profile = profile
        self.secrets = FileSecretProvider(profile)
        self._profile_catalog = None if profile.legacy else catalog_cache or ProfileCatalog(profile)
        self.state = StateStore(profile.store_directory, binding=profile.binding,
                                verify_binding=None if profile.legacy else self.secrets.read, catalog=self.catalog,
                                portable=profile.portable)
        self.transport = transport
        self.http = HttpSessions(transport, timeout=None if profile.legacy else httpx.Timeout(20.0, connect=10.0))

    def catalog(self, contract_sha256=None):
        from .catalog import ApiCatalog

        if self.profile.legacy:
            return ApiCatalog(contract_sha256)
        return self._profile_catalog.get(self.profile, contract_sha256)

    def status(self, grant_id=None, *, mcp_tools=None):
        from .mcp_server import build

        if mcp_tools is None:
            mcp_tools = build(client=self).registered_tool_count()
        if not self.profile.legacy:
            return self.scoped_status(grant_id, mcp_tools)
        result = legacy_status(self, mcp_tools, client_file=__file__)
        if grant_id:
            with self.state.session() as s:
                g = s.data["grants"].get(operation_id(grant_id))
                if not g:
                    raise ConnectorError("grant_not_found")
                result["grant"] = grant_view(g)
        return result

    def scoped_status(self, grant_id, mcp_tools):
        try:
            catalog = self.catalog()
            contract = {"state": "compatible_export", "sha256": catalog.sha256, "source": self.profile.origin + "/api/doc",
                        "provenance": "owner_export"}
            if self.profile.portable:
                contract.update(compatible_operations=len(catalog.shapes), disabled_operations=len(catalog.disabled))
            else:
                contract.update(operation_shapes=catalog.shapes.copy(), disabled_operations=catalog.disabled.copy())
        except ConnectorError as exc:
            contract = {"state": exc.code}
        try:
            self.secrets.read()
            credential = "available"
        except ConnectorError as exc:
            credential = exc.code
        result = {"version": __version__, "origin": self.profile.origin, "access": self.profile.access,
                  "profile_state": "configured", "credential_state": credential, "provider_requests": 0,
                  "tracker_id": self.profile.tracker_id,
                  "binding_state": "bound" if self.profile.tracker_id else "tracker_binding_required",
                  "contract": contract, "mcp_tools": mcp_tools, "documentation": GUIDE_RESOURCE}
        if grant_id:
            with self.state.session() as session:
                grant = session.data["grants"].get(operation_id(grant_id))
                if not grant or grant.get("binding") != self.profile.binding:
                    raise ConnectorError("grant_not_found")
                result["grant"] = grant_view(grant)
        return result

    def _request(self, grant_id, method, path, *, params=(), body=None, action="read", campaign_id=None,
                 session=None, observation=None, command_id=None):
        if session is None:
            with self.state.session() as s:
                return self._request(grant_id, method, path, params=params, body=body, action=action,
                                     campaign_id=campaign_id, session=s, observation=observation,
                                     command_id=command_id)
        reads = set(STATIC.values()) | {"/stats/campaign", "/report/campaign",
                                       "/report/campaign/groupings", "/report/campaign/groupings/multiple",
                                       "/campaign/short/info"}
        read_entity = re.fullmatch(r"/(?:campaign|traffic_source)/[A-Za-z0-9_-]{1,128}(?:/link)?", path)
        write = re.fullmatch(r"/campaign/[A-Za-z0-9_-]{1,128}/rename", path)
        if not ((method == "GET" and action == "read" and (path in reads or read_entity))
                or (method == "POST" and action == "read" and path == "/report/campaign" and isinstance(body, dict))
                or (method == "PUT" and action == "rename" and write
                    and isinstance(body, dict) and set(body) == {"name"})):
            raise ConnectorError("unsupported_operation")
        if self.profile.portable and path not in {STATIC["identity"], "/report/campaign"} and action == "read":
            catalog = self.catalog()
            request = catalog.direct_get(path, params)
            if catalog.policy[request.operation_id]["private_output"]:
                raise ConnectorError("api_private_result_requires_declared_read")
            grant = session.grant(grant_id, "api_read")
            if request.operation_id not in grant.get("operation_ids", ()):
                raise ConnectorError("api_operation_scope_denied")
            if sorted(request.params) != sorted(params):
                raise ConnectorError("api_direct_parameter_mismatch")
            self.authorize_portable(grant, request)
            self.ensure_identity(session, grant)
            # Keep the original typed report receipt format used by cost reconciliation.
            receipt, secret = self._exchange(session, grant, "GET", path, params=params)
            if observation is not None:
                observation["request_id"] = receipt["request_id"]
            return json_value(receipt["body"]), secret
        g = session.grant(grant_id, action, campaign_id)
        if not self.profile.legacy:
            if method == "GET" and action == "read" and path == STATIC["identity"]:
                result, secret = self.scoped_identity(session, g)
                return self.checked_identity(result), secret
            if path != "/report/campaign" or action != "read":
                raise ConnectorError("grant_campaign_scope_required")
            fields = report_fields(params) if method == "GET" else body
            self.authorize_report(g, fields, REPORT_GET if method == "GET" else REPORT_POST)
            self.ensure_identity(session, g)
        result, secret = self._exchange(session, g, method, path, params=params, body=body, command_id=command_id)
        if observation is not None:
            observation["request_id"] = result["request_id"]
        return (None if method == "PUT" else json_value(result["body"])), secret

    def authorize_portable(self, grant, request):
        catalog = self.catalog(grant.get("contract_sha256"))
        if request.contract_sha256 != grant.get("contract_sha256"):
            raise ConnectorError("api_contract_grant_mismatch")
        policy = catalog.policy.get(request.operation_id)
        if not policy or (policy["method"], policy["effect"]) != (request.method, request.effect):
            raise ConnectorError("api_operation_scope_denied")
        if request.effect in {"read", "sensitive_read"}:
            authorize_read(request, grant)
        else:
            authorize_write_targets(request, grant)

    def declared(self, session, grant_id, request, *, command_id=None):
        """Internal declared exchange. Never accepts caller URLs/headers or unapproved command bodies."""
        if not self.profile.legacy and not self.profile.portable and request.effect != "read":
            raise ConnectorError("scoped_grant_read_only")
        if request.effect in {"read", "sensitive_read"}:
            g = session.grant(grant_id, "api_read")
            if request.operation_id not in g.get("operation_ids", []):
                raise ConnectorError("api_operation_scope_denied")
        else:
            g = session.grant(grant_id, "api_write")
            op = session.data["operations"].get(command_id, {})
            expected = digest({"operation_id": request.operation_id, "request": request.original,
                               "contract_sha256": request.contract_sha256})
            if (op.get("kind") != "api" or op.get("state") != "sending"
                    or op.get("request_hash") != expected
                    or g.get("commands", {}).get(command_id) != op.get("fingerprint")):
                raise ConnectorError("api_command_approval_mismatch")
        if g.get("contract_sha256") != request.contract_sha256:
            raise ConnectorError("api_contract_grant_mismatch")
        if self.profile.portable:
            self.authorize_portable(g, request)
            if request.operation_id == IDENTITY:
                return self.scoped_identity(session, g)
            self.ensure_identity(session, g)
        elif not self.profile.legacy:
            if request.operation_id == IDENTITY and request.method == "GET" and request.path == STATIC["identity"]:
                return self.scoped_identity(session, g)
            expected = {REPORT_GET: "GET", REPORT_POST: "POST"}
            if request.path != "/report/campaign" or expected.get(request.operation_id) != request.method:
                raise ConnectorError("grant_campaign_scope_required")
            fields = report_fields(request.params) if request.method == "GET" else request.body
            self.authorize_report(g, fields, request.operation_id)
            self.ensure_identity(session, g)
        kwargs = {}
        if request.content_type == "application/json":
            kwargs = {"content": request.json_bytes(), "content_type": "application/json"}
        elif request.content_type == "multipart/form-data":
            from .private_objects import PrivateObjects
            objects = PrivateObjects(self)
            uploaded = {}
            for name, ref in request.files.items():
                file = objects.get(ref, kind="file")
                if self.secrets.read().encode() in file["body"]:
                    raise ConnectorError("credential_in_request_parameters")
                uploaded[name] = (file["filename"], file["body"], file["content_type"])
            # Always use multipart, including a declaration with no selected file field.
            fields = {k: "" if v is None else json_bytes(v).decode() if not isinstance(v, str) else v
                      for k, v in request.body.items()}
            kwargs = {"data": fields, "files": uploaded}
        result, secret = self._exchange(session, g, request.method, request.path, params=request.params,
            record_path=request.operation_id, request_hash=digest(request.original), command_id=command_id, **kwargs)
        return result, secret

    def _exchange(self, session, g, method, path, *, params=(), body=None, content=None,
                  content_type=None, data=None, files=None, record_path=None, request_hash=None, command_id=None):
        if self.profile.ca_file is not None and self.http.verify is True:
            try:
                self.http.verify = ssl.create_default_context(cafile=str(self.profile.ca_file))
            except (OSError, ValueError):
                raise ConnectorError("profile_ca_unavailable") from None

        def check_dispatch():
            try:
                require_active_grant(g)
            except ConnectorError as exc:
                record.update(state="not_sent", error_code=exc.code, bytes=0, refused_at=now().isoformat())
                raise

        read_lock = getattr(session, "configuration_read_lock", None)
        with read_lock or nullcontext():
            self.http.check()
            secret = self.secrets.read()
            def includes_secret(value):
                if isinstance(value, str):
                    return secret in value
                if isinstance(value, dict):
                    return any(includes_secret(k) or includes_secret(v) for k, v in value.items())
                if isinstance(value, (list, tuple)):
                    return any(includes_secret(v) for v in value)
                return False
            if (includes_secret(path) or includes_secret(params) or includes_secret(body)
                    or content is not None and secret.encode() in content or includes_secret(data)):
                raise ConnectorError("credential_in_request_parameters")
            record = {"id": str(uuid4()), "grant_id": g["id"], "method": method, "path": record_path or path,
                      "query_hash": request_hash or digest(params), "body_hash": request_hash or digest(body),
                      "state": "reserved", "started_at": now().isoformat(), "reserved_bytes": 0}
            if command_id:
                record["command_id"] = command_id
            try:
                check_dispatch()
            except ConnectorError:
                session.data.setdefault("request_refusals", []).append(record)
                if command_id is None:
                    session.save()
                raise
            if g["remaining_requests"] < 1 or g["remaining_bytes"] < 1:
                raise ConnectorError("grant_exhausted")
            allowance = min(MAX_RESPONSE, g["remaining_bytes"])
            record["reserved_bytes"] = allowance
            session.data["requests"].append(record)
            g["remaining_requests"] -= 1
            g["remaining_bytes"] -= allowance
            save_started = perf_counter()
            session.save()  # A failed save prevents the HTTP call.
            record["reservation_save_seconds"] = round(perf_counter() - save_started, 6)
            record["session_entry_seconds"] = getattr(session, "lock_wait_seconds", 0.)
            session.lock_wait_seconds = 0.
            reserved = record
            if read_lock is not None:
                record = record.copy()  # Worker owns response fields until the journal is updated.
        request_content = content
        content = bytearray()
        over_limit = False
        try:
            headers = {"api-key": secret, "Cache-Control": "no-cache", "Pragma": "no-cache"}
            if content_type:
                headers["Content-Type"] = content_type
            wire = {"content": request_content} if request_content is not None else {"json": body}
            if data is not None or files is not None:
                wire = {"data": data, "files": files}
            # The internal profile keeps its existing transport timing.
            with self.http.stream(record, method, self.profile.origin + PREFIX + path,
                                  before_send=check_dispatch, params=params, headers=headers, **wire) as response:
                for chunk in response.iter_bytes(chunk_size=min(65536, allowance + 1)):
                    if len(content) + len(chunk) > allowance:
                        record["state"] = "response_too_large"
                        over_limit = True
                        raise ConnectorError("response_too_large")
                    content.extend(chunk)
            record.update(state="received", http_status=response.status_code, bytes=len(content))
            save_started = perf_counter()
            record["observation"] = self.state.save_observation(record, bytes(content))
            record["observation_save_seconds"] = round(perf_counter() - save_started, 6)
            if not 200 <= response.status_code < 300:
                if not self.profile.legacy and path == "/report/campaign" and response.status_code in (401, 403):
                    raise ConnectorError("report_permission_denied", http_status=response.status_code)
                raise ConnectorError("provider_http_error", http_status=response.status_code)
            cache = response.headers.get("cf-cache-status", "").upper()
            age = response.headers.get("age", "0")
            if method == "GET" and (cache in {"HIT", "STALE", "UPDATING"}
                    or re.fullmatch(r"[0-9]{1,12}", age) and int(age) > 0):
                raise ConnectorError("provider_response_cached")
            record["freshness_accepted"] = True
            response_type = response.headers.get("content-type", "application/octet-stream").split(";")[0]
            if not re.fullmatch(r"[A-Za-z0-9.+_-]+/[A-Za-z0-9.+_-]+", response_type):
                response_type = "application/octet-stream"
            record["content_type"] = response_type
        except httpx.HTTPError:
            record["state"] = "transport_unknown"
            raise ConnectorError("provider_transport_error") from None
        finally:
            # Reservations are settled only in their original grant; a crashed process retains them.
            with read_lock or nullcontext():
                if record["state"] == "not_sent":
                    # Keep the reason without counting it in dispatch history or recovery.
                    session.data["requests"].remove(reserved)
                    session.data.setdefault("request_refusals", []).append(record)
                    g["remaining_requests"] += 1
                elif read_lock is not None:
                    reserved.update(record)
                g["remaining_bytes"] += 0 if over_limit else allowance - min(allowance, len(content))
                # Command callers save a proved refusal together with the restored command state.
                if record["state"] != "not_sent" or command_id is None:
                    session.save()
        return {"body": bytes(content), "http_status": record["http_status"],
                "content_type": response_type, "request_id": record["id"]}, secret

    def _read(self, grant_id, path, params=(), *, session=None):
        value, secret = self._request(grant_id, "GET", path, params=params, session=session)
        return {"source": "binom", "origin": self.profile.origin, "fetched_at": now().isoformat(),
                "tracker_id": self.profile.tracker_id,
                "data": clean(value, secret, mask_url_key=not self.profile.legacy), "fresh": True}

    def identity(self, grant_id, *, _session=None):
        value, _ = self._request(grant_id, "GET", STATIC["identity"], session=_session)
        identity = operation_id(value)
        if self.profile.tracker_id and identity != self.profile.tracker_id:
            raise ConnectorError("tracker_identity_mismatch")
        return {"source": "binom", "origin": self.profile.origin, "fetched_at": now().isoformat(),
                "data": {"tracker_id": identity}, "fresh": True}

    def checked_identity(self, result):
        observed = json_value(result["body"])
        if isinstance(observed, dict):
            observed = observed.get("trackerId")
        try:
            identity = operation_id(observed)
        except ConnectorError:
            raise ConnectorError("tracker_identity_response_invalid") from None
        if self.profile.tracker_id and identity != self.profile.tracker_id:
            raise ConnectorError("tracker_identity_mismatch")
        return identity

    def scoped_identity(self, session, grant):
        catalog = self.catalog(grant.get("contract_sha256"))
        if grant.get("contract_sha256") != catalog.sha256:
            raise ConnectorError("api_contract_grant_mismatch")
        try:
            result, secret = self._exchange(session, grant, "GET", STATIC["identity"], record_path=IDENTITY)
        except ConnectorError as exc:
            if exc.code == "provider_http_error" and exc.details.get("http_status") in (401, 403):
                raise ConnectorError("tracker_identity_permission_denied",
                                     http_status=exc.details["http_status"]) from None
            raise
        self.checked_identity(result)
        session.identity_verified = True
        return result, secret

    def ensure_identity(self, session, grant):
        if not session.identity_verified:
            self.scoped_identity(session, grant)

    def authorize_report(self, grant, fields, operation):
        if not self.profile.tracker_id:
            raise ConnectorError("tracker_binding_required")
        if (not isinstance(fields, dict) or fields.get("datePreset") != "custom_time"
                or not self.profile.portable and fields.keys() - REPORT_FIELDS):
            raise ConnectorError("scoped_report_fields_invalid")
        key, groups = ("ids[]", "groupings[]") if operation == REPORT_GET else ("ids", "groupings")
        targets = (portable_campaign_ids(fields.get(key)) if self.profile.portable
                   else check_report_scope(fields.get(key), fields.get(groups)))
        if not targets <= set(grant["campaign_ids"]):
            raise ConnectorError("grant_target_denied")
        catalog = self.catalog(grant.get("contract_sha256"))
        if grant.get("contract_sha256") != catalog.sha256:
            raise ConnectorError("api_contract_grant_mismatch")
        if operation not in catalog.operations:
            raise ConnectorError("report_post_contract_unsupported")

    def check_scoped_report(self, session, grant, parameters, method):
        if not self.profile.legacy:
            fields = report_fields(parameters) if method == "GET" else report_body(parameters)
            self.authorize_report(session.grant(grant), fields, REPORT_GET if method == "GET" else REPORT_POST)

    def settings(self, grant_id, kind="info"):
        if kind not in STATIC or kind == "identity":
            raise ConnectorError("unsupported_settings")
        return self._read(grant_id, STATIC[kind])

    def get_campaign(self, grant_id, campaign_id):
        return self._read(grant_id, "/campaign/" + identifier(campaign_id))

    def campaign_catalog(self, grant_id, *, limit=50, offset=0):
        if type(limit) is not int or not 1 <= limit <= 1000 or type(offset) is not int or offset < 0:
            raise ConnectorError("invalid_page")
        return self._read(grant_id, "/campaign/short/info", [("limit", str(limit)),
                                                           ("offset", str(offset))]) | {
            "coverage": "short_catalog; not equivalent to status=all statistics"}

    def campaign_link(self, grant_id, campaign_id):
        return self._read(grant_id, "/campaign/" + identifier(campaign_id) + "/link")

    def traffic_source(self, grant_id, source_id):
        return self._read(grant_id, "/traffic_source/" + identifier(source_id))

    def groupings(self, grant_id, campaign_ids):
        if not campaign_ids or len(campaign_ids) > 100:
            raise ConnectorError("invalid_campaign_scope")
        ids = [identifier(i) for i in campaign_ids]
        if len(ids) == 1:
            return self._read(grant_id, "/report/campaign/groupings", [("campaignId", ids[0])])
        return self._read(grant_id, "/report/campaign/groupings/multiple", [("ids[]", i) for i in ids])

    def campaign_stats(self, grant_id, *, date_from, date_to, timezone, limit=50, offset=0,
                       sort_column="clicks", sort_type="desc", status="all"):
        if status not in {"all", "active", "with_traffic", "deleted"}:
            raise ConnectorError("invalid_status")
        params = query(date_from, date_to, timezone, limit=limit, offset=offset,
                       sort_column=sort_column, sort_type=sort_type) + [("status", status)]
        observation = {}
        value, secret = self._request(grant_id, "GET", "/stats/campaign", params=params,
                                      observation=observation if self.profile.portable else None)
        return clean(page(value, "stats", limit=limit, offset=offset), secret) | {
            "source": "binom", "origin": self.profile.origin, "tracker_id": self.profile.tracker_id,
            "scope": dict(params), "fetched_at": now().isoformat(), **observation}

    def campaign_report(self, grant_id, campaign_ids, groupings, *, date_from, date_to, timezone,
                        limit=50, offset=0, sort_column="clicks", sort_type="desc", http_method="GET",
                        filters=None, time_basis=None, _session=None):
        params = report_params(campaign_ids, groupings, date_from=date_from, date_to=date_to,
                               timezone=timezone, limit=limit, offset=offset,
                               sort_column=sort_column, sort_type=sort_type, filters=filters,
                               http_method=http_method, time_basis=time_basis)
        observation = {}
        with self.state.session() if _session is None else nullcontext(_session) as session:
            self.check_scoped_report(session, grant_id, params, http_method)
            body = None
            if http_method == "POST":
                sha = session.grant(grant_id).get("contract_sha256")
                body = declared_report_body(params, sha, catalog=self.catalog(sha) if not self.profile.legacy else None)
            value, secret = self._request(grant_id, http_method, "/report/campaign",
                                          params=params if http_method == "GET" else (), body=body, session=session,
                                          observation=observation if self.profile.portable else None)
        return clean(page(value, "report", limit=limit, offset=offset), secret,
                     mask_url_key=not self.profile.legacy) | {
            "source": "binom", "origin": self.profile.origin, "tracker_id": self.profile.tracker_id,
            "scope": {"parameters": params}, "fetched_at": now().isoformat(), "http_method": http_method,
            **report_scope(params), **observation}


def grant_view(grant):
    return {key: grant[key] for key in ("id", "expires_at", "remaining_requests", "remaining_bytes",
                                        "actions", "campaign_ids", "operation_ids", "commands", "contract_sha256",
                                        "wide_reads", "read_paths")
            if key in grant}


def report_fields(params):
    fields = {}
    for name, value in params:
        if name in {"ids[]", "groupings[]"}:
            fields.setdefault(name, []).append(value)
        elif name in fields:
            raise ConnectorError("scoped_report_fields_invalid")
        else:
            fields[name] = value
    return fields
