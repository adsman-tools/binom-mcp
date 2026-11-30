"""Fixed effects over the compatible report operations of a user-supplied schema."""

import hashlib
import json
import re
from pathlib import Path

from .catalog import ApiCatalog
from .errors import ConnectorError

IDENTITY = "get_v1_license_tracker_id"
REPORT_GET = "get_v1_report"
REPORT_POST = "post_v1_report_post"
ROUTES = {
    IDENTITY: ("get", "/public/api/v1/license/tracker_id", "Read the tracker identity"),
    REPORT_GET: ("get", "/public/api/v1/report/{page}", "Read a page of a scoped campaign report"),
    REPORT_POST: ("post", "/public/api/v1/report/{page}", "Read a scoped campaign report with explicit attribution"),
}
GROUPINGS = frozenset({"campaign", "days", "weeks", "month", "geoCountry", "deviceType", "browserName", "osName"})
REPORT_FIELDS = frozenset({
    "ids", "ids[]", "groupings", "groupings[]", "datePreset", "dateFrom", "dateTo",
    "timezone", "sortColumn", "sortType", "limit", "offset", "timeBasis",
})
ANNOTATIONS = frozenset({"description", "summary", "examples", "example", "title", "default"})
NAMED_ENTRIES = frozenset({"properties", "patternProperties", "schemas", "$defs", "definitions"})
MAX_SCHEMA_BYTES = 8 * 1024 * 1024

# Hashes cover selected operation shapes with local references resolved.
COMPATIBLE = {
    IDENTITY: frozenset({"f0c6ae04e0e967733c41a932459c1ac27796a71ca17acf614ace80c9749a5676"}),
    REPORT_GET: frozenset({
        "4b608bde4aeebc6b2bdc0bfccfb4f68a5b3761075dc3646f4ba09d84c5feda8e",
        "bd4c52157d30cc7538320d52f4fd49fa9f38cd2532485d906d0b1b479241405a",
    }),
    REPORT_POST: frozenset({"463231eb034dcb7d9ddb316e9bb853e54343d307ae02b11360d4bf8e92121a4c"}),
}


def schema_bytes(path):
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_SCHEMA_BYTES + 1)
    except FileNotFoundError:
        raise ConnectorError("api_contract_file_required") from None
    except OSError:
        raise ConnectorError("api_contract_file_invalid") from None
    if len(raw) > MAX_SCHEMA_BYTES:
        raise ConnectorError("api_contract_file_too_large")
    return raw


def decode_document(raw):
    try:
        doc = json.loads(raw)
        if isinstance(doc, dict) and "openapi" not in doc and "spec" in doc:
            doc = doc["spec"]
            if isinstance(doc, str):
                doc = json.loads(doc)
    except (ValueError, RecursionError):
        raise ConnectorError("api_contract_file_invalid") from None
    if not isinstance(doc, dict) or doc.get("openapi") not in ("3.0.0", "3.0.1", "3.0.2", "3.0.3", "3.1.0"):
        raise ConnectorError("api_contract_not_supported")
    return doc


def document_from_file(path):
    raw = schema_bytes(path)
    return decode_document(raw), hashlib.sha256(raw).hexdigest()


def pinned_catalog(profile, pin, kind, cached):
    # Verify these bytes before parsing or returning a previously checked catalog.
    # File metadata can match even after an in-place rewrite.
    raw = schema_bytes(profile.schema_file)
    sha = hashlib.sha256(raw).hexdigest()
    if sha != profile.schema_sha256 or pin not in (None, sha):
        raise ConnectorError("api_contract_pin_changed")
    if type(cached) is kind and cached.sha256 == sha:
        return cached
    return kind(decode_document(raw), sha)


def resolved(document, node, *, budget, depth=0, refs=frozenset(), named_entries=False):
    budget[0] -= 1
    if depth > 36 or budget[0] < 0:
        raise ConnectorError("api_contract_reference_invalid")
    if isinstance(node, list):
        return [resolved(document, item, budget=budget, depth=depth + 1, refs=refs) for item in node]
    if not isinstance(node, dict):
        return node
    if "$ref" in node and not named_entries:
        ref = node["$ref"]
        if (not isinstance(ref, str) or not ref.startswith("#/components/") or ref in refs
                or node.keys() - ANNOTATIONS - {"$ref"}):
            raise ConnectorError("api_contract_reference_invalid")
        try:
            target = document
            for part in ref[2:].split("/"):
                target = target[part.replace("~1", "/").replace("~0", "~")]
        except (KeyError, TypeError):
            raise ConnectorError("api_contract_reference_invalid") from None
        return resolved(document, target, budget=budget, depth=depth + 1, refs=refs | {ref})
    return {key: resolved(document, value, budget=budget, depth=depth + 1, refs=refs,
                          named_entries=not named_entries and key in NAMED_ENTRIES)
            for key, value in sorted(node.items()) if named_entries or key not in ANNOTATIONS}


def operation_shape(document, key):
    verb, path, _ = ROUTES[key]
    endpoint = document.get("paths", {}).get(path, {})
    if verb not in endpoint:
        return None
    operation = endpoint[verb]
    combined = endpoint.get("parameters", []) + operation.get("parameters", [])
    budget = [20000]
    parameters = resolved(document, combined, budget=budget)
    if len(parameters) != len({(part["in"], part["name"]) for part in parameters}):
        raise ConnectorError("api_contract_not_supported")
    result = {
        "parameters": sorted(parameters, key=lambda part: (part["in"], part["name"])),
        "requestBody": resolved(document, operation.get("requestBody", {}), budget=budget),
        "responses": {"200": resolved(document, operation["responses"]["200"], budget=budget)},
    }
    fingerprint = hashlib.sha256(json.dumps(result, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return result, fingerprint


def scoped_catalog(profile, contract_sha256=None, *, cached=None):
    return pinned_catalog(profile, contract_sha256, ScopedCatalog, cached)


class ScopedCatalog(ApiCatalog):
    def __init__(self, document=None, sha=None):
        self.sha256 = sha
        self.document = {}
        self.components = {}
        self.validation_overrides = []
        self.operations = {}
        self.policy = {}
        self.shapes = {}
        self.disabled = {}
        for key, (verb, path, title) in ROUTES.items():
            payload = {}
            if document is not None:
                try:
                    observed = operation_shape(document, key)
                except (KeyError, TypeError, AttributeError, RecursionError):
                    raise ConnectorError("api_contract_file_invalid") from None
                if observed is None or observed[1] not in COMPATIBLE[key]:
                    if key == REPORT_POST:
                        self.disabled[key] = "not_declared" if observed is None else "unrecognized_shape"
                        continue
                    raise ConnectorError("api_contract_not_supported", operation_id=key)
                payload, self.shapes[key] = observed
            self.operations[key] = {"path": path, "method": verb.upper(), "path_parameters": [],
                                    "declaration": payload | {"summary": title}}
            self.policy[key] = {"method": verb.upper(), "path": path, "effect": "read", "family": "report",
                                "private_output": False,
                                "scope": "tracker_identity" if key == IDENTITY else "explicit_campaign_ids"}

    def list(self, **kwargs):
        return super().list(**kwargs) | {"contract_state": "compatible_export" if self.sha256 else "schema_required"}

    def describe(self, key):
        return super().describe(key) | {"contract_state": "compatible_export" if self.sha256 else "schema_required"}

    def build(self, key, *, path_parameters=None, query=None, body=None, files=None, resolve_secret=None):
        if not self.sha256:
            raise ConnectorError("api_contract_file_required")
        self._get(key)
        if key == IDENTITY:
            if any(item not in (None, {}) for item in (path_parameters, query, body, files)):
                raise ConnectorError("api_parameters_invalid")
        else:
            if path_parameters != {"page": "campaign"} or files not in (None, {}):
                raise ConnectorError("grant_campaign_scope_required")
            fields = query if key == REPORT_GET else body
            if (not isinstance(fields, dict) or set(fields) - REPORT_FIELDS
                    or (key == REPORT_GET and body is not None) or (key == REPORT_POST and query not in (None, {}))):
                raise ConnectorError("scoped_report_fields_invalid")
            ids = fields.get("ids[]" if key == REPORT_GET else "ids")
            groupings = fields.get("groupings[]" if key == REPORT_GET else "groupings")
            check_report_scope(ids, groupings)
        return super().build(key, path_parameters=path_parameters, query=query, body=body, files=files)


def check_report_scope(ids, groupings):
    if (not isinstance(ids, list) or not 1 <= len(ids) <= 100
            or any(type(value) not in (int, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", str(value)) for value in ids)
            or len({str(value) for value in ids}) != len(ids)):
        raise ConnectorError("grant_campaign_scope_required")
    if (not isinstance(groupings, list) or not 1 <= len(groupings) <= 4
            or any(not isinstance(key, str) or key not in GROUPINGS for key in groupings)
            or len(set(groupings)) != len(groupings)):
        raise ConnectorError("scoped_report_grouping_not_supported")
    return {str(value) for value in ids}
