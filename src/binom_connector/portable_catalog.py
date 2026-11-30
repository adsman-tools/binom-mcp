"""Effect and shape checks for an OpenAPI document supplied by the tracker owner."""

import hashlib
import json
import re
from copy import deepcopy
from functools import lru_cache
from pathlib import Path

from .catalog import ApiCatalog, normalized
from .errors import ConnectorError
from .scoped_catalog import ANNOTATIONS, IDENTITY, NAMED_ENTRIES, REPORT_GET, pinned_catalog
from .scoped_catalog import document_from_file as document_from_file

INDEX_FILE = Path(__file__).with_name("portable_operations.json")
COMPONENT_PREFIX = "#/components/"
COMPONENT_KINDS = frozenset({"schemas", "parameters"})
DROP = ANNOTATIONS | {"externalDocs", "deprecated"}
VISITOR_OUTPUTS = frozenset({"get_v1_click_info", "get_v1_clicklog_by_id", "get_v1_clicklog_get_clicks"})


def shape_value(value, refs, *, named=False, depth=0):
    if depth > 64:
        raise ConnectorError("api_contract_reference_invalid")
    if isinstance(value, list):
        return [shape_value(item, refs, depth=depth + 1) for item in value]
    if not isinstance(value, dict):
        return value
    if "$ref" in value and not named:
        ref = value["$ref"]
        parts = ref[len(COMPONENT_PREFIX):].split("/") if isinstance(ref, str) else ()
        if (not isinstance(ref, str) or not ref.startswith(COMPONENT_PREFIX) or len(parts) != 2
                or parts[0] not in COMPONENT_KINDS or set(value) - DROP - {"$ref"}):
            raise ConnectorError("api_contract_reference_invalid")
        refs.add((parts[0], parts[1].replace("~1", "/").replace("~0", "~")))
    return {key: shape_value(item, refs, named=not named and key in NAMED_ENTRIES, depth=depth + 1)
            for key, item in value.items() if named or (key not in DROP and not key.startswith("x-"))}


def operation_shape(document, key, method, path):
    endpoint = document["paths"].get(path, {})
    operation = endpoint.get(method.lower())
    if not operation or operation.get("operationId") != key:
        return None
    refs = set()
    parameters = shape_value(endpoint.get("parameters", []) + operation.get("parameters", []), refs)
    declarations = {
        "parameters": parameters,
        "requestBody": shape_value(operation.get("requestBody", {}), refs),
        "responses": shape_value({status: value for status, value in operation.get("responses", {}).items()
                                  if isinstance(status, str) and status.startswith("2")}, refs),
    }
    components, seen, source = {}, set(), document.get("components", {})
    while refs - seen:
        if len(refs) > 512:
            raise ConnectorError("api_contract_reference_invalid")
        for kind, name in sorted(refs - seen):
            components.setdefault(kind, {})[name] = shape_value(source[kind][name], refs)
            seen.add((kind, name))
    fingerprint = hashlib.sha256(json.dumps([declarations, components], sort_keys=True,
                                            separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    return declarations, components, fingerprint


@lru_cache(maxsize=1)
def known_operations():
    return json.loads(INDEX_FILE.read_bytes())


def portable_catalog(profile, pin=None, *, cached=None):
    return pinned_catalog(profile, pin, PortableCatalog, cached)


class PortableCatalog(ApiCatalog):
    protected_urls = True

    def __init__(self, document=None, sha=None):
        self.sha256 = sha
        self.operations, self.policy, self.shapes, self.disabled = {}, {}, {}, {}
        components = {}
        for key, contract in known_operations().items():
            method, path = contract["method"], contract["path"]
            declaration = {}
            if document is not None:
                try:
                    result = operation_shape(document, key, method, path)
                except (ConnectorError, AttributeError, KeyError, TypeError, ValueError, RecursionError):
                    result = (None, None, None)
                if result is None or result[2] not in contract["shapes"]:
                    self.disabled[key] = "not_declared" if result is None else "unrecognized_shape"
                    continue
                declaration, referenced, self.shapes[key] = result
                for kind, values in referenced.items():
                    components.setdefault(kind, {}).update(values)
            self.policy[key] = {name: deepcopy(value) for name, value in contract.items() if name != "shapes"}
            if key in VISITOR_OUTPUTS:
                self.policy[key]["private_output"] = True
            self.operations[key] = {"path": path, "method": method, "declaration": declaration, "path_parameters": []}
        if document is not None and not {IDENTITY, REPORT_GET} <= self.operations.keys():
            raise ConnectorError("api_contract_not_supported", missing=sorted({IDENTITY, REPORT_GET} - self.operations.keys()))
        self.document = {"components": components}
        self.components = {"schemas": {
            name: normalized(schema) for name, schema in components.get("schemas", {}).items()
        }}
        self.validation_overrides = []
        self.apply_dto_compatibility()

    def apply_dto_compatibility(self):
        source, validated = self.document["components"].get("schemas", {}), self.components["schemas"]
        batch = source.get("batchUpdateCost")
        if batch and batch["properties"]["tasks"]["items"].get("allOf"):
            extra, base_ref = batch["properties"]["tasks"]["items"]["allOf"]
            if base_ref != {"$ref": "#/components/schemas/updateCost"}:
                raise ConnectorError("api_contract_not_supported")
            base = deepcopy(source["updateCost"])
            base["properties"].update(deepcopy(extra["properties"]))
            base["required"] = sorted(set(base.get("required", [])) | set(extra.get("required", [])))
            batch["properties"]["tasks"]["items"] = base
            validated["batchUpdateCost"] = normalized(batch)
            self.validation_overrides.append("Equivalent flattening of the cost-task DTO inheritance.")
        for name in ("campaignSettings", "campaignSettingsData"):
            if name in validated:
                validated[name]["properties"]["ea"] = {"anyOf": [{"type": "integer"}, {"type": "null"}]}
        if "criterion" in validated:
            criterion = validated["criterion"]
            criterion["properties"]["operator"]["enum"].append("not")
            criterion["allOf"] = [{
                "if": {"properties": {"operator": {"const": "not"}}, "required": ["operator"]},
                "then": {"properties": {"type": {"const": "country"}}, "required": ["type"]},
            }]

    def list(self, **kwargs):
        return super().list(**kwargs) | {"contract_state": "compatible_export" if self.sha256 else "schema_required"}

    def describe(self, key):
        if key in self.disabled:
            return {"operation_id": key, "contract_state": self.disabled[key], "provider_requests": 0,
                    "contract_sha256": self.sha256}
        return super().describe(key) | {"contract_state": "compatible_export" if self.sha256 else "schema_required",
                                        "operation_shape_sha256": self.shapes.get(key)}

    def build(self, key, **params):
        if not self.sha256:
            raise ConnectorError("api_contract_file_required")
        if key in self.disabled:
            raise ConnectorError("api_operation_schema_incompatible", operation_id=key)
        return super().build(key, **params)

    def direct_get(self, path, params):
        """Resolve a built-in GET route into the same declared-read boundary."""
        for key, op in self.operations.items():
            if op["method"] != "GET":
                continue
            template = op["path"].removeprefix("/public/api/v1")
            parts = re.split(r"\{([A-Za-z0-9_]+)\}", template)
            pattern = "([^/]+)".join(re.escape(part) for part in parts[::2])
            match = re.fullmatch(pattern, path)
            if match is not None:
                query = {}
                arrays = {p["name"] for p in self._parameters(op)
                          if p["in"] == "query" and self.resolve(p["schema"]).get("type") == "array"}
                for name, value in params:
                    if name in arrays:
                        query.setdefault(name, []).append(value)
                    else:
                        query[name] = value
                return self.build(key, path_parameters=dict(zip(parts[1::2], match.groups(), strict=True)), query=query)
        raise ConnectorError("api_operation_schema_incompatible")
