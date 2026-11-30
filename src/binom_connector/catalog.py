"""Selected published operations, deterministic request construction and local-only schema checks."""

import hashlib
import json
import re
from copy import deepcopy
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from urllib.parse import quote

from jsonschema import Draft202012Validator
from referencing import Registry
from referencing.exceptions import NoSuchResource

from ._deployment import LEGACY_CATALOG_FILES, LEGACY_EA_NOTE, ORIGIN
from ._deployment import contract_bytes as contract_bytes
from .codec import json_bytes
from .errors import ConnectorError
from .security import has_private_url, operation_id

VERBS = {"get", "post", "put", "patch", "delete"}
EFFECTS = {"read", "sensitive_read", "write", "probe"}
PRIVATE_NAMES = {"password", "oldpassword", "newpassword", "currentpassword", "apikey", "secret",
                 "accesstoken", "refreshtoken", "privatekey", "licensekey", "secretkey", "sshpassword",
                 "dbpassword", "secretcode", "otpcode", "totpsecret", "recoverycodes", "backupcodes",
                 "verificationcode", "updatekey", "leadsecretkey", "leadkey", "postbackkey"}


def private_name(name):
    name = re.sub(r"[^a-z]", "", str(name).lower())
    return name in PRIVATE_NAMES or name.endswith(("password", "apikey", "secretkey"))


def normalized(value):
    if not isinstance(value, dict):
        return value
    result = {k: deepcopy(v) for k, v in value.items() if k not in {"nullable", "example", "examples", "default"}}
    for key in ("properties", "patternProperties", "$defs", "definitions"):
        if isinstance(result.get(key), dict):
            result[key] = {name: normalized(schema) for name, schema in result[key].items()}
    for key in ("items", "additionalProperties", "not", "contains", "if", "then", "else"):
        if isinstance(result.get(key), dict):
            result[key] = normalized(result[key])
    for key in ("oneOf", "anyOf", "allOf", "prefixItems"):
        if isinstance(result.get(key), list):
            result[key] = [normalized(schema) for schema in result[key]]
    if isinstance(result.get("type"), str) and result["type"] in {"int", "file"}:
        result["type"] = {"int": "integer", "file": "string"}[result["type"]]
    # The vendor's domain union has a string enum overlapping an unrestricted string.
    branches = result.get("oneOf", [])
    if (len(branches) == 2 and all(b.get("type") == "string" for b in branches)
            and any(set(b) <= {"type", "description"} for b in branches)):
        result["anyOf"] = result.pop("oneOf")
    if result.get("type") == "object" and "properties" in result:
        result.setdefault("additionalProperties", False)
    if value.get("nullable") is True:
        result = {"anyOf": [result, {"type": "null"}]}
    return result


def no_remote(uri):
    raise NoSuchResource(ref=uri)


@dataclass(frozen=True)
class DeclaredRequest:
    operation_id: str
    method: str
    path: str
    effect: str
    content_type: str | None
    contract_sha256: str
    params: list = field(repr=False)
    body: object = field(repr=False)
    files: dict = field(repr=False)
    original: dict = field(repr=False)
    sensitive_values: tuple = field(default=(), repr=False)

    def json_bytes(self):
        return json_bytes(self.body)


class ApiCatalog:
    protected_urls = False

    def __init__(self, contract_sha256=None):
        if ORIGIN is None:
            raise ConnectorError("api_contract_file_required")
        selected = None
        for declaration, policy_file in LEGACY_CATALOG_FILES:
            raw = contract_bytes(declaration)
            if contract_sha256 is None or hashlib.sha256(raw).hexdigest() == contract_sha256:
                selected = raw, policy_file
                break
        if selected is None:
            raise ConnectorError("api_contract_not_supported")
        raw, policy_file = selected
        self.sha256 = hashlib.sha256(raw).hexdigest()
        self.document = json.loads(raw)
        batch_items = self.document["components"]["schemas"]["batchUpdateCost"]["properties"]["tasks"]["items"]
        if batch_items.get("allOf"):
            # Equivalent vendor DTO inheritance. Closing each allOf branch separately
            # wrongly rejects the other branch's fields and misses Decimal coercion.
            base = deepcopy(self.document["components"]["schemas"]["updateCost"])
            extra = batch_items["allOf"][0]
            if batch_items["allOf"][1] != {"$ref": "#/components/schemas/updateCost"}:
                raise ConnectorError("api_contract_invalid")
            base["properties"].update(deepcopy(extra["properties"]))
            base["required"] = sorted(set(base.get("required", [])) | set(extra.get("required", [])))
            self.document["components"]["schemas"]["batchUpdateCost"]["properties"]["tasks"]["items"] = base
        policy = json.loads(contract_bytes(policy_file))
        if policy.get("origin") != ORIGIN or policy.get("contract_sha256") != self.sha256:
            raise ConnectorError("api_contract_policy_mismatch")
        self.policy = policy["operations"]
        self.operations = {}
        for path, methods in self.document["paths"].items():
            for method, op in methods.items():
                if method not in VERBS:
                    continue
                key = op["operationId"]
                if key in self.operations or not path.startswith("/public/api/v1/"):
                    raise ConnectorError("api_contract_invalid")
                p = self.policy.get(key, {})
                if p.get("method") != method.upper() or p.get("path") != path or p.get("effect") not in EFFECTS:
                    raise ConnectorError("api_contract_policy_mismatch")
                self.operations[key] = {"path": path, "method": method.upper(), "declaration": op,
                                        "path_parameters": methods.get("parameters", [])}
        if set(self.operations) != set(self.policy):
            raise ConnectorError("api_contract_policy_mismatch")
        self._check_refs(self.document)
        self.components = {"schemas": {name: normalized(schema) for name, schema in
                                      self.document.get("components", {}).get("schemas", {}).items()}}
        # Retain explicitly supplied null values when a campaign is edited.
        self.validation_overrides = [
            "campaignSettings.ea and campaignSettingsData.ea accept null; " + LEGACY_EA_NOTE,
            "batchUpdateCost.tasks DTO allOf inheritance flattened equivalently for exact Decimal coercion "
            "and combined field validation",
        ]
        for name in ("campaignSettings", "campaignSettingsData"):
            self.components["schemas"][name]["properties"]["ea"] = {"anyOf": [{"type": "integer"}, {"type": "null"}]}
        criterion = self.components["schemas"]["criterion"]
        criterion["properties"]["operator"]["enum"].append("not")
        criterion["allOf"] = [{
            "if": {"properties": {"operator": {"const": "not"}}, "required": ["operator"]},
            "then": {"properties": {"type": {"const": "country"}}, "required": ["type"]},
        }]
        self.validation_overrides.append(
            "country criterion accepts the observed Binom operator not; the captured contract pin is unchanged"
        )

    def _check_refs(self, value):
        if isinstance(value, dict):
            if "$ref" in value:
                self.resolve(value)
            for v in value.values():
                self._check_refs(v)
        elif isinstance(value, list):
            for v in value:
                self._check_refs(v)

    def resolve(self, schema):
        seen = set()
        while isinstance(schema, dict) and "$ref" in schema:
            ref = schema["$ref"]
            if not isinstance(ref, str) or not ref.startswith("#/components/") or ref in seen:
                raise ConnectorError("api_contract_reference_invalid")
            seen.add(ref)
            schema = self.document
            try:
                for part in ref[2:].split("/"):
                    schema = schema[part.replace("~1", "/").replace("~0", "~")]
            except (KeyError, TypeError):
                raise ConnectorError("api_contract_reference_invalid") from None
        return schema

    def _get(self, key):
        if not isinstance(key, str) or key not in self.operations:
            raise ConnectorError("api_operation_not_declared")
        return self.operations[key]

    def _parameters(self, op):
        return [self.resolve(v) for v in op["path_parameters"] + op["declaration"].get("parameters", [])]

    def list(self, *, q="", family=None, effect=None, limit=50, offset=0):
        if (not isinstance(q, str) or len(q) > 1000 or type(limit) is not int or not 1 <= limit <= 500
                or type(offset) is not int or offset < 0 or effect is not None and effect not in EFFECTS):
            raise ConnectorError("invalid_catalog_filter")
        rows = []
        for key, op in self.operations.items():
            p = self.policy[key]
            summary = op["declaration"].get("summary", "")
            if family is not None and p["family"] != family or effect is not None and p["effect"] != effect:
                continue
            if q.casefold() not in (key + " " + summary + " " + op["path"]).casefold():
                continue
            rows.append({"operation_id": key, "summary": summary, **deepcopy(p)})
        rows.sort(key=lambda row: row["operation_id"])
        page = rows[offset:offset + limit]
        return {"operations": page, "total_count": len(rows), "offset": offset,
                "next_offset": offset + len(page), "has_more": offset + len(page) < len(rows),
                "contract_sha256": self.sha256, "provider_requests": 0}

    def describe(self, key):
        op = self._get(key)
        result = {"operation_id": key, **deepcopy(self.policy[key]),
                  "summary": op["declaration"].get("summary"),
                  "description": op["declaration"].get("description"),
                  "parameters": deepcopy(self._parameters(op)),
                  "request_body": deepcopy(self.resolve(op["declaration"].get("requestBody", {}))),
                  "responses": deepcopy(op["declaration"].get("responses", {})),
                  "contract_sha256": self.sha256, "provider_requests": 0,
                  "input_notes": "Decimal numbers use exact strings; sensitive strings use private refs. "
                                 "Missing vendor required fields are not proof that a body is optional."}
        result["validation_overrides"] = self.validation_overrides.copy()
        refs, pending = {}, [result]
        while pending:
            item = pending.pop()
            if isinstance(item, dict):
                if "$ref" in item and item["$ref"] not in refs:
                    refs[item["$ref"]] = deepcopy(self.resolve(item))
                    pending.append(refs[item["$ref"]])
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)
        result["referenced_schemas"] = refs
        return result

    def _coerce(self, value, schema, resolve_secret, sensitive, depth=0, name=""):
        if depth > 64:
            raise ConnectorError("api_request_too_deep")
        if isinstance(value, float):
            raise ConnectorError("api_decimal_string_required")
        if isinstance(value, dict) and set(value) == {"$secret_ref"}:
            ref = operation_id(value["$secret_ref"])
            if resolve_secret is None:
                raise ConnectorError("api_private_resolver_required")
            resolved = resolve_secret(ref)
            if not isinstance(resolved, str):
                raise ConnectorError("api_secret_type_invalid")
            sensitive.append(resolved)
            return resolved
        if private_name(name) and value is not None:
            raise ConnectorError("api_secret_reference_required")
        if isinstance(value, str) and has_private_url(value, mask_url_key=self.protected_urls):
            raise ConnectorError("api_secret_reference_required")
        schema = self.resolve(schema)
        branches = schema.get("oneOf", schema.get("anyOf", []))
        if branches:
            schema = self.resolve(next((b for b in branches if b.get("type") != "null"), {}))
        kind = schema.get("type")
        if isinstance(value, str) and kind == "number":
            try:
                result = Decimal(value)
                if not result.is_finite() or len(value) > 1000:
                    raise ValueError()
                return result
            except (InvalidOperation, ValueError):
                raise ConnectorError("api_number_invalid") from None
        if isinstance(value, str) and kind in {"int", "integer"} and re.fullmatch(r"-?[0-9]{1,100}", value):
            return int(value)
        if isinstance(value, dict):
            props = schema.get("properties", {})
            return {k: self._coerce(v, props.get(k, {}), resolve_secret, sensitive, depth + 1, k)
                    for k, v in value.items()}
        if isinstance(value, list):
            return [self._coerce(v, schema.get("items", {}), resolve_secret, sensitive, depth + 1) for v in value]
        return value

    def _validate(self, value, schema, section):
        root = {"$ref": "#/current", "current": normalized(schema), "components": self.components}
        try:
            error = next(Draft202012Validator(root, registry=Registry(retrieve=no_remote)).iter_errors(value), None)
        except Exception:
            raise ConnectorError("api_schema_validation_unavailable", section=section) from None
        if error is not None:
            raise ConnectorError("api_request_invalid", section=section, keyword=error.validator)

    def build(self, key, *, path_parameters=None, query=None, body=None, files=None, resolve_secret=None):
        op = self._get(key)
        path_parameters = {} if path_parameters is None else path_parameters
        query = {} if query is None else query
        files = {} if files is None else files
        if not all(isinstance(v, dict) for v in [path_parameters, query, files]):
            raise ConnectorError("api_parameters_invalid")
        original = deepcopy({"path_parameters": path_parameters, "query": query, "body": body, "files": files})
        if len(json_bytes(original)) > 16 * 1024 * 1024:
            raise ConnectorError("api_input_size_limit")
        parameters = self._parameters(op)
        paths = {v["name"]: v for v in parameters if v["in"] == "path"}
        queries = {v["name"]: v for v in parameters if v["in"] == "query"}
        if set(path_parameters) != set(paths):
            raise ConnectorError("api_path_parameters_invalid")
        if not set(query) <= set(queries):
            raise ConnectorError("api_query_parameter_unknown")
        path, sensitive = op["path"][len("/public/api/v1"):], []
        for name, definition in paths.items():
            value = path_parameters[name]
            if (isinstance(value, bool) or not isinstance(value, (str, int)) or not str(value)
                    or str(value) in {".", ".."} or len(str(value)) > 255
                    or any(c in str(value) for c in "/\\%?#") or any(ord(c) < 32 for c in str(value))):
                raise ConnectorError("api_path_value_invalid")
            value = self._coerce(value, definition.get("schema", {}), resolve_secret, sensitive)
            if definition.get("schema", {}).get("type") == "string":
                value = str(value)
            self._validate(value, definition.get("schema", {}), "path")
            path = path.replace("{" + name + "}", quote(str(value), safe=""))
        params = []
        for name, definition in queries.items():
            if name not in query:
                if definition.get("required"):
                    raise ConnectorError("api_query_parameter_required", parameter=name)
                continue
            value = self._coerce(query[name], definition.get("schema", {}), resolve_secret, sensitive, name=name)
            self._validate(value, definition.get("schema", {}), "query")
            values = value if isinstance(value, list) else [value]
            for v in values:
                if v is None:
                    text = ""
                elif isinstance(v, (dict, list)):
                    text = json_bytes(v).decode("utf-8")
                elif isinstance(v, bool):
                    text = "true" if v else "false"
                else:
                    text = str(v)
                params.append((name, text))
        content = self.resolve(op["declaration"].get("requestBody", {})).get("content", {})
        media = "application/json" if "application/json" in content else "multipart/form-data" if content else None
        if body is not None or files:
            if media is None:
                raise ConnectorError("api_body_not_declared")
        if media:
            schema = self.resolve(content[media].get("schema", {}))
            payload = {} if body is None else deepcopy(body)
            if media == "multipart/form-data":
                props = schema.get("properties", {})
                binary = {k for k, v in props.items() if v.get("format") in {"binary", "file"} or v.get("type") == "file"}
                if not isinstance(payload, dict) or set(payload) & binary or not set(files) <= binary:
                    raise ConnectorError("api_file_reference_required")
                for name, ref in files.items():
                    operation_id(ref)
                    payload[name] = "__private_file__"
                if binary and not binary <= set(files):
                    raise ConnectorError("api_file_reference_required")
            elif files:
                raise ConnectorError("api_files_not_declared")
            payload = self._coerce(payload, schema, resolve_secret, sensitive)
            self._validate(payload, schema, "body")
            if media == "multipart/form-data":
                payload = {k: v for k, v in payload.items() if k not in files}
        else:
            payload = None
        if len(json_bytes(original)) > 16 * 1024 * 1024:
            raise ConnectorError("api_input_size_limit")
        return DeclaredRequest(key, op["method"], path, self.policy[key]["effect"], media,
                               self.sha256, params, payload, deepcopy(files), original, tuple(sensitive))
