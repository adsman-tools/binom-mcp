"""Bound domain creation and group changes with independent readback."""

import re

from .api import ApiService
from .errors import ConnectorError
from .security import json_value, operation_id

LIST = "get_v1_domains_get"
GROUPS = "get_v1_groups_by_subject"
CREATE = "post_v1_domain_create"
GROUP = "post_v1_domain_change_group"
LIMIT = 10000
GROUPING = {"subject": "domains"}
QUERY = {"limit": LIMIT, "offset": 0}
CONFIG_FIELDS = ("domain", "groupId", "indexPage", "isDefault", "campaignsCount")


def require(condition, code):
    if not condition:
        raise ConnectorError(code)


def domain_index(rows):
    # The selected endpoint returns a plain list. A full page cannot prove
    # absence without a subsequent page, so this operation refuses that case.
    require(isinstance(rows, list) and len(rows) < LIMIT, "domain_list_incomplete")
    result, hosts = {}, set()
    for row in rows:
        require(
            isinstance(row, dict) and all(key in row for key in CONFIG_FIELDS), "domain_list_shape_invalid"
        )
        key = operation_id(row.get("id"))
        host = row["domain"]
        require(
            key not in result
            and isinstance(host, str)
            and host
            and host.lower() not in hosts
            and type(row["isDefault"]) is bool
            and type(row["campaignsCount"]) is int
            and row["campaignsCount"] >= 0
            and isinstance(row["indexPage"], str),
            "domain_list_ambiguous",
        )
        if row["groupId"] is not None:
            operation_id(row["groupId"])
        result[key] = {name: row[name] for name in CONFIG_FIELDS}
        result[key]["isBanned"] = row.get("isBanned", False)
        hosts.add(host.lower())
    require(sum(row["isDefault"] for row in result.values()) == 1, "domain_default_unconfirmed")
    return result


def verify_change(api, session, grant_id, op, intent, *, before=False):
    spec = intent["verification"]
    receipt, _ = api.client.declared(session, grant_id, api._request(LIST, query=QUERY))
    actual = domain_index(json_value(receipt["body"]))
    expected = spec["before" if before else "expected"]
    matches = actual == expected
    evidence = {
        "kind": "exact_domain_configuration",
        "matches": matches,
        "request_id": receipt["request_id"],
        "domain_count": len(actual),
    }
    op["verification_result"] = evidence | {"phase": "before" if before else "after"}
    if not matches:
        op["state"] = "conflict" if before else "verification_failed"
        session.save()
        raise ConnectorError("domain_before_changed" if before else "domain_after_mismatch")
    return not before


class DomainService:
    def __init__(self, client):
        self.api = ApiService(client)

    def _read(self, grant, operation, **params):
        result = self.api.read(grant, operation, **params)
        if "data" in result:
            value = result["data"]
        else:
            value = json_value(self.api.objects.get(result["result_ref"]["ref"], kind="result")["body"])
        return value, {k: result[k] for k in ("request_id", "result_ref", "fetched_at") if k in result}

    def snapshot(self, grant, *, identity=True, groups=False):
        receipts = {}
        if identity:
            value, receipts["identity"] = self._read(grant, "get_v1_license_tracker_id")
            require(value == self.api.client.profile.tracker_id, "tracker_identity_mismatch")
        rows, receipts["domains"] = self._read(grant, LIST, query=QUERY)
        result = {"index": domain_index(rows), "rows": rows, "receipts": receipts}
        if groups:
            rows, receipts["groups"] = self._read(grant, GROUPS, path_parameters=GROUPING)
            require(isinstance(rows, list), "domain_groups_shape_invalid")
            result["groups"] = {operation_id(row["uuid"]): row["name"] for row in rows}
            require(len(result["groups"]) == len(rows), "domain_groups_ambiguous")
        return result

    def prepare_create(self, command_id, index, domain_id, host):
        key = operation_id(domain_id)
        require(
            isinstance(host, str)
            and 0 < len(host) <= 253
            and "." in host
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in host.split("."))
            and re.search("[a-z]", host.split(".")[-1]),
            "domain_host_invalid",
        )
        require(
            key not in index and not any(row["domain"].lower() == host for row in index.values()),
            "domain_already_registered",
        )
        expected = index | {
            key: {
                "domain": host,
                "groupId": None,
                "indexPage": "blank_page",
                "isDefault": False,
                "campaignsCount": 0,
                "isBanned": False,
            }
        }
        command = self.api.prepare(
            command_id,
            CREATE,
            path_parameters={"id": key},
            body={"host": host},
            _verification={"kind": "domain_change", "before": index, "expected": expected},
        )
        return command, expected

    def prepare_group(self, command_id, index, domain_ids, group_id):
        keys = [operation_id(key) for key in domain_ids]
        group = operation_id(group_id)
        require(
            keys
            and len(keys) == len(set(keys))
            and all(
                key in index
                and index[key]["groupId"] is None
                and not index[key]["isDefault"]
                and index[key]["campaignsCount"] == 0
                for key in keys
            ),
            "domain_group_scope_changed",
        )
        expected = index | {key: index[key] | {"groupId": group} for key in keys}
        command = self.api.prepare(
            command_id,
            GROUP,
            body={"ids": keys, "groupUuid": group},
            _verification={"kind": "domain_change", "before": index, "expected": expected},
        )
        return command, expected
