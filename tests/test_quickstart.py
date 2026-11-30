"""Public scenarios using a test declaration and an in-memory HTTPS transport."""

import asyncio
import csv
import json
from dataclasses import asdict
from decimal import Decimal
from pathlib import Path
from secrets import token_urlsafe
from uuid import uuid4

import httpx
import pytest

from binom_connector import cli, portable_catalog, scoped_catalog
from binom_connector.analysis import ReportService
from binom_connector.api import ApiService
from binom_connector.campaigns import CampaignService
from binom_connector.client import BinomClient
from binom_connector.codec import json_bytes
from binom_connector.errors import ConnectorError
from binom_connector.mcp_server import build
from binom_connector.security import Profile, key_digest


ORIGIN = "https://tracker.example.invalid"
TRACKER = "0a808d7d-8f5e-4924-b493-c39b9c1a5a91"
CAMPAIGN = "410000042"
COST = "0.100000000000000001"
DAY = {"date_from": "2025-01-15T00:00:00", "date_to": "2025-01-15T23:59:59", "timezone": "UTC"}
TOKEN_GROUPINGS = ["token_1", "token_2"]
JOINT_COST = "0.250000000000000003"
JOINT_ROWS = [
    ("0003892", 1, 7, "0.210000000000000002"),
    ("9007199254740993", 2, 4, "0.110000000000000001"),
    ("sample-creative", 2, 3, COST),
    ("+sample-placement", 1, 2, "0.040000000000000001"),
    ("9007199254740993", 2, 2, "0.040000000000000001"),
]
IDENTITY = "get_v1_license_tracker_id"
REPORT = "get_v1_report"
CARD = "get_v1_campaign_get"
RENAME = "put_v1_campaign_rename"


def parameter(name, location, schema):
    return {"name": name, "in": location, "required": True, "schema": schema}


def declaration(index):
    text = {"type": "string"}
    many = {"type": "array", "items": text}
    query = [parameter(key, "query", text)
             for key in ("datePreset", "dateFrom", "dateTo", "timezone", "sortColumn", "sortType")]
    query += [parameter(key, "query", {"type": "integer"}) for key in ("limit", "offset")]
    query += [parameter(key, "query", many) for key in ("ids[]", "groupings[]")]
    parameters = {
        IDENTITY: [],
        REPORT: [parameter("page", "path", text), *query],
        CARD: [parameter("id", "path", text)],
        RENAME: [parameter("id", "path", text)],
    }
    paths = {}
    for key, fields in parameters.items():
        entry = {"operationId": key, "parameters": fields, "responses": {"200": {"description": "Fixture response"}}}
        if key == RENAME:
            entry["requestBody"] = {
                "required": True,
                "content": {"application/json": {"schema": {
                    "type": "object", "properties": {"name": text}, "required": ["name"],
                    "additionalProperties": False,
                }}},
            }
        route = index[key]
        paths.setdefault(route["path"], {})[route["method"].lower()] = entry
    return {"openapi": "3.0.3", "info": {"title": "Synthetic tracker", "version": "1"}, "paths": paths}


class Tracker:
    def __init__(self, index):
        self.index = index
        self.key = token_urlsafe(24)
        self.name = "Sample campaign"
        self.events = []
        self.report_offsets = []
        self.writes = 0

    def __call__(self, request):
        assert request.url.copy_with(path="/", query=None) == httpx.URL(ORIGIN + "/")
        assert request.headers["api-key"] == self.key
        method, path = request.method, request.url.path
        self.events.append((method, path))
        if (method, path) == ("GET", self.index[IDENTITY]["path"]):
            value = TRACKER
        elif (method, path) == ("GET", self.index[REPORT]["path"].format(page="campaign")):
            assert request.url.params.get_list("ids[]") == [CAMPAIGN]
            assert request.url.params["timezone"] == "UTC"
            assert request.url.params["dateFrom"] == DAY["date_from"].replace("T", " ")
            assert request.url.params["dateTo"] == DAY["date_to"].replace("T", " ")
            groupings = request.url.params.get_list("groupings[]")
            if groupings == ["campaign"]:
                rows, clicks, cost = [(self.name, 1, 3, COST)], 3, COST
            else:
                assert groupings == TOKEN_GROUPINGS
                rows, clicks, cost = JOINT_ROWS, 9, JOINT_COST
            offset, limit = (int(request.url.params[name]) for name in ("offset", "limit"))
            self.report_offsets.append(offset)
            value = {"report": [
                {"name": name, "level": level, "clicks": count, "cost": Decimal(amount)}
                for name, level, count, amount in rows[offset:offset + limit]
            ], "totals": {"total_count": len(rows), "clicks": clicks, "cost": Decimal(cost)}}
        elif (method, path) == ("GET", self.index[CARD]["path"].format(id=CAMPAIGN)):
            value = {"id": int(CAMPAIGN), "name": self.name}
        elif (method, path) == ("PUT", self.index[RENAME]["path"].format(id=CAMPAIGN)):
            self.name = json.loads(request.content)["name"]
            self.writes += 1
            raise httpx.ReadError("Response lost after the fixture saved the change", request=request)
        else:
            raise AssertionError((method, path))
        return httpx.Response(200, content=json_bytes(value), headers={"content-type": "application/json"})


@pytest.fixture
def tracker(tmp_path, monkeypatch, request):
    production = portable_catalog.known_operations()
    index = {key: production[key].copy() for key in (IDENTITY, REPORT, CARD, RENAME)}
    document = declaration(index)
    for key, entry in index.items():
        _, _, shape = portable_catalog.operation_shape(document, key, entry["method"], entry["path"])
        entry["shapes"] = [shape]
    # Fixture fingerprints are local to these tests. They never reach the installed CLI or stdio.
    monkeypatch.setattr(portable_catalog, "known_operations", lambda: index)
    scoped = {key: {scoped_catalog.operation_shape(document, key)[1]} for key in (IDENTITY, REPORT)}
    monkeypatch.setattr(scoped_catalog, "COMPATIBLE", scoped)
    world = Tracker(index)
    schema, credentials = (tmp_path / name for name in ("openapi.json", "fixture.key"))
    schema.write_text(json.dumps(document), encoding="utf-8")
    credentials.write_text(f"BINOM_URL={ORIGIN}\nBINOM_API_KEY={world.key}\n", encoding="utf-8")
    _, pin = portable_catalog.document_from_file(schema)
    profile = Profile(
        credential_file=credentials, state_dir=tmp_path / "state", tracker_id=TRACKER,
        origin=ORIGIN, access=getattr(request, "param", "portable"), credential_sha256=key_digest(world.key),
        schema_file=schema, schema_sha256=pin,
    )
    client = BinomClient(profile, transport=httpx.MockTransport(world))
    return client, world


@pytest.fixture
def report_cli(tracker, tmp_path, monkeypatch):
    client, _ = tracker
    path = tmp_path / "profile.json"
    data = {key: str(value) if isinstance(value, Path) else value for key, value in asdict(client.profile).items()}
    path.write_bytes(json_bytes(data))
    monkeypatch.setattr(cli, "BinomClient", lambda profile: BinomClient(profile, transport=client.transport))

    def run(*args):
        parsed = cli.parser().parse_args(["--profile", str(path), *args])
        return json.loads(json.dumps(cli.invoke(parsed)))

    return run


def grant(client, *, actions, operation_ids=(), command=None):
    grant_id = str(uuid4())
    client.state.create_grant(
        grant_id, authorization_ref="Synthetic quickstart scenario", actions=actions,
        campaign_ids=(CAMPAIGN,), operation_ids=operation_ids,
        commands={command["id"]: command["fingerprint"]} if command else None,
        owner_approval=command is not None, max_requests=12, max_bytes=1_000_000, ttl_seconds=300,
    )
    return grant_id


@pytest.mark.parametrize("tracker", ["portable", "scoped"], indirect=True)
def test_campaign_report_in_both_profiles(tracker):
    client, world = tracker
    grant_id = grant(client, actions=("read",))
    result = ReportService(client).collect(grant_id, str(uuid4()), [CAMPAIGN], ["campaign"], max_pages=2, **DAY)
    assert result["coverage"] == "all_observed_pages"
    assert result["totals"] == {"total_count": 1, "clicks": 3, "cost": COST}
    assert world.report_offsets == [0] and world.writes == 0


@pytest.mark.parametrize("tracker", ["scoped"], indirect=True)
def test_scoped_rejects_source_token_groupings_before_http(tracker):
    client, world = tracker
    grant_id = grant(client, actions=("read",))
    with pytest.raises(ConnectorError, match="scoped_report_grouping_not_supported"):
        ReportService(client).collect(grant_id, str(uuid4()), [CAMPAIGN], TOKEN_GROUPINGS, max_pages=2, **DAY)
    assert world.events == []


def test_first_report_and_local_read(tracker, report_cli):
    client, world = tracker
    grant_id, collection_id = str(uuid4()), str(uuid4())
    report_cli("grant", "--id", grant_id, "--authorization-ref", "Synthetic first report",
               "--action", "read", "--campaign-id", CAMPAIGN, "--requests", "8", "--bytes", "1000000",
               "--seconds", "900")
    scope = ("--campaign-id", CAMPAIGN, "--grouping", "token_1", "--grouping", "token_2",
             "--date-from", DAY["date_from"], "--date-to", DAY["date_to"], "--timezone", DAY["timezone"])
    collected = report_cli("collect-report", "--grant", grant_id, "--collection", collection_id,
                           *scope, "--page-size", "2", "--max-pages", "3")
    totals = {"total_count": 5, "clicks": 9, "cost": JOINT_COST}
    assert collected["coverage"] == "all_observed_pages" and collected["pages"] == 3
    assert collected["totals"] == totals and collected["leaf_row_count"] == 3
    assert world.report_offsets == [0, 2, 4]
    events = list(world.events)

    found = report_cli("find-reports", *scope)
    saved_id = found["latest_complete_collection_id"]
    assert saved_id == collection_id and found["matching_collections"] == 1
    assert found["provider_requests"] == 0 and world.events == events

    fresh = BinomClient(client.profile, transport=client.transport)
    result = asyncio.run(build(client=fresh).call_tool("binom_read_collected_report", {"collection_id": saved_id}))
    local = result[1] if isinstance(result, tuple) else json.loads(result[0].text)
    assert local == report_cli("read-report", "--collection", saved_id)
    assert local["provider_requests"] == 0 and world.events == events
    assert local["collection_id"] == saved_id and local["scope"] == collected["scope"]
    assert local["coverage"] == "all_observed_pages" and local["totals"] == totals
    assert local["groupings"] == TOKEN_GROUPINGS and local["time_basis"] == "tracker_default"
    assert local["timezone"] == "UTC"
    assert (local["date_from"], local["date_to"]) == ("2025-01-15 00:00:00", "2025-01-15 23:59:59")
    assert local["matching_rows"] == 3 and not local["has_more"]
    assert [row["level"] for row in local["rows"]] == [2, 2, 2]
    expected = [
        {"token_1": "0003892", "token_2": "9007199254740993", "clicks": "4", "cost": "0.110000000000000001"},
        {"token_1": "0003892", "token_2": "sample-creative", "clicks": "3", "cost": COST},
        {"token_1": "+sample-placement", "token_2": "9007199254740993", "clicks": "2", "cost": "0.040000000000000001"},
    ]
    assert [{**row["dimensions"], **row["metrics"], "clicks": str(row["metrics"]["clicks"])}
            for row in local["rows"]] == expected

    exported = report_cli("export-report", "--collection", saved_id)
    assert exported["collection_id"] == saved_id and exported["rows_written"] == 3
    assert exported["coverage"] == "all_observed_pages" and exported["totals"] == totals
    assert exported["totals_scope"] == "whole_collection" and exported["provider_requests"] == 0
    destination = client.profile.store_directory / "exports" / f"{saved_id}.csv"
    assert Path(exported["destination"]) == destination.resolve()
    with destination.open(encoding="utf-8", newline="") as stream:
        assert list(csv.DictReader(stream)) == expected
    assert world.events == events and world.writes == 0


def test_approved_write_recovers_after_lost_response(tracker):
    client, world = tracker
    read = grant(client, actions=("api_read",), operation_ids=(IDENTITY, CARD))
    plan = CampaignService(client).prepare(
        read, str(uuid4()), "rename", campaign_ids=[CAMPAIGN], changes={"name": "Sample updated campaign"},
    )
    before = list(world.events)
    api = ApiService(client)
    with pytest.raises(ConnectorError, match="api_command_approval_mismatch|grant_action_denied"):
        api.execute(read, plan["id"])
    assert world.events == before and world.writes == 0
    approved = grant(client, actions=("api_read", "api_write"), operation_ids=(IDENTITY, CARD), command=plan)
    with pytest.raises(ConnectorError, match="operation_outcome_unknown"):
        api.execute(approved, plan["id"])
    assert world.writes == 1
    restarted = ApiService(BinomClient(client.profile, transport=client.transport))
    with pytest.raises(ConnectorError, match="operation_requires_reconciliation"):
        restarted.execute(approved, plan["id"])
    final = restarted.reconcile(approved, plan["id"])
    assert final["id"] == plan["id"] and final["fingerprint"] == plan["fingerprint"]
    assert final["state"] == "succeeded" and final["business_verified"]
    assert world.name == "Sample updated campaign" and world.writes == 1
