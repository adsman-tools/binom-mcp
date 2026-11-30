"""Installed CLI and fresh stdio smoke checks in an empty home."""

import asyncio
import json
import os
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def launcher(name):
    suffix = ".exe" if os.name == "nt" else ""
    return str(Path(sys.executable).parent / (name + suffix))


def isolated_environment(root):
    home = str(root / "home")
    return os.environ | {"HOME": home, "USERPROFILE": home, "PYTHONPATH": "", "PYTHONNOUSERSITE": "1"}


def cli(root, *args):
    return subprocess.run(
        [launcher("binom-api"), "--profile", str(root / "unconfigured.json"), *args],
        cwd=root,
        env=isolated_environment(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=45,
        check=True,
    ).stdout


def assert_unconfigured(status):
    assert status["version"] == version("binom-connector")
    assert status["profile_state"] == "profile_unavailable"
    assert status["contract"]["state"] == "schema_required"
    assert status["provider_requests"] == 0


def test_cli_without_profile(tmp_path):
    assert cli(tmp_path, "--version").strip() == version("binom-connector")
    assert "collect-report" in cli(tmp_path, "--help")
    assert_unconfigured(json.loads(cli(tmp_path, "status")))
    catalog = json.loads(cli(tmp_path, "api-catalog"))
    assert catalog["contract_state"] == "schema_required" and catalog["total_count"] > 0
    assert json.loads(cli(tmp_path, "api-describe", "--operation-id", "get_v1_report"))["effect"] == "read"
    get_cost = "get_v1_campaign_clicks_get_update_cost"
    assert json.loads(cli(tmp_path, "api-describe", "--operation-id", get_cost))["effect"] == "write"
    assert not list(tmp_path.iterdir())


async def check_stdio(root):
    params = StdioServerParameters(
        command=launcher("binom-mcp-custom"),
        args=["--profile", str(root / "unconfigured.json"), "--expected-version", version("binom-connector")],
        cwd=str(root),
        env=isolated_environment(root),
    )
    async with asyncio.timeout(45):
        async with stdio_client(params) as (receive, send):
            async with ClientSession(receive, send) as session:
                await session.initialize()
                tools = {tool.name for tool in (await session.list_tools()).tools}
                result = await session.call_tool("binom_connection_status", {})
                assert not result.isError
                status = result.structuredContent or json.loads(result.content[0].text)
                assert_unconfigured(status)
                assert status["mcp_tools"] == len(tools)
                assert {"binom_collect_campaign_report", "binom_read_collected_report", "binom_split"} <= tools


def test_stdio_without_profile(tmp_path):
    asyncio.run(check_stdio(tmp_path))
    assert not list(tmp_path.iterdir())


if __name__ == "__main__":
    with TemporaryDirectory(prefix="binom-smoke-") as directory:
        root = Path(directory)
        test_cli_without_profile(root)
        test_stdio_without_profile(root)
