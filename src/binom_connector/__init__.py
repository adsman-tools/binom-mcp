"""Standalone Binom client, CLI and MCP server."""

import tomllib
from importlib.metadata import version
from pathlib import Path


def _version():
    source = Path(__file__).resolve().parent.parent
    project = source.parent / "pyproject.toml"
    if source.name == "src" and project.is_file():
        with project.open("rb") as stream:
            return tomllib.load(stream)["project"]["version"]
    return version("binom-connector")


__version__ = _version()
