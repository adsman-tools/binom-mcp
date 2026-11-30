"""Defaults for a user-configured tracker profile."""

from pathlib import Path

from .errors import ConnectorError

ORIGIN = None
PRIVATE_KEY_HOSTS = frozenset()
PRIVATE = Path.home() / ".binom-mcp"
LEGACY_CATALOG_FILES = ()
LEGACY_EA_NOTE = ""
PRESERVED_MARK_STATE = "existing_mark_preserved"
PROTECT_ABSENCE_BODY = None
LEGACY_PROTECT_EXPORTS = {}


def contract_bytes(filename):
    raise ConnectorError("api_contract_file_required")


def legacy_status(client, mcp_tools, *, client_file):
    raise ConnectorError("origin_not_allowed")
