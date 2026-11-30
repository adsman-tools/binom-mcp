import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import UUID

from ._deployment import ORIGIN, PRIVATE, PRIVATE_KEY_HOSTS
from .errors import ConnectorError


def https_origin(value):
    try:
        if not isinstance(value, str) or not value.isascii() or not value.startswith("https://"):
            raise ValueError()
        if any(c.isspace() or ord(c) < 32 or c in r"\%?#" for c in value):
            raise ValueError()
        url = urlsplit(value)
        if (url.path not in ("", "/") or not url.hostname
                or not re.fullmatch(r"(?:\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::[0-9]+)?", url.netloc, re.I)):
            raise ValueError()
        host, port = url.hostname, url.port
        if ":" in host:
            host = f"[{ipaddress.IPv6Address(host).compressed}]"
        elif not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host, re.ASCII):
            raise ValueError()
        if port == 0:
            raise ValueError()
        return "https://" + host + (f":{port}" if port and port != 443 else "")
    except ValueError:
        raise ConnectorError("https_origin_required") from None


def key_digest(key):
    return hashlib.sha256(key.encode("ascii")).hexdigest()


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
        raise ConnectorError("invalid_identifier")
    return value


def operation_id(value):
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise ConnectorError("invalid_operation_id") from None


@dataclass(frozen=True)
class Profile:
    credential_file: Path
    state_dir: Path
    origin: str | None = ORIGIN
    tracker_id: str | None = None
    access: str = "internal"
    credential_sha256: str | None = None
    schema_file: Path | None = None
    schema_sha256: str | None = None
    ca_file: Path | None = None

    def __post_init__(self):
        if self.access == "internal":
            if ORIGIN is None or self.origin != ORIGIN or any(
                    value is not None for value in
                    (self.credential_sha256, self.schema_file, self.schema_sha256, self.ca_file)):
                raise ConnectorError("origin_not_allowed")
        elif self.access in {"scoped", "portable"}:
            object.__setattr__(self, "origin", https_origin(self.origin))
            for value in (self.credential_sha256, self.schema_sha256):
                if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
                    raise ConnectorError("profile_fingerprint_required")
            if self.schema_file is None:
                raise ConnectorError("api_contract_file_required")
            object.__setattr__(self, "schema_file", Path(self.schema_file))
            if self.ca_file is not None:
                object.__setattr__(self, "ca_file", Path(self.ca_file))
        else:
            raise ConnectorError("profile_access_invalid")
        object.__setattr__(self, "credential_file", Path(self.credential_file))
        object.__setattr__(self, "state_dir", Path(self.state_dir))
        if self.tracker_id is not None:
            object.__setattr__(self, "tracker_id", operation_id(self.tracker_id))

    @property
    def legacy(self):
        return self.access == "internal"

    @property
    def portable(self):
        return self.access == "portable"

    @property
    def binding(self):
        result = {"origin": self.origin, "tracker_id": self.tracker_id}
        if not self.legacy:
            result["credential_sha256"] = self.credential_sha256
        return result

    @property
    def store_directory(self):
        if self.legacy:
            return self.state_dir
        scope = json.dumps(self.binding, sort_keys=True, separators=(",", ":")).encode()
        return self.state_dir / "profiles" / hashlib.sha256(scope).hexdigest()


def load_profile(path=None, *, optional=False):
    try:
        data = json.loads(Path(path or PRIVATE / "profile.json").read_text(encoding="utf-8-sig"))
        return Profile(**data)
    except FileNotFoundError:
        if optional:
            return None
        raise ConnectorError("profile_unavailable") from None
    except (OSError, ValueError, TypeError):
        raise ConnectorError("profile_unavailable") from None


class FileSecretProvider:
    def __init__(self, profile):
        self.profile = profile

    def read(self):
        return credential_key(
            self.profile.credential_file, self.profile.origin,
            expected_digest=self.profile.credential_sha256, canonicalize=not self.profile.legacy,
        )


def credential_key(file, origin, *, expected_digest=None, canonicalize=True):
    try:
        fields = {}
        with Path(file).open("rb") as stream:
            data = stream.read(16385)
        if len(data) > 16384:
            raise ConnectorError("credential_invalid")
        for line in data.decode("utf-8-sig").splitlines():
            if "=" in line:
                key, value = map(str.strip, line.split("=", 1))
                if canonicalize and key in fields and key in {"BINOM_URL", "BINOM_API_KEY"}:
                    raise ConnectorError("credential_invalid")
                fields[key] = value
        address = fields.get("BINOM_URL", "").rstrip("/")
        if canonicalize:
            try:
                address = https_origin(address)
            except ConnectorError:
                raise ConnectorError("credential_origin_mismatch") from None
        if address != origin:
            raise ConnectorError("credential_origin_mismatch")
        key = fields["BINOM_API_KEY"]
        if not key or any(ord(c) < 33 or ord(c) > 126 for c in key):
            raise ConnectorError("credential_invalid")
        if expected_digest is not None and key_digest(key) != expected_digest:
            raise ConnectorError("credential_binding_changed")
        return key
    except (OSError, KeyError, UnicodeError):
        raise ConnectorError("credential_unavailable") from None


SENSITIVE = {"apikey", "password", "passwd", "authorization", "cookie", "accesstoken", "refreshtoken",
             "privatekey", "licensekey", "postbackkey", "secret", "secretkey", "newpassword", "oldpassword",
             "verificationcode", "backupcodes", "recoverycodes", "updatekey", "totpsecret", "leadsecretkey", "leadkey"}


def private_url_params(value, *, mask_url_key=False):
    if not isinstance(value, str) or not value.startswith(("https://", "http://")):
        return None
    try:
        parsed = urlsplit(value)
        items = parse_qsl(parsed.query, keep_blank_values=True)
        protected_key = (mask_url_key or ORIGIN is None or parsed.hostname in PRIVATE_KEY_HOSTS
                         or any(word in parsed.path.lower() for word in ("postback", "/s2s", "/conversion")))
        indices = {n for n, (key, _) in enumerate(items) if re.sub(r"[^a-z]", "", key.lower()) in SENSITIVE
                   or protected_key and key.casefold() == "key"}
        return (parsed, items, indices) if indices or parsed.username is not None or parsed.password is not None else None
    except ValueError:
        return None


def has_private_url(value, *, mask_url_key=False):
    found = private_url_params(value, mask_url_key=mask_url_key)
    if found is None:
        return False
    parsed, items, indices = found
    if parsed.username is not None or parsed.password is not None:
        return True
    return any(items[n][1] and not re.fullmatch(r"\{[A-Za-z0-9_.-]+\}", items[n][1]) for n in indices)


def clean(value, secret="", *, mask_url_key=False):
    if isinstance(value, dict):
        return {clean(k, secret, mask_url_key=mask_url_key):
                "[REDACTED]" if re.sub(r"[^a-z]", "", k.lower()) in SENSITIVE
                else clean(v, secret, mask_url_key=mask_url_key) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v, secret, mask_url_key=mask_url_key) for v in value]
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) > 2**53 - 1:
        return str(value)
    if isinstance(value, str):
        value = value.replace(secret, "[REDACTED]") if secret else value
        found = private_url_params(value, mask_url_key=mask_url_key)
        if found:
            parsed, items, indices = found
            netloc = "[REDACTED]@" + parsed.netloc.rsplit("@", 1)[-1] if parsed.username is not None else parsed.netloc
            value = urlunsplit((parsed.scheme, netloc, parsed.path,
                urlencode([(k, "[REDACTED]" if n in indices and v else v) for n, (k, v) in enumerate(items)]), parsed.fragment))
        return value
    return value


def json_value(body):
    def invalid(_):
        raise ValueError()
    try:
        return json.loads(body, parse_float=Decimal, parse_constant=invalid)
    except (ValueError, UnicodeError, RecursionError):
        raise ConnectorError("provider_invalid_json") from None
