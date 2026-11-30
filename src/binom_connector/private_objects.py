"""Encrypted, immutable, source-bound objects. Public interfaces expose metadata only."""

import base64
import hashlib
import json
import os
from uuid import uuid4

from cryptography.fernet import InvalidToken

from .errors import ConnectorError
from .export_files import export_directory, publish_new_export
from .security import operation_id
from .state import digest, now

MAX_OBJECT = 16 * 1024 * 1024
# Binom V2's documented 20 MB input limit for integrated landers.
MAX_LANDER_BYTES = 20_000_000
OBJECT_LIMITS = {"secret": MAX_OBJECT, "file": MAX_OBJECT, "result": MAX_OBJECT,
                 "lander_input": MAX_LANDER_BYTES}
INTEGRITY_FIELDS = ("size", "sha256")


def omit_private_integrity(value):
    """Project saved references without changing the journal or its object files."""
    if isinstance(value, dict):
        if (value.get("kind") in ("secret", "result")
                and isinstance(value.get("ref"), str) and isinstance(value.get("created_at"), str)):
            return {key: item for key, item in value.items() if key not in INTEGRITY_FIELDS}
        return {key: omit_private_integrity(item) for key, item in value.items()}
    if isinstance(value, list):
        return [omit_private_integrity(item) for item in value]
    return value


class PrivateObjects:
    def __init__(self, client):
        self.client = client
        self.store = client.state

    def put(self, body, *, kind="result", filename="object.bin", content_type="application/octet-stream",
            include_result_integrity=False):
        if not isinstance(body, bytes) or kind not in OBJECT_LIMITS or len(body) > OBJECT_LIMITS[kind]:
            raise ConnectorError("private_object_invalid")
        if (not isinstance(filename, str) or not filename or len(filename) > 255
                or any(c in filename for c in "/\\\r\n\x00")):
            raise ConnectorError("private_filename_invalid")
        if not isinstance(content_type, str) or len(content_type) > 255 or any(ord(c) < 32 for c in content_type):
            raise ConnectorError("private_content_type_invalid")
        root = self.store.root / "objects"
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        ref = str(uuid4())
        envelope = {"version": 1, "ref": ref, "kind": kind, "origin": self.client.profile.origin,
                    "tracker_id": self.client.profile.tracker_id, "sha256": hashlib.sha256(body).hexdigest(),
                    "size": len(body), "filename": filename, "content_type": content_type,
                    "created_at": now().isoformat(), "body": base64.b64encode(body).decode()}
        if not self.client.profile.legacy:
            envelope["profile_binding"] = digest(self.client.profile.binding)
        sealed = self.store.cipher().encrypt(json.dumps(envelope).encode())
        with (root / (ref + ".fernet")).open("xb") as stream:
            os.chmod(stream.name, 0o600)
            stream.write(sealed)
            stream.flush()
            os.fsync(stream.fileno())
        view = self.view(envelope)
        if kind == "result" and include_result_integrity:
            view.update({key: envelope[key] for key in INTEGRITY_FIELDS})
        return view

    def get(self, ref, *, kind=None):
        ref = operation_id(ref)
        try:
            data = json.loads(self.store.cipher().decrypt(
                (self.store.root / "objects" / (ref + ".fernet")).read_bytes()))
            body = base64.b64decode(data["body"], validate=True)
        except (OSError, InvalidToken, ValueError, KeyError):
            raise ConnectorError("private_object_unavailable") from None
        if (data.get("version") != 1 or data.get("ref") != ref
                or data.get("origin") != self.client.profile.origin
                or data.get("tracker_id") != self.client.profile.tracker_id
                or data.get("sha256") != hashlib.sha256(body).hexdigest() or data.get("size") != len(body)):
            raise ConnectorError("private_object_binding_invalid")
        if kind is not None and data["kind"] != kind:
            raise ConnectorError("private_object_kind_invalid")
        if not self.client.profile.legacy and data.get("profile_binding") != digest(self.client.profile.binding):
            raise ConnectorError("private_object_binding_invalid")
        return data | {"body": body}

    def secret(self, ref):
        try:
            return self.get(ref, kind="secret")["body"].decode("utf-8")
        except UnicodeError:
            raise ConnectorError("private_secret_encoding_invalid") from None

    @staticmethod
    def view(data):
        keys = ("ref", "kind", "created_at")
        if data["kind"] in ("file", "lander_input"):
            keys += INTEGRITY_FIELDS
        return {key: data[key] for key in keys}

    def metadata(self, ref):
        return self.view(self.get(ref))

    def export(self, ref):
        """Only called by the local CLI; never return plaintext via MCP/stdout."""
        data = self.get(ref)
        directory = export_directory(self.store.root, invalid_code="private_export_directory_invalid")
        path = directory / f'{data["ref"]}.bin'
        if os.path.lexists(path):
            raise ConnectorError("private_export_already_exists")
        try:
            with publish_new_export(path, mode="wb", prefix=".pending-private-") as stream:
                if stream.write(data["body"]) != data["size"]:
                    raise OSError("incomplete private export write")
        except FileExistsError:
            raise ConnectorError("private_export_already_exists") from None
        return {"destination": str(path), **self.view(data), "plaintext_file": True}
