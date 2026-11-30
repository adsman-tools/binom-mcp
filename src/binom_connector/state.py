import base64
import hashlib
import json
import os
import re
import tempfile
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from .errors import ConnectorError
from .security import operation_id


def now():
    return datetime.now(UTC)


def require_active_grant(grant):
    if now() >= datetime.fromisoformat(grant["expires_at"]):
        raise ConnectorError("grant_expired")


def typed(value):
    """Collision-free typed canonical form: retain null, numeric types and array order."""
    if isinstance(value, dict):
        return ["object", [[k, typed(v)] for k, v in sorted(value.items())]]
    if isinstance(value, (list, tuple)):
        return ["array", [typed(v) for v in value]]
    if isinstance(value, Decimal):
        return ["decimal", str(value)]
    return [type(value).__name__, value]


def digest(value):
    return hashlib.sha256(json.dumps(typed(value), separators=(",", ":"),
                                     ensure_ascii=False).encode()).hexdigest()


def untyped(value):
    kind, payload = value
    if kind == "object":
        return {k: untyped(v) for k, v in payload}
    if kind == "array":
        return [untyped(v) for v in payload]
    if kind == "decimal":
        return Decimal(payload)
    if kind in {"str", "int", "bool", "NoneType"}:
        return payload
    raise ConnectorError("private_typed_value_invalid")


def atomic_json(path, data):
    fd, name = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            # Encode in one pass. json.dump iterates Python chunks for the entire ledger.
            f.write(json.dumps(data, ensure_ascii=False, sort_keys=True))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(name, 0o600)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


class StateSession:
    def __init__(self, store):
        self.store = store
        try:
            self.data = json.loads(store.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            self.data = {"version": 1, "grants": {}, "operations": {}, "requests": []}
            if store.scoped:
                self.data["binding"] = store.binding
        except (OSError, ValueError):
            raise ConnectorError("private_state_unavailable") from None
        if store.scoped and self.data.get("binding") != store.binding:
            raise ConnectorError("private_state_binding_mismatch")
        self.identity_verified = False

    def save(self):
        try:
            atomic_json(self.store.path, self.data)
        except OSError:
            raise ConnectorError("private_state_save_failed") from None

    def grant(self, grant_id, action="read", campaign_id=None):
        grant = self.data["grants"].get(operation_id(grant_id))
        if not grant:
            raise ConnectorError("grant_not_found")
        require_active_grant(grant)
        if action not in grant["actions"]:
            raise ConnectorError("grant_action_denied")
        if (self.store.scoped or action in {"api_read", "api_write"}) and grant.get("binding") != self.store.binding:
            raise ConnectorError("grant_source_mismatch")
        if action == "rename" and (not campaign_id or campaign_id not in grant["campaign_ids"]):
            raise ConnectorError("grant_target_denied")
        return grant


class StateStore:
    def __init__(self, root, *, binding=None, verify_binding=None, catalog=None, portable=False):
        self.root = Path(root)
        self.path = self.root / "state.json"
        self.binding = binding
        self.verify_binding = verify_binding
        self.catalog = catalog
        self.scoped = verify_binding is not None
        self.portable = portable

    @contextmanager
    def session(self):
        if self.scoped:
            self.verify_binding()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        with (self.root / "dispatcher.lock").open("a+b") as lock:
            if lock.tell() == 0:
                lock.write(b"0")
                lock.flush()
            lock.seek(0)
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise ConnectorError("connection_busy") from None
            try:
                yield StateSession(self)
            finally:
                lock.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

    def create_grant(self, grant_id, *, authorization_ref, max_requests=30, max_bytes=8_000_000,
                     ttl_seconds=3600, actions=("read",), campaign_ids=(), operation_ids=(), commands=None,
                     contract_sha256=None, wide_reads=(), read_targets=(), owner_approval=False):
        grant_id = operation_id(grant_id)
        if (type(max_requests) is not int or not 1 <= max_requests <= 1000
                or type(max_bytes) is not int or not 1 <= max_bytes <= 200_000_000
                or type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 86400
                or not authorization_ref or len(authorization_ref) > 1000
                or not set(actions) <= {"read", "rename", "api_read", "api_write"} or not actions):
            raise ConnectorError("invalid_grant")
        from .security import identifier
        targets = sorted({identifier(i) for i in campaign_ids})
        if "rename" in actions and not targets:
            raise ConnectorError("grant_target_required")
        intent = {"authorization_ref": authorization_ref, "max_requests": max_requests,
                  "max_bytes": max_bytes, "ttl_seconds": ttl_seconds,
                  "actions": sorted(set(actions)), "campaign_ids": targets}
        if (wide_reads or read_targets) and (not self.portable or "api_read" not in actions):
            raise ConnectorError("grant_read_targets_require_portable_api_read")
        if self.scoped:
            if self.verify_binding() in authorization_ref:
                raise ConnectorError("credential_in_request_parameters")
            supported = {"read", "api_read", "api_write"} if self.portable else {"read", "api_read"}
            if not set(actions) <= supported or commands and not self.portable:
                raise ConnectorError("scoped_grant_read_only")
            if len(targets) > 100 or any(not re.fullmatch(r"[1-9][0-9]{0,19}", cid) for cid in targets):
                raise ConnectorError("grant_campaign_scope_required")
            if "api_write" in actions and not owner_approval:
                raise ConnectorError("portable_owner_approval_required")
            if self.binding["tracker_id"] is None:
                if targets or set(actions) != {"read"} or max_requests != 1 or operation_ids:
                    raise ConnectorError("tracker_binding_required")
            elif not targets and ("read" in actions or not self.portable):
                raise ConnectorError("grant_campaign_scope_required")
            catalog = self.catalog(contract_sha256)
            intent.update(binding=self.binding, contract_sha256=catalog.sha256)
        if operation_ids or commands or set(actions) & {"api_read", "api_write"}:
            from .catalog import ApiCatalog
            commands = {} if commands is None else commands
            if not isinstance(commands, dict) or any(not isinstance(fp, str) or len(fp) != 64
                                                    for fp in commands.values()):
                raise ConnectorError("invalid_command_approval")
            commands = {operation_id(key): fp for key, fp in commands.items()}
            with self.session() as session:
                previous = session.data["grants"].get(grant_id, {})
                selected = contract_sha256 or previous.get("contract_sha256")
                contracts = {self.command_contract(session.data["operations"].get(key, {}))
                             for key in (commands or {})}
            contracts.discard(None)
            if len(contracts) > 1 or selected is not None and contracts and contracts != {selected}:
                raise ConnectorError("api_mixed_contract_scope")
            select = selected or next(iter(contracts), None)
            catalog = self.catalog(select) if self.scoped else ApiCatalog(select)
            allowed = sorted(set(operation_ids))
            if any(key not in catalog.operations or catalog.policy[key]["effect"] not in {"read", "sensitive_read"}
                   for key in allowed):
                raise ConnectorError("invalid_api_read_scope")
            if "api_read" in actions and not allowed:
                raise ConnectorError("api_operation_scope_required")
            if "api_write" in actions and not commands:
                raise ConnectorError("api_command_approval_required")
            if commands and "api_write" not in actions or allowed and "api_read" not in actions:
                raise ConnectorError("invalid_grant")
            if not self.binding or not self.binding.get("tracker_id"):
                raise ConnectorError("tracker_binding_required")
            intent.update(operation_ids=allowed, commands=commands, contract_sha256=catalog.sha256,
                          binding=self.binding)
            if self.portable:
                from .portable_scope import read_permissions

                intent.update(read_permissions(catalog, allowed, wide_reads, read_targets))
        fingerprint = digest(intent)
        with self.session() as s:
            old = s.data["grants"].get(grant_id)
            if old:
                if old["fingerprint"] != fingerprint:
                    raise ConnectorError("grant_id_conflict")
                return old
            for key, fp in intent.get("commands", {}).items():
                command = s.data["operations"].get(key, {})
                if command.get("kind") != "api" or command.get("fingerprint") != fp:
                    raise ConnectorError("api_command_approval_mismatch")
            grant = intent | {"id": grant_id, "fingerprint": fingerprint,
                              "expires_at": (now() + timedelta(seconds=ttl_seconds)).isoformat(),
                              "remaining_requests": max_requests, "remaining_bytes": max_bytes}
            s.data["grants"][grant_id] = grant
            s.save()
            return grant

    def command_contract(self, operation):
        """Read only the sealed contract selector; ApiService still validates its complete intent."""
        if operation.get("kind") != "api":
            return None
        try:
            payload = json.loads(self.cipher().decrypt(operation["sealed"].encode()))
            selector = untyped(payload)["contract_sha256"]
        except (InvalidToken, KeyError, ValueError, TypeError, AttributeError):
            raise ConnectorError("operation_payload_invalid") from None
        if not isinstance(selector, str) or len(selector) != 64:
            raise ConnectorError("operation_payload_invalid")
        return selector

    def cipher(self):
        if self.scoped:
            self.verify_binding()
        path = self.root / "operation-key.bin"
        if not path.exists():
            data = {}
            if self.path.exists():
                data = json.loads(self.path.read_text(encoding="utf-8"))
            if (data.get("operations") or any((self.root / "observations").glob("*.fernet"))
                    or any((self.root / "collections").glob("*.fernet"))
                    or any((self.root / "objects").glob("*.fernet"))):
                raise ConnectorError("private_key_missing; restore original key")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(Fernet.generate_key())
                f.flush()
                os.fsync(f.fileno())
        return Fernet(path.read_bytes())

    def approve_commands(self, grant_id, *, authorization_ref, commands):
        """Append concrete prepared commands under the SAME authorized task. Never refill/extend scope/time."""
        if not isinstance(commands, dict) or not commands:
            raise ConnectorError("invalid_command_approval")
        with self.session() as s:
            grant = s.grant(grant_id, "api_write")
            if authorization_ref != grant["authorization_ref"]:
                raise ConnectorError("grant_authorization_ref_mismatch")
            additions = {}
            for key, fp in commands.items():
                key = operation_id(key)
                op = s.data["operations"].get(key, {})
                if op.get("kind") != "api" or not isinstance(fp, str) or fp != op.get("fingerprint"):
                    raise ConnectorError("api_command_approval_mismatch")
                if self.command_contract(op) != grant.get("contract_sha256"):
                    raise ConnectorError("api_contract_grant_mismatch")
                if key in grant["commands"]:
                    if grant["commands"][key] != fp:
                        raise ConnectorError("api_command_approval_mismatch")
                    continue
                if op["state"] != "prepared":
                    raise ConnectorError("only_unsent_commands_can_be_approved")
                additions[key] = fp
            if additions:
                grant["commands"].update(additions)
                grant.setdefault("approval_amendments", []).append({"at": now().isoformat(), "commands": additions})
                s.save()
            return grant

    def save_observation(self, record, body):
        """Immutable encrypted response evidence; never an implicit GET cache."""
        root = self.root / "observations"
        root.mkdir(exist_ok=True, mode=0o700)
        payload = {"request_id": record["id"], "path": record["path"],
                   "query_hash": record["query_hash"], "body": base64.b64encode(body).decode()}
        if record.get("command_id"):
            payload.update(command_id=record["command_id"], method=record["method"], grant_id=record["grant_id"])
        data = self.cipher().encrypt(json.dumps(payload).encode())
        fd, name = tempfile.mkstemp(prefix=".pending-", dir=root)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(name, 0o600)
            target = root / (record["id"] + ".fernet")
            if target.exists():
                raise ConnectorError("observation_already_exists")
            os.replace(name, target)
            return target.name
        finally:
            if os.path.exists(name):
                os.unlink(name)
