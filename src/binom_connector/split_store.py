"""Private split journals over the selected SDK key and a per-job process lock."""

import json
import os
from contextlib import contextmanager

from cryptography.fernet import InvalidToken

from .errors import ConnectorError
from .security import operation_id
from .state import now, typed, untyped


class SplitJournal:
    def __init__(self, state):
        self.state = state
        self.root = state.root / "split-jobs"

    def path(self, job_id):
        return self.root / (operation_id(job_id) + ".fernet")

    @contextmanager
    def lock(self, job_id):
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = self.path(job_id).with_suffix(".lock")
        with path.open("a+b") as handle:
            if handle.tell() == 0:
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            try:
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise ConnectorError("split_job_busy") from None
            try:
                yield
            finally:
                handle.seek(0)
                if os.name == "nt":
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def load(self, job_id):
        path = self.path(job_id)
        if not path.is_file():
            raise ConnectorError("split_job_not_found")
        try:
            envelope = untyped(json.loads(self.state.cipher().decrypt(path.read_bytes())))
            if envelope["binding"] != self.state.binding or envelope["id"] != operation_id(job_id):
                raise ConnectorError("split_journal_binding_mismatch")
            return envelope
        except OSError, InvalidToken, ValueError, KeyError:
            raise ConnectorError("split_journal_invalid") from None

    def save(self, job):
        job["updated_at"] = now().isoformat()
        path = self.path(job["id"])
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        body = self.state.cipher().encrypt(json.dumps(typed(job), ensure_ascii=False).encode())
        pending = path.with_suffix(".pending")
        with pending.open("wb") as stream:
            os.chmod(pending, 0o600)
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending, path)
