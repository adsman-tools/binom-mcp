"""Atomic, no-replace publication of files owned by a local profile."""

import os
from contextlib import contextmanager
from tempfile import NamedTemporaryFile

from .errors import ConnectorError


def export_directory(root, *, invalid_code):
    directory = root.resolve(strict=True) / "exports"
    directory.mkdir(exist_ok=True, mode=0o700)
    if directory.resolve(strict=True) != directory:
        raise ConnectorError(invalid_code)
    return directory


@contextmanager
def publish_new_export(path, *, prefix, mode, **file_options):
    # Create the temporary file with owner-only mode on POSIX and inherit
    # the protected export directory's permissions on Windows.
    with NamedTemporaryFile(mode=mode, prefix=prefix, dir=path.parent,
                            delete_on_close=False, **file_options) as pending:
        yield pending
        pending.flush()
        os.fsync(pending.fileno())
        pending.close()
        # Both operations publish a closed file atomically and refuse an existing name.
        if os.name == "nt":
            os.rename(pending.name, path)
        else:
            os.link(pending.name, path)
