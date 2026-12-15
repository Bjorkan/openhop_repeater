"""Persistent device polling identity, never shared with an analyzer."""

import os
import stat
import tempfile
from pathlib import Path

from openhop_core.protocol import LocalIdentity


def load_polling_identity(path: Path, forbidden_prefixes=()):
    """Load or atomically create a private seed; never silently rotate a key.

    The caller passes the prefixes of all local server and companion identities.
    A collision on an existing key requires explicit operator intervention.
    The storage directory must be controlled by the daemon.
    """
    path = Path(path)
    forbidden = set(forbidden_prefixes) | {0, 255}

    def read():
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise ValueError("polling identity must be a private regular file")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                seed = handle.read(33)
            if len(seed) != 32:
                raise ValueError("invalid polling identity seed")
            identity = LocalIdentity(seed=seed)
            if identity.get_public_key()[0] in forbidden:
                raise ValueError("polling identity prefix conflicts with a local identity")
            return identity
        finally:
            os.close(fd)

    try:
        return read()
    except FileNotFoundError:
        pass
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    for _ in range(1024):
        identity = LocalIdentity()
        if identity.get_public_key()[0] not in forbidden:
            break
    else:
        raise ValueError("no available polling identity prefix")
    fd, temporary = tempfile.mkstemp(prefix=".poll-key-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(identity.get_signing_key_bytes())
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            pass  # another daemon won; load its key, never overwrite
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return read()
    finally:
        os.unlink(temporary)
