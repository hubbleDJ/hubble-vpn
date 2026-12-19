"""Atomic writes of private JSON data; importing this module has no side effects."""
import json
import os
from pathlib import Path
import tempfile


def private_json(path, value, *, max_bytes=None):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".pending-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream)
            stream.flush()
            if max_bytes is not None and stream.tell() > max_bytes:
                raise ValueError("Private catalog too large")
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
