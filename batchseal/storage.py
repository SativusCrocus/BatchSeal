"""Private atomic JSON writes and cooperative process exclusion."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile


@contextmanager
def exclusive_lock(path: Path):
    """Fail closed on contention; a crash may require manual lock recovery."""
    lock = path.with_name(path.name + ".write-lock")
    fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        yield
    finally:
        os.close(fd)
        lock.unlink()


def atomic_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise ValueError("SYMLINK_OUTPUT_REJECTED")
    fd, temp = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        if os.name == "posix":
            dirfd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def read_bytes(path: Path, limit: int = 8 * 1024 * 1024) -> bytes:
    """Read a bounded regular file without following a final symlink."""
    import stat
    if path.is_symlink():
        raise ValueError("SYMLINK_INPUT_REJECTED")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("REGULAR_BOUNDED_FILE_REQUIRED")
        value = stream.read(limit + 1)
        if len(value) > limit:
            raise ValueError("FILE_TOO_LARGE")
        return value


def read_json(path: Path, limit: int = 8 * 1024 * 1024):
    return json.loads(read_bytes(path, limit))


def atomic_bytes(path: Path, value: bytes):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise ValueError("SYMLINK_OUTPUT_REJECTED")
    fd, temp = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        if os.name == "posix":
            dirfd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def contained_path(root: Path, relative: str) -> Path:
    """Reject traversal and every symlink below an already-resolved workspace."""
    candidate = Path(relative)
    if candidate.is_absolute() or not candidate.parts or any(p in ("..", ".") for p in candidate.parts):
        raise ValueError("INVALID_RELATIVE_PATH")
    current = root
    for part in candidate.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("SYMLINK_PATH_REJECTED")
    if not current.resolve().is_relative_to(root):
        raise ValueError("PATH_OUTSIDE_WORKSPACE")
    return current
