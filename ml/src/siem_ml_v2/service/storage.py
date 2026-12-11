"""Linux scratch storage and atomic publication of local artifacts."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile, TemporaryDirectory


def scratch_path(path=None):
    root = Path(path or os.environ.get("AIT_SCRATCH") or Path.home() / ".cache/siem-ml-scratch").resolve()
    if re.match(r"^/mnt/[a-z](?:/|$)", str(root)):
        raise ValueError("SQLite scratch must be on the Linux filesystem")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    return root


@contextmanager
def work_database(name):
    with TemporaryDirectory(prefix=name + "-", dir=scratch_path()) as directory:
        yield Path(directory) / "scores.sqlite"


def fsync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path, data):
    with NamedTemporaryFile(dir=path.parent, prefix=path.name + ".", delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            os.replace(temporary, path)
            fsync_directory(path.parent)
        finally:
            temporary.unlink(missing_ok=True)


def export_database(db, target):
    if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
        raise RuntimeError("SQLite integrity check failed")
    temporary = target.with_suffix(target.suffix + ".part")
    try:
        db.execute("VACUUM INTO ?", (str(temporary),))
        with temporary.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(temporary, target)
        fsync_directory(target.parent)
    finally:
        temporary.unlink(missing_ok=True)
