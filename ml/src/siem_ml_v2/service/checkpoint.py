"""Checksummed snapshots for trusted local state, independent of static model assets."""
from hashlib import sha256
import hmac
import pickle
import zlib

from .storage import atomic_write

VERSION = b"SIEM-G4-1\n"


def encode(state):
    payload = zlib.compress(pickle.dumps(state, protocol=pickle.HIGHEST_PROTOCOL), 1)
    return VERSION + sha256(payload).digest() + payload


def decode(blob):
    head = len(VERSION)
    if not blob.startswith(VERSION) or len(blob) <= head + 32:
        raise ValueError("unsupported checkpoint version")
    digest, payload = blob[head:head + 32], blob[head + 32:]
    if not hmac.compare_digest(digest, sha256(payload).digest()):
        raise ValueError("invalid checkpoint checksum")
    return pickle.loads(zlib.decompress(payload))


def publish(path, blob):
    atomic_write(path, blob)
