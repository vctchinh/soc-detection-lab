"""Grouped validation using feature fingerprints, independent of the label."""
import hashlib

import numpy as np
from sklearn.model_selection import StratifiedGroupKFold

from .common import CLASSES


def row_keys(columns):
    keys = []
    for row in zip(*columns.values(), strict=True):
        digest = hashlib.blake2b(digest_size=16)
        for value in row:
            if isinstance(value, str):
                data = value.encode()
                digest.update(len(data).to_bytes(2, "big"))
                digest.update(data)
            else:
                digest.update(value.tobytes())
        keys.append(digest.digest())
    return keys


def matrix_keys(matrix):
    matrix = matrix.tocsr(copy=True)
    matrix.sum_duplicates()
    matrix.eliminate_zeros()
    matrix.sort_indices()
    result = []
    for start, end in zip(matrix.indptr[:-1], matrix.indptr[1:], strict=True):
        digest = hashlib.blake2b(digest_size=16)
        digest.update(matrix.indices[start:end].astype("<i4", copy=False).tobytes())
        digest.update(matrix.data[start:end].astype("<f4", copy=False).tobytes())
        result.append(digest.digest())
    return result


def support(y):
    return dict(zip(CLASSES, np.bincount(y, minlength=len(CLASSES)).tolist(), strict=True))


def conflicts(keys, y):
    groups = {}
    for key, label in zip(keys, y, strict=True):
        mask, rows = groups.get(key, (0, 0))
        groups[key] = mask | (1 << int(label)), rows + 1
    values = [n for mask, n in groups.values() if mask.bit_count() > 1]
    return {"keys": len(groups), "conflicting_keys": len(values), "rows_in_conflict": sum(values)}


def grouped_split(keys, y, seed, folds):
    groups = np.array([key.hex() for key in keys])
    total = np.bincount(y, minlength=len(CLASSES))
    if (total == 0).any():
        raise ValueError("Training source does not contain all ten classes")
    splitter = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=seed)

    def cost(pair):
        train, val = pair
        count = np.bincount(y[val], minlength=len(CLASSES))
        train_count = total - count
        return ((train_count == 0).sum(), (count == 0).sum(),
                float(np.mean(np.abs(count / total - 1 / folds))) + abs(len(val) / len(y) - 1 / folds))

    train, val = min(splitter.split(np.zeros(len(y), dtype=np.int8), y, groups), key=cost)
    if set(groups[train]).intersection(groups[val]) or (np.bincount(y[train], minlength=len(CLASSES)) == 0).any():
        raise ValueError("Group overlap or insufficient training class support")
    return train, val


def overlap(train_keys, other_keys):
    seen = set(train_keys)
    mask = np.fromiter((key in seen for key in other_keys), dtype=bool, count=len(other_keys))
    return mask, {"shared_keys": len(seen.intersection(other_keys)), "seen_rows": int(mask.sum()),
                  "unseen_rows": int((~mask).sum())}


def select_columns(columns, indices):
    return {name: values[indices] for name, values in columns.items()}
