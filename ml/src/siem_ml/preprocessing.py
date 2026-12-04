"""Train-only sparse encoding and optional numeric scaling."""
import numpy as np
from scipy import sparse
from sklearn.preprocessing import OneHotEncoder, StandardScaler


class Preprocessor:
    def __init__(self, contract, scale):
        self.contract = contract
        self.numeric = tuple(k for k in contract.columns if contract.fields[k]["dtype"] != "category")
        self.categories = tuple(k for k in contract.columns if contract.fields[k]["dtype"] == "category")
        self.encoder = OneHotEncoder(handle_unknown="ignore", max_categories=128, sparse_output=True, dtype=np.float32)
        self.scaler = StandardScaler(with_mean=False) if scale and self.numeric else None

    @staticmethod
    def _stack(data, keys):
        return np.column_stack([data[k] for k in keys])

    def fit(self, data):
        self._validate(data)
        if self.categories:
            self.encoder.fit(self._stack(data, self.categories))
        if self.scaler is not None:
            self.scaler.fit(self._stack(data, self.numeric))
        self.fitted_ = True
        return self

    def _validate(self, data):
        if tuple(data) != self.contract.columns:
            raise ValueError("Feature column order or schema mismatch")

    def unknown(self, data):
        return {name: ~np.isin(data[name], vocab)
                for name, vocab in zip(self.categories, getattr(self.encoder, "categories_", ()), strict=True)}

    def transform(self, data):
        self._validate(data)
        if not getattr(self, "fitted_", False):
            raise ValueError("Preprocessor is not fitted")
        parts = []
        if self.numeric:
            numeric = self._stack(data, self.numeric)
            if self.scaler is not None:
                numeric = self.scaler.transform(numeric)
            parts.append(sparse.csr_matrix(numeric, dtype=np.float32))
        if self.categories:
            parts.append(self.encoder.transform(self._stack(data, self.categories)))
        return sparse.hstack(parts, format="csr", dtype=np.float32)
