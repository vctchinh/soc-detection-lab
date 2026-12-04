"""Allowlisted estimator registry."""
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression

FACTORIES = {}


def register_estimator(name, constructor, *, scale=False, parallel=False, seeded=True):
    if name in FACTORIES:
        raise ValueError(f"Estimator already registered: {name}")
    FACTORIES[name] = constructor, scale, parallel, seeded


register_estimator("dummy", DummyClassifier)
register_estimator("logistic", LogisticRegression, scale=True)
register_estimator("random_forest", RandomForestClassifier, parallel=True)


def make_estimator(name, params, seed, threads):
    constructor, scale, parallel, seeded = FACTORIES[name]
    if {"n_jobs", "random_state"} & params.keys():
        raise ValueError("Use top-level seed and threads")
    params = dict(params)
    if parallel:
        params["n_jobs"] = threads
    if seeded:
        params["random_state"] = seed
    return constructor(**params), scale
