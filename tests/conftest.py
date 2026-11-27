from __future__ import annotations

import pytest

from rbacreplay.authorizer import RBACState
from rbacreplay.gen import Dataset, generate
from rbacreplay.model import parse_object
from rbacreplay.replay import ReplayResult, parse_event, replay


def replay_dataset(ds: Dataset, drop: tuple[str, str, str] | None = None) -> ReplayResult:
    docs = [
        d
        for d in ds.snapshot
        if drop is None
        or (d["kind"], d["metadata"].get("namespace", ""), d["metadata"]["name"]) != drop
    ]
    state = RBACState(parse_object(d) for d in docs)
    events = [parse_event(e, i) for i, e in enumerate(ds.events)]
    return replay(state, [e for e in events if e is not None])


@pytest.fixture(scope="session")
def dataset() -> Dataset:
    return generate(29)


@pytest.fixture(scope="session")
def replayed(dataset: Dataset) -> ReplayResult:
    return replay_dataset(dataset)
