import json
from collections import Counter

import yaml

from rbacreplay.gen import generate


def test_default_dataset_has_the_documented_shape(dataset):
    assert len(dataset.events) == 25000
    kinds = Counter(d["kind"] for d in dataset.snapshot)
    assert 55 <= kinds["Role"] + kinds["ClusterRole"] <= 70
    assert 75 <= kinds["RoleBinding"] + kinds["ClusterRoleBinding"] <= 90
    namespaces = {
        d["metadata"]["namespace"] for d in dataset.snapshot if d["kind"] in ("Role", "RoleBinding")
    }
    assert len(namespaces) == 12
    users = {e["user"]["username"] for e in dataset.events}
    assert len([u for u in users if u.startswith("system:serviceaccount:")]) == 25
    assert any(r.get("resourceNames") for d in dataset.snapshot for r in d.get("rules", [])), (
        "resourceNames rules"
    )
    assert any(d.get("aggregationRule") for d in dataset.snapshot)
    assert any("*" in r.get("verbs", []) for d in dataset.snapshot for r in d.get("rules", []))


def test_forty_users_in_six_groups_appear_in_the_log(dataset):
    seen: dict[str, set[str]] = {}
    for e in dataset.events:
        name = e["user"]["username"]
        if not name.startswith("system:"):
            seen.setdefault(name, set()).update(
                g for g in e["user"]["groups"] if g != "system:authenticated"
            )
    assert len(seen) == 40
    assert len(set().union(*seen.values())) == 6


def test_events_span_two_days_and_are_audit_v1_response_complete(dataset):
    stamps = [e["stageTimestamp"] for e in dataset.events]
    assert stamps == sorted(stamps)
    assert stamps[0].startswith("2026-03-09") and stamps[-1].startswith("2026-03-10")
    assert {e["apiVersion"] for e in dataset.events} == {"audit.k8s.io/v1"}
    assert {e["stage"] for e in dataset.events} == {"ResponseComplete"}
    assert len({e["auditID"] for e in dataset.events}) == len(dataset.events)
    decisions = {e["annotations"]["authorization.k8s.io/decision"] for e in dataset.events}
    assert decisions == {"allow", "forbid"}


def test_failed_rbac_write_is_logged_with_403_and_a_body(dataset):
    truth = dataset.truth["failed_write"]
    ev = next(e for e in dataset.events if e["auditID"] == truth["audit_id"])
    assert ev["responseStatus"]["code"] == 403
    assert ev["objectRef"]["resource"] == "clusterrolebindings"
    assert ev["verb"] == "create" and ev["requestObject"]["roleRef"]["name"]
    assert ev["user"]["username"] == truth["subject"]


def test_same_seed_gives_identical_output_and_other_seeds_differ():
    a, b, c = generate(5, 400), generate(5, 400), generate(6, 400)
    assert a.events == b.events and a.snapshot == b.snapshot
    assert a.events != c.events


def test_small_dataset_still_contains_every_injected_scenario():
    ds = generate(3, 300)
    ids = {e["auditID"] for e in ds.events}
    assert {t["audit_id"] for t in ds.truth.values()} <= ids


def test_write_round_trips_through_yaml_and_json_lines(dataset, tmp_path):
    snap, audit = dataset.write(tmp_path / "out")
    assert list(yaml.safe_load_all(snap.read_text(encoding="utf-8"))) == dataset.snapshot
    lines = audit.read_text(encoding="utf-8").splitlines()
    assert len(lines) == len(dataset.events)
    assert json.loads(lines[0]) == dataset.events[0]
