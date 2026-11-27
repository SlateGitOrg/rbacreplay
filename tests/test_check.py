from rbacreplay import authorizer
from rbacreplay.check import check
from rbacreplay.render import check_report
from rbacreplay.replay import replay
from tests.conftest import replay_dataset
from tests.helpers import crb, crole, event, events, rule, state, user

REMOVED = ("RoleBinding", "staging", "sre-edit")


def test_generated_log_replays_with_zero_mismatches(dataset, replayed):
    summary = check(replayed)
    assert summary.events == 25000
    assert summary.compared == 25000
    assert summary.agreed == 25000
    assert summary.mismatches == ()
    assert summary.rbac_writes_applied == 8
    assert summary.rbac_writes_unapplied == 0
    assert summary.ok


def test_log_has_both_decisions_in_volume(dataset):
    decisions = [e["annotations"]["authorization.k8s.io/decision"] for e in dataset.events]
    assert decisions.count("forbid") > 500
    assert decisions.count("allow") > 20000


def test_removing_a_binding_breaks_exactly_the_requests_only_it_allowed(dataset):
    expected = dataset.lost_without(*REMOVED)
    assert len(expected) == 44
    summary = check(replay_dataset(dataset, drop=REMOVED))
    got = [m.outcome.event.audit_id for m in summary.mismatches]
    assert len(got) == 44
    assert set(got) == set(expected)
    assert all(m.outcome.logged and not m.outcome.allowed for m in summary.mismatches)
    assert not summary.ok


def test_mismatch_lists_the_bindings_the_replay_saw(dataset):
    summary = check(replay_dataset(dataset, drop=REMOVED))
    first = summary.mismatches[0]
    assert first.outcome.request.user.startswith("ops-")
    assert first.bindings == (
        "ClusterRoleBinding/discovery-authenticated -> ClusterRole/discovery",
        "ClusterRoleBinding/sre-log-reader -> ClusterRole/pod-log-reader",
        "ClusterRoleBinding/sre-node-reader -> ClusterRole/node-reader",
        "ClusterRoleBinding/sre-rbac-viewer -> ClusterRole/rbac-viewer",
        "ClusterRoleBinding/sre-view -> ClusterRole/view",
    )
    report = check_report(summary, show=1)
    assert "MISMATCH" in report and "API server: allow, replay: forbid" in report
    assert "ClusterRoleBinding/sre-view -> ClusterRole/view" in report
    assert "... and 43 more" in report


def test_the_check_notices_a_broken_authorizer(dataset, monkeypatch):
    # make resourceNames satisfiable by create, which Kubernetes never does
    monkeypatch.setattr(authorizer, "NAMELESS_VERBS", frozenset())
    summary = check(replay_dataset(dataset))
    assert len(summary.mismatches) > 0
    assert all(not m.outcome.logged and m.outcome.allowed for m in summary.mismatches)
    assert {m.outcome.request.verb for m in summary.mismatches} == {"create"}


def test_events_without_a_logged_decision_are_not_compared():
    base = state(crole("c", rule([""], ["pods"], ["get"])), crb("b", "c", user("alice")))
    evs = events(
        event(1, "alice", "get", "pods", ns="a", decision=None),
        event(2, "alice", "get", "pods", ns="a", decision="forbid", audit_id="mismatched"),
        event(3, "alice", "get", "pods", ns="a", decision="allow"),
    )
    summary = check(replay(base, evs))
    assert (summary.compared, summary.unlogged, summary.agreed) == (2, 1, 1)
    assert len(summary.mismatches) == 1
    assert summary.mismatches[0].outcome.event.audit_id == "mismatched"
    assert "no logged decision:  1" in check_report(summary)
