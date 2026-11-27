import json
from datetime import timedelta

import pytest

from rbacreplay.authorizer import authorize
from rbacreplay.replay import iter_events, parse_event, replay
from tests.helpers import (
    at,
    crb,
    crole,
    event,
    events,
    group,
    rb,
    req,
    rule,
    stamp,
    state,
    user,
)

READ_PODS = rule([""], ["pods"], ["get"])
RBAC = "rbac.authorization.k8s.io"
ADMIN = rule([RBAC], ["*"], ["*"])


def binding_create(seconds, creator, name, ref, *subjects, code=201, ns=None):
    if ns:
        body = rb(ns, name, "ClusterRole", ref, *subjects)
        return event(
            seconds, creator, "create", "rolebindings", ns=ns, name=name, body=body, code=code
        )
    return event(
        seconds,
        creator,
        "create",
        "clusterrolebindings",
        name=name,
        body=crb(name, ref, *subjects),
        code=code,
    )


def root_state(*docs):
    return state(crole("admin", ADMIN), crb("adm", "admin", user("root")), *docs)


def test_can_differs_one_second_before_and_after_creation_and_deletion():
    base = root_state(crole("reader", READ_PODS))
    evs = events(
        binding_create(100, "root", "b1", "reader", user("alice")),
        event(200, "root", "delete", "clusterrolebindings", name="b1"),
    )
    result = replay(base, evs)
    ask = req("alice", "get", "pods", ns="a")
    assert not result.can(ask, at(99))
    assert result.can(ask, at(101))
    assert result.can(ask, at(199))
    assert not result.can(ask, at(201))
    assert result.applied_writes == 2


def test_the_write_itself_is_authorized_by_the_state_before_it():
    base = root_state()
    denied_first = replay(
        base, events(binding_create(10, "mallory", "b1", "admin", user("mallory")))
    )
    assert denied_first.outcomes[0].allowed is False
    evs = events(
        binding_create(10, "root", "b1", "admin", user("mallory")),
        binding_create(20, "mallory", "b2", "admin", user("mallory")),
    )
    assert [o.allowed for o in replay(base, evs).outcomes] == [True, True]


def test_failed_write_leaves_state_unchanged():
    base = state(crole("reader", READ_PODS))
    evs = events(
        binding_create(10, "x", "b1", "reader", user("alice"), code=403),
        binding_create(20, "x", "b2", "reader", user("alice"), code=409),
        binding_create(30, "x", "b3", "reader", user("alice"), code=500),
    )
    result = replay(base, evs)
    assert len(result.timeline.versions) == 1
    assert result.failed_writes == 3 and result.applied_writes == 0
    assert not result.can(req("alice", "get", "pods", ns="a"), at(1000))


def test_aggregate_extends_from_the_events_timestamp_onward_not_before():
    label = {"agg": "view"}
    base = root_state(crole("view", aggregate=[label]), crb("v", "view", user("alice")))
    new_role = crole("view-pods", READ_PODS, labels=label)
    evs = events(
        event(500, "root", "create", "clusterroles", name="view-pods", body=new_role, code=201)
    )
    result = replay(base, evs)
    ask = req("alice", "get", "pods", ns="a")
    assert not result.can(ask, at(0))
    assert not result.can(ask, at(499.9))
    assert result.can(ask, at(500.1))


def test_update_patch_and_delete_are_applied():
    base = root_state(
        crole("c", rule([""], ["pods"], ["get"]), rule([""], ["services"], ["get"])),
        crb("b", "c", user("alice")),
    )
    evs = events(
        event(
            10,
            "root",
            "update",
            "clusterroles",
            name="c",
            body=crole("c", rule([""], ["secrets"], ["get"])),
        ),
        event(
            20, "root", "patch", "clusterrolebindings", name="b", body={"subjects": [user("bob")]}
        ),
        event(30, "root", "delete", "clusterroles", name="c"),
    )
    result = replay(base, evs)
    pods = req("alice", "get", "pods", ns="a")
    secrets = req("alice", "get", "secrets", ns="a")
    bob_secrets = req("bob", "get", "secrets", ns="a")
    assert result.can(pods, at(5))
    assert not result.can(pods, at(15)) and result.can(secrets, at(15))
    assert not result.can(secrets, at(25)) and result.can(bob_secrets, at(25))
    assert not result.can(bob_secrets, at(35))  # role deleted: the binding dangles


def test_write_without_request_object_is_reported_not_guessed():
    result = replay(
        state(), events(event(5, "root", "create", "clusterrolebindings", name="b", code=201))
    )
    assert len(result.timeline.versions) == 1
    assert [note for _, note in result.unapplied] == [
        "create without requestObject (audit level too low)"
    ]


def test_patch_and_delete_of_unknown_objects_are_reported():
    evs = events(
        event(5, "root", "patch", "clusterrolebindings", name="nope", body={"subjects": []}),
        event(6, "root", "delete", "clusterrolebindings", name="nope"),
    )
    result = replay(state(), evs)
    assert len(result.unapplied) == 2 and result.applied_writes == 0


def test_events_are_ordered_by_time_not_by_file_position():
    base = root_state(crole("reader", READ_PODS))
    late = binding_create(50, "root", "b1", "reader", user("alice"))
    use = event(60, "alice", "get", "pods", ns="a", name="p")
    result = replay(base, events(use, late))
    times = [o.event.time for o in result.outcomes]
    assert times == sorted(times)
    assert result.outcomes[-1].allowed  # the use at t=60 sees the binding made at t=50


def test_only_response_complete_events_count():
    raw = [
        event(1, "a", "get", "pods", ns="n", stage="RequestReceived"),
        event(2, "a", "get", "pods", ns="n", stage="ResponseStarted"),
        event(3, "a", "get", "pods", ns="n"),
    ]
    assert len(events(*raw)) == 1


def test_known_groups_come_from_the_log_and_service_accounts_get_implicit_ones():
    evs = events(event(1, "alice", "get", "pods", ns="n", groups=["devs", "system:authenticated"]))
    result = replay(state(), evs)
    ask = result.request_for("alice", "get", "pods", namespace="n")
    assert set(ask.groups) == {"devs", "system:authenticated"}
    sa_req = result.request_for("system:serviceaccount:ci:bot", "get", "pods", namespace="n")
    assert set(sa_req.groups) == {
        "system:serviceaccounts",
        "system:serviceaccounts:ci",
        "system:authenticated",
    }
    assert result.request_for("a", "create", "pods/exec").subresource == "exec"


def test_audit_lines_parse_from_json_and_skip_blank_lines():
    lines = [
        json.dumps(event(1, "a", "get", "pods", ns="n")),
        "",
        json.dumps(event(2, "a", "list", "pods", ns="n")),
        "  ",
    ]
    parsed = list(iter_events(lines))
    assert [e.verb for e in parsed] == ["get", "list"]
    assert parsed[1].time - parsed[0].time == timedelta(seconds=1)


def test_event_without_timestamp_is_rejected():
    bad = event(1, "a", "get", "pods")
    del bad["stageTimestamp"]
    with pytest.raises(ValueError, match="timestamp"):
        parse_event(bad, 0)


def test_each_version_holds_the_state_for_its_own_interval():
    base = root_state(crole("reader", READ_PODS))
    result = replay(base, events(binding_create(10, "root", "b1", "reader", group("g"))))
    ask = req("alice", "get", "pods", ns="a", groups=["g"])
    assert [authorize(v.state, ask) for v in result.timeline.versions] == [False, True]


def test_requests_are_authorized_at_receipt_not_completion():
    base = root_state(crole("reader", READ_PODS))
    # a slow exec is received at t=10 (before the grant at t=50) but completes at t=90
    slow = event(90, "alice", "get", "pods", ns="a", name="p", decision="forbid")
    slow["requestReceivedTimestamp"] = stamp(10)
    grant = binding_create(50, "root", "b1", "reader", user("alice"))
    result = replay(base, events(slow, grant))
    outcome = next(o for o in result.outcomes if o.event.user == "alice")
    assert outcome.event.time == at(10)
    assert not outcome.allowed and outcome.agrees
    assert result.outcomes[0].event.user == "alice"  # ordered by receipt, ahead of the grant


def test_completion_time_is_the_fallback_when_receipt_is_missing():
    assert events(event(7, "alice", "get", "pods"))[0].time == at(7)


def test_deletecollection_removes_every_binding_in_the_namespace_only():
    base = root_state(
        crole("reader", READ_PODS),
        rb("a", "b1", "ClusterRole", "reader", user("alice")),
        rb("a", "b2", "ClusterRole", "reader", user("bob")),
        rb("b", "b3", "ClusterRole", "reader", user("carol")),
    )
    wipe = event(100, "root", "deletecollection", "rolebindings", ns="a")
    result = replay(base, events(wipe))
    assert result.applied_writes == 1 and not result.unapplied
    assert result.can(req("alice", "get", "pods", ns="a"), at(99))
    assert not result.can(req("alice", "get", "pods", ns="a"), at(101))
    assert not result.can(req("bob", "get", "pods", ns="a"), at(101))
    assert result.can(req("carol", "get", "pods", ns="b"), at(101))


def test_deletecollection_with_a_selector_is_reported_not_guessed():
    raw = event(100, "root", "deletecollection", "clusterrolebindings")
    raw["requestURI"] = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings?labelSelector=a%3Db"
    result = replay(root_state(), events(raw))
    assert result.applied_writes == 0
    assert [n for _, n in result.unapplied] == [
        "deletecollection with a selector (the matched objects are not logged)"
    ]
