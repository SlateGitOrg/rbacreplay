import pytest

from rbacreplay.explain import explain_event, explain_request
from rbacreplay.replay import replay
from tests.helpers import at, crb, crole, event, events, req, rule, user
from tests.test_replay import binding_create, root_state

SECRETS = rule([""], ["secrets"], ["get"])


def test_deployer_secrets_read_names_the_self_created_binding_and_cluster_admin(dataset, replayed):
    truth = dataset.truth["grant_then_use"]
    ex = explain_event(replayed, truth["audit_id"])
    assert ex.allowed
    assert len(ex.grants) == 1
    only = ex.grants[0]
    assert only.grant.binding.name == "ci-deployer-bootstrap"
    assert (only.grant.role_kind, only.grant.role_name) == ("ClusterRole", "cluster-admin")
    assert only.origin is not None and only.origin.cause is not None
    assert only.origin.cause.user == "system:serviceaccount:ci:deployer"
    text = "\n".join(ex.lines())
    assert "ClusterRoleBinding/ci-deployer-bootstrap -> ClusterRole/cluster-admin" in text
    assert "rule #0 of ClusterRole/cluster-admin" in text
    assert "created by system:serviceaccount:ci:deployer" in text
    assert "logged:   allow" in text


def test_snapshot_binding_is_reported_as_present_in_the_initial_snapshot():
    initial = root_state()
    result = replay(initial, events(event(5, "root", "list", "rolebindings", ns="a")))
    ex = explain_event(result, result.outcomes[0].event.audit_id)
    assert ex.allowed
    assert "binding present in the initial snapshot" in "\n".join(ex.lines())


def test_denied_request_has_no_grants_and_says_so():
    result = replay(
        root_state(),
        events(event(5, "nobody", "get", "secrets", ns="a", name="s", decision="forbid", code=403)),
    )
    ex = explain_event(result, result.outcomes[0].event.audit_id)
    assert not ex.allowed and ex.grants == ()
    assert "no binding grants this request (deny by default)" in "\n".join(ex.lines())


def test_explain_request_uses_the_state_at_the_instant():
    initial = root_state(crole("secrets", SECRETS))
    result = replay(initial, events(binding_create(100, "root", "b", "secrets", user("bob"))))
    ask = req("bob", "get", "secrets", ns="a", name="s")
    before = explain_request(result, ask, at(99))
    after = explain_request(result, ask, at(101))
    assert not before.allowed and before.grants == ()
    assert after.allowed and after.grants[0].grant.binding.name == "b"
    assert after.version == before.version + 1


def test_explain_names_the_rule_index_that_matched():
    two = crole("two", rule([""], ["services"], ["get"]), SECRETS)
    result = replay(root_state(two, crb("t", "two", user("bob"))), [])
    ex = explain_request(result, req("bob", "get", "secrets", ns="a"), at(0))
    assert "rule #1 of ClusterRole/two" in "\n".join(ex.lines())


def test_unknown_audit_id_is_a_key_error():
    result = replay(root_state(), [])
    with pytest.raises(KeyError, match="no audit event"):
        explain_event(result, "nope")
