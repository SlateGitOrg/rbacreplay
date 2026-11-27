"""Hand-written authorization fixtures. Each case states the Kubernetes answer."""

import pytest

from rbacreplay.authorizer import authorize, grants
from tests.helpers import crb, crole, group, rb, req, role, rule, sa, state, user

POD_READER = rule([""], ["pods"], ["get", "list", "watch"])


def test_default_is_deny():
    assert not authorize(state(), req("alice", "get", "pods", ns="a"))
    assert not authorize(state(crole("c", POD_READER)), req("alice", "get", "pods", ns="a"))


def test_rolebinding_to_clusterrole_is_scoped_to_the_binding_namespace():
    s = state(crole("reader", POD_READER), rb("a", "b", "ClusterRole", "reader", user("alice")))
    assert authorize(s, req("alice", "get", "pods", ns="a"))
    assert not authorize(s, req("alice", "get", "pods", ns="b"))
    assert not authorize(s, req("alice", "list", "pods"))  # all-namespaces list
    assert not authorize(s, req("alice", "list", "nodes"))


def test_clusterrolebinding_applies_in_every_namespace_and_cluster_wide():
    s = state(crole("reader", POD_READER), crb("b", "reader", user("alice")))
    assert authorize(s, req("alice", "get", "pods", ns="a"))
    assert authorize(s, req("alice", "get", "pods", ns="zzz"))
    assert authorize(s, req("alice", "list", "pods"))
    assert not authorize(s, req("alice", "delete", "pods", ns="a"))
    assert not authorize(s, req("bob", "get", "pods", ns="a"))


def test_rolebinding_to_role_uses_the_role_in_its_own_namespace_only():
    s = state(
        role("a", "r", POD_READER),
        rb("b", "bad", "Role", "r", user("alice")),  # no Role b/r exists: dangling
        rb("a", "ok", "Role", "r", user("bob")),
    )
    assert not authorize(s, req("alice", "get", "pods", ns="b"))
    assert not authorize(s, req("alice", "get", "pods", ns="a"))
    assert authorize(s, req("bob", "get", "pods", ns="a"))


@pytest.mark.parametrize(
    ("verb", "name", "expected"),
    [
        ("get", "cfg", True),  # named get
        ("get", "other", False),  # different name
        ("get", "", False),  # no name at all
        ("create", "cfg", False),  # create never carries a name the rule can use
        ("deletecollection", "cfg", False),
        ("list", "", False),  # list without metadata.name selector
        ("list", "cfg", True),  # list with a name (field selector)
        ("watch", "cfg", True),
        ("update", "cfg", False),  # verb not in the rule
    ],
)
def test_resource_names(verb, name, expected):
    r = rule(
        [""], ["configmaps"], ["get", "list", "watch", "create", "deletecollection"], names=["cfg"]
    )
    s = state(role("a", "r", r), rb("a", "b", "Role", "r", user("alice")))
    assert authorize(s, req("alice", verb, "configmaps", ns="a", name=name)) is expected


def test_pods_rule_does_not_grant_exec_and_exec_does_not_grant_pods():
    s = state(
        role("a", "pods", rule([""], ["pods"], ["get", "create"])),
        role("a", "exec", rule([""], ["pods/exec"], ["create"])),
        rb("a", "b1", "Role", "pods", user("alice")),
        rb("a", "b2", "Role", "exec", user("bob")),
    )
    assert authorize(s, req("alice", "get", "pods", ns="a"))
    assert not authorize(s, req("alice", "create", "pods/exec", ns="a"))
    assert authorize(s, req("bob", "create", "pods/exec", ns="a"))
    assert not authorize(s, req("bob", "get", "pods", ns="a"))
    assert not authorize(s, req("bob", "create", "pods/log", ns="a"))


def test_star_slash_subresource_matches_but_resource_slash_star_does_not():
    s = state(
        role("a", "any-exec", rule([""], ["*/exec"], ["create"])),
        role("a", "pods-all", rule([""], ["pods/*"], ["create"])),
        rb("a", "b1", "Role", "any-exec", user("alice")),
        rb("a", "b2", "Role", "pods-all", user("bob")),
    )
    assert authorize(s, req("alice", "create", "pods/exec", ns="a"))
    assert not authorize(s, req("alice", "create", "pods/log", ns="a"))
    assert not authorize(s, req("alice", "create", "pods", ns="a"))
    assert not authorize(s, req("bob", "create", "pods/exec", ns="a"))  # Kubernetes has no "pods/*"


def test_group_subject_uses_groups_from_the_request():
    s = state(crole("c", POD_READER), crb("b", "c", group("devs")))
    assert authorize(s, req("alice", "get", "pods", ns="a", groups=["devs"]))
    assert not authorize(s, req("alice", "get", "pods", ns="a", groups=["ops"]))
    assert not authorize(s, req("alice", "get", "pods", ns="a"))


def test_system_authenticated_is_an_ordinary_group():
    s = state(crole("c", POD_READER), crb("b", "c", group("system:authenticated")))
    assert authorize(s, req("alice", "get", "pods", ns="a", groups=["system:authenticated"]))
    assert not authorize(s, req("anonymous", "get", "pods", ns="a"))


def test_service_account_subject_matches_user_name_and_not_namespace_groups_alone():
    s = state(crole("c", POD_READER), rb("a", "b", "ClusterRole", "c", sa("a", "robot")))
    assert authorize(s, req("system:serviceaccount:a:robot", "get", "pods", ns="a"))
    assert not authorize(s, req("system:serviceaccount:b:robot", "get", "pods", ns="a"))
    assert not authorize(s, req("robot", "get", "pods", ns="a"))


def test_service_account_group_bindings():
    s = state(
        crole("c", POD_READER),
        rb("a", "ns", "ClusterRole", "c", group("system:serviceaccounts:a")),
        crb("all", "c", group("system:serviceaccounts:b")),
    )
    in_a = ["system:serviceaccounts", "system:serviceaccounts:a"]
    in_b = ["system:serviceaccounts", "system:serviceaccounts:b"]
    assert authorize(s, req("system:serviceaccount:a:x", "get", "pods", ns="a", groups=in_a))
    assert not authorize(s, req("system:serviceaccount:a:x", "get", "pods", ns="b", groups=in_a))
    assert authorize(s, req("system:serviceaccount:b:y", "get", "pods", ns="q", groups=in_b))


def test_wildcard_verbs():
    s = state(crole("c", rule([""], ["pods"], ["*"])), crb("b", "c", user("alice")))
    for verb in ("get", "delete", "deletecollection", "impersonate"):
        assert authorize(s, req("alice", verb, "pods", ns="a"))
    assert not authorize(s, req("alice", "get", "secrets", ns="a"))


def test_wildcard_api_groups():
    s = state(crole("c", rule(["*"], ["deployments"], ["get"])), crb("b", "c", user("alice")))
    assert authorize(s, req("alice", "get", "deployments", ns="a", api_group="apps"))
    assert authorize(s, req("alice", "get", "deployments", ns="a", api_group="extensions"))
    assert not authorize(s, req("alice", "get", "pods", ns="a"))


def test_wildcard_resources_include_subresources():
    s = state(crole("c", rule([""], ["*"], ["get", "create"])), crb("b", "c", user("alice")))
    assert authorize(s, req("alice", "get", "pods", ns="a"))
    assert authorize(s, req("alice", "create", "pods/exec", ns="a"))
    assert not authorize(s, req("alice", "get", "deployments", ns="a", api_group="apps"))


def test_api_group_must_match_exactly():
    s = state(crole("c", rule(["apps"], ["deployments"], ["get"])), crb("b", "c", user("alice")))
    assert authorize(s, req("alice", "get", "deployments", ns="a", api_group="apps"))
    assert not authorize(s, req("alice", "get", "deployments", ns="a", api_group=""))


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/healthz", True),
        ("/healthz/ping", False),
        ("/api/v1", True),
        ("/api", False),
        ("/metrics", False),
    ],
)
def test_non_resource_urls_exact_and_prefix(path, expected):
    s = state(
        crole("c", rule([], [], ["get"], urls=["/healthz", "/api/*"])),
        crb("b", "c", user("alice")),
    )
    assert authorize(s, req("alice", "get", path=path)) is expected


def test_non_resource_requests_only_through_cluster_role_bindings_and_matching_verbs():
    nonres = crole("c", rule([], [], ["get"], urls=["*"]))
    s = state(nonres, rb("a", "b", "ClusterRole", "c", user("alice")), crb("cb", "c", user("bob")))
    assert not authorize(s, req("alice", "get", path="/healthz"))
    assert authorize(s, req("bob", "get", path="/healthz"))
    assert not authorize(s, req("bob", "post", path="/healthz"))
    # a resource rule never answers a non-resource request, nor the reverse
    s2 = state(crole("c", rule([""], ["pods"], ["*"])), crb("b", "c", user("bob")))
    assert not authorize(s2, req("bob", "get", path="/healthz"))
    assert not authorize(
        state(nonres, crb("cb", "c", user("bob"))), req("bob", "get", "pods", ns="a")
    )


def test_aggregated_role_collects_labelled_roles_and_ignores_the_rest():
    label = {"agg": "view"}
    s = state(
        crole("view", rule([""], ["secrets"], ["get"]), aggregate=[label]),  # own rules ignored
        crole("pods", POD_READER, labels=label),
        crole("other", rule([""], ["services"], ["get"]), labels={"agg": "edit"}),
        crb("b", "view", user("alice")),
    )
    assert authorize(s, req("alice", "get", "pods", ns="a"))
    assert not authorize(s, req("alice", "get", "services", ns="a"))
    assert not authorize(s, req("alice", "get", "secrets", ns="a"))


def test_aggregation_needs_every_label_of_a_selector_and_any_selector_suffices():
    s = state(
        crole("agg", aggregate=[{"a": "1", "b": "2"}, {"c": "3"}]),
        crole("both", rule([""], ["pods"], ["get"]), labels={"a": "1", "b": "2"}),
        crole("half", rule([""], ["services"], ["get"]), labels={"a": "1"}),
        crole("third", rule([""], ["configmaps"], ["get"]), labels={"c": "3"}),
        crb("b", "agg", user("alice")),
    )
    assert authorize(s, req("alice", "get", "pods", ns="a"))
    assert authorize(s, req("alice", "get", "configmaps", ns="a"))
    assert not authorize(s, req("alice", "get", "services", ns="a"))


def test_a_deny_is_not_a_thing_a_second_binding_still_adds_permissions():
    s = state(
        crole("c1", rule([""], ["pods"], ["get"])),
        crole("c2", rule([""], ["services"], ["get"])),
        crb("b1", "c1", user("alice")),
        rb("a", "b2", "ClusterRole", "c2", group("devs")),
    )
    assert authorize(s, req("alice", "get", "services", ns="a", groups=["devs"]))
    assert not authorize(s, req("alice", "get", "services", ns="b", groups=["devs"]))


def test_grants_report_every_binding_role_and_rule_index():
    s = state(
        crole(
            "c",
            rule([""], ["services"], ["get"]),
            rule([""], ["pods"], ["get"]),
            rule([""], ["pods"], ["*"]),
        ),
        crb("b1", "c", user("alice")),
        crb("b2", "c", group("devs")),
    )
    found = grants(s, req("alice", "get", "pods", ns="a", groups=["devs"]))
    assert [(g.binding.name, g.source.index) for g in found] == [
        ("b1", 1),
        ("b1", 2),
        ("b2", 1),
        ("b2", 2),
    ]
    assert not found[0].via_aggregation


def test_grants_name_the_aggregating_role_and_the_source_rule():
    label = {"agg": "x"}
    s = state(
        crole("agg", aggregate=[label]),
        crole(
            "part", rule([""], ["services"], ["get"]), rule([""], ["pods"], ["get"]), labels=label
        ),
        crb("b", "agg", user("alice")),
    )
    (grant,) = grants(s, req("alice", "get", "pods", ns="a"))
    assert (grant.role_name, grant.source.source_name, grant.source.index) == ("agg", "part", 1)
    assert grant.via_aggregation


def test_state_is_immutable_under_writes():
    s1 = state(crole("c", POD_READER), crb("b", "c", user("alice")))
    s2 = s1.with_delete("ClusterRoleBinding", "", "b")
    assert s2 is not None
    assert authorize(s1, req("alice", "get", "pods", ns="a"))
    assert not authorize(s2, req("alice", "get", "pods", ns="a"))
    assert s1.with_delete("ClusterRoleBinding", "", "missing") is None
