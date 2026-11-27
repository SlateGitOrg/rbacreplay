import pytest

from rbacreplay.model import (
    Binding,
    ClusterRole,
    ModelError,
    Role,
    merge_patch,
    object_from_audit,
    parse_object,
    parse_snapshot,
)
from tests.helpers import crb, crole, group, rb, role, rule, sa, user

SNAPSHOT = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: view
  labels: {team: a}
aggregationRule:
  clusterRoleSelectors:
    - matchLabels: {aggregate: "true"}
rules: []
---
apiVersion: v1
kind: List
items:
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: Role
    metadata: {name: r, namespace: ns1}
    rules:
      - apiGroups: [""]
        resources: [pods, pods/exec]
        resourceNames: [p1]
        verbs: [get]
  - apiVersion: v1
    kind: ConfigMap
    metadata: {name: ignored}
---
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: ns1}
roleRef: {kind: ClusterRole, name: view, apiGroup: rbac.authorization.k8s.io}
subjects:
  - {kind: ServiceAccount, name: app, namespace: ns1}
  - {kind: Group, name: devs, apiGroup: rbac.authorization.k8s.io}
"""


def test_snapshot_parses_documents_lists_and_skips_other_kinds():
    objs = parse_snapshot(SNAPSHOT)
    assert [type(o).__name__ for o in objs] == ["ClusterRole", "Role", "Binding"]
    view, role_obj, binding = objs
    assert isinstance(view, ClusterRole) and view.aggregation == ({"aggregate": "true"},)
    assert view.labels == {"team": "a"}
    assert isinstance(role_obj, Role) and role_obj.rules[0].resource_names == ("p1",)
    assert role_obj.rules[0].resources == ("pods", "pods/exec")
    assert isinstance(binding, Binding) and binding.id == ("RoleBinding", "ns1", "b")


def test_service_account_subject_key_is_its_user_name():
    binding = parse_object(rb("ns1", "b", "Role", "r", sa("ns1", "app")))
    assert binding.subjects[0].key == ("User", "system:serviceaccount:ns1:app")
    assert binding.subjects[0].describe() == "ServiceAccount/ns1/app"


def test_round_trip_through_to_dict():
    for doc in (
        role("n", "r", rule([""], ["pods"], ["get"], names=["x"])),
        crole("c", rule(["*"], ["*"], ["*"]), rule([], [], ["get"], urls=["/healthz"])),
        crole("agg", aggregate=[{"a": "b"}]),
        rb("n", "b", "Role", "r", user("u"), group("g"), sa("n", "s")),
        crb("cb", "c", group("g")),
    ):
        obj = parse_object(doc)
        assert parse_object(obj.to_dict()) == obj


@pytest.mark.parametrize(
    "doc",
    [
        {"kind": "Pod", "metadata": {"name": "x"}},
        {"kind": "Role", "metadata": {"name": "x"}},  # no namespace
        {"kind": "RoleBinding", "metadata": {"name": "x", "namespace": "n"}},  # no roleRef
        {"kind": "ClusterRole", "metadata": {}, "rules": []},  # no name
        {"kind": "ClusterRole", "metadata": {"name": "x"}, "rules": [{"verbs": "get"}]},
    ],
)
def test_malformed_objects_raise(doc):
    with pytest.raises(ModelError):
        parse_object(doc)


def test_malformed_yaml_and_kindless_documents_raise():
    with pytest.raises(ModelError):
        parse_snapshot("a: [")
    with pytest.raises(ModelError):
        parse_snapshot("metadata: {name: x}")


def test_audit_request_object_falls_back_to_object_ref():
    obj = object_from_audit(
        "rolebindings", {"roleRef": {"kind": "ClusterRole", "name": "c"}}, namespace="ns", name="b"
    )
    assert isinstance(obj, Binding) and obj.id == ("RoleBinding", "ns", "b")


def test_merge_patch_follows_rfc_7386():
    target = {"a": {"b": 1, "c": 2}, "l": [1, 2], "gone": 1}
    patch = {"a": {"b": 5, "c": None}, "l": [9], "gone": None, "new": {"x": 1}}
    assert merge_patch(target, patch) == {"a": {"b": 5}, "l": [9], "new": {"x": 1}}
    assert target["a"] == {"b": 1, "c": 2}  # input untouched
