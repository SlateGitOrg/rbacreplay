from hypothesis import given, settings
from hypothesis import strategies as st

from rbacreplay.authorizer import authorize
from tests.helpers import crb, crole, rb, req, rule, state, user

VERBS = ["get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"]
RESOURCES = ["pods", "secrets", "configmaps", "pods/exec", "pods/log"]
NAMESPACES = ["a", "b", "c"]


@settings(max_examples=60, deadline=None)
@given(
    verb=st.sampled_from(VERBS),
    resource=st.sampled_from(RESOURCES),
    ns=st.sampled_from(NAMESPACES),
)
def test_wildcard_rule_allows_whatever_a_specific_rule_allows(verb, resource, ns):
    specific = state(crole("r", rule([""], [resource], [verb])), crb("b", "r", user("u")))
    wild = state(crole("r", rule(["*"], ["*"], ["*"])), crb("b", "r", user("u")))
    ask = req("u", verb, resource, ns=ns, name="x")
    assert authorize(specific, ask)
    assert authorize(wild, ask)


@settings(max_examples=60, deadline=None)
@given(
    verb=st.sampled_from(VERBS),
    resource=st.sampled_from(RESOURCES),
    bound=st.sampled_from(NAMESPACES),
    asked=st.sampled_from(NAMESPACES),
)
def test_rolebinding_grants_only_inside_its_own_namespace(verb, resource, bound, asked):
    s = state(
        crole("r", rule([""], ["*"], ["*"])),
        rb(bound, "b", "ClusterRole", "r", user("u")),
    )
    assert authorize(s, req("u", verb, resource, ns=asked, name="x")) == (bound == asked)


@settings(max_examples=60, deadline=None)
@given(verb=st.sampled_from(VERBS), resource=st.sampled_from(RESOURCES))
def test_without_any_binding_every_request_is_denied(verb, resource):
    s = state(crole("r", rule([""], ["*"], ["*"])))
    assert not authorize(s, req("u", verb, resource, ns="a", name="x"))
