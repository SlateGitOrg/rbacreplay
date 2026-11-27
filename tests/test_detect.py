from rbacreplay.detect import (
    FORBIDDEN_BURST,
    GRANT_CHAIN,
    GRANT_THEN_USE,
    KUBE_SYSTEM_EXEC,
    SELF_GRANT,
    Alert,
    Thresholds,
    classify,
    detect,
    rule_classes,
)
from rbacreplay.model import PolicyRule
from rbacreplay.replay import replay
from tests.helpers import (
    RBAC,
    at,
    crb,
    crole,
    event,
    events,
    group,
    req,
    rule,
    sa,
    state,
    user,
)
from tests.test_replay import ADMIN, binding_create, root_state

SECRETS = rule([""], ["secrets"], ["get", "list"])
BINDER = rule([RBAC], ["clusterrolebindings"], ["create"])


def alerts_for(initial, *raw, **kw):
    return detect(replay(initial, events(*raw)), **kw)


def of_type(alerts, kind):
    return [a for a in alerts if a.type == kind]


def secrets_state():
    return root_state(crole("secrets", SECRETS))


def test_each_injected_scenario_yields_exactly_one_alert_of_its_type(dataset, replayed):
    alerts = detect(replayed)
    expected = {
        GRANT_CHAIN: dataset.truth["grant_chain"],
        SELF_GRANT: dataset.truth["self_grant"],
        GRANT_THEN_USE: dataset.truth["grant_then_use"],
        KUBE_SYSTEM_EXEC: dataset.truth["kube_system_exec"],
    }
    assert len(alerts) == 5
    for kind, truth in expected.items():
        found = of_type(alerts, kind)
        assert [(a.subject, a.audit_id) for a in found] == [
            (truth["subject"], truth["audit_id"])
        ], kind
    burst = of_type(alerts, FORBIDDEN_BURST)
    assert [a.subject for a in burst] == [dataset.truth["forbidden_burst"]["subject"]]


def test_benign_next_day_first_use_raises_nothing(dataset, replayed):
    benign = dataset.truth["benign_first_use"]
    assert benign["subject"] == "search-1"
    assert all(a.subject != "search-1" for a in detect(replayed))
    outcome = next(o for o in replayed.outcomes if o.event.audit_id == benign["audit_id"])
    assert outcome.allowed and outcome.logged


def test_alerts_are_sorted_and_identical_across_runs(replayed):
    first = detect(replayed)
    second = detect(replayed)
    assert first == second
    assert first == sorted(first, key=lambda a: (a.time, a.type, a.subject, a.audit_id))
    assert [a.type for a in first] == [
        GRANT_CHAIN,
        SELF_GRANT,
        GRANT_THEN_USE,
        KUBE_SYSTEM_EXEC,
        FORBIDDEN_BURST,
    ]


def test_alert_serialises_with_utc_timestamp():
    alert = Alert(at(0), "x", "u", "s", "id")
    assert alert.to_dict() == {
        "time": "2026-01-05T09:00:00.000000Z",
        "type": "x",
        "subject": "u",
        "summary": "s",
        "auditID": "id",
    }


def burst_events(pairs, step=10, who="mallory"):
    resources = [f"r{i}" for i in range(pairs)]
    return [
        event(i * step, who, "get", res, decision="forbid", code=403, groups=())
        for i, res in enumerate(resources)
    ]


def test_forbidden_burst_boundary_nine_pairs_no_alert_ten_one_alert():
    assert of_type(alerts_for(state(), *burst_events(9)), FORBIDDEN_BURST) == []
    ten = of_type(alerts_for(state(), *burst_events(10)), FORBIDDEN_BURST)
    assert len(ten) == 1 and ten[0].subject == "mallory"


def test_repeated_pairs_do_not_count_as_distinct():
    raw = [
        event(i, "mallory", "get", "r0", decision="forbid", code=403, groups=()) for i in range(40)
    ]
    assert alerts_for(state(), *raw) == []


def test_burst_pairs_spread_beyond_five_minutes_do_not_alert():
    assert alerts_for(state(), *burst_events(10, step=40)) == []  # 360 s from first to last
    assert len(alerts_for(state(), *burst_events(10, step=30))) == 1  # 270 s


def test_one_burst_alerts_once_not_on_every_further_request():
    raw = burst_events(10)
    raw += [
        event(100 + i, "mallory", "get", f"extra{i}", decision="forbid", code=403, groups=())
        for i in range(5)
    ]
    assert len(of_type(alerts_for(state(), *raw), FORBIDDEN_BURST)) == 1


def test_burst_counts_each_subject_separately():
    raw = burst_events(6, who="a") + burst_events(6, who="b")
    assert alerts_for(state(), *raw) == []


def test_grant_then_use_fires_when_use_follows_grant_within_fifteen_minutes():
    grant = binding_create(100, "root", "sec-bob", "secrets", user("bob"))
    use = event(100 + 14 * 60, "bob", "get", "secrets", ns="payments", name="k")
    found = alerts_for(secrets_state(), grant, use)
    assert [(a.type, a.subject) for a in found] == [(GRANT_THEN_USE, "bob")]
    assert "secrets-read" in found[0].summary and "840s" in found[0].summary


def test_grant_then_use_does_not_fire_after_fifteen_minutes():
    grant = binding_create(100, "root", "sec-bob", "secrets", user("bob"))
    late = event(100 + 15 * 60 + 1, "bob", "get", "secrets", ns="payments", name="k")
    assert alerts_for(secrets_state(), grant, late) == []


def test_grant_then_use_needs_the_permission_to_be_new():
    initial = root_state(crole("secrets", SECRETS), crb("old", "secrets", user("bob")))
    grant = binding_create(100, "root", "sec-bob", "secrets", user("bob"))
    use = event(160, "bob", "get", "secrets", ns="payments", name="k")
    assert of_type(alerts_for(initial, grant, use), GRANT_THEN_USE) == []


def test_grant_then_use_ignores_non_sensitive_permissions():
    pods = crole("pods", rule([""], ["pods"], ["get"]))
    grant = binding_create(100, "root", "pod-bob", "pods", user("bob"))
    use = event(160, "bob", "get", "pods", ns="a", name="p")
    assert alerts_for(root_state(pods), grant, use) == []


def test_grant_then_use_ignores_denied_requests():
    grant = binding_create(100, "root", "sec-bob", "secrets", user("bob"))
    denied = event(160, "bob", "get", "secrets", ns="p", name="k", decision="forbid", code=403)
    assert alerts_for(secrets_state(), grant, denied) == []


def test_grant_then_use_fires_once_per_subject_and_class():
    grant = binding_create(100, "root", "sec-bob", "secrets", user("bob"))
    uses = [event(160 + i, "bob", "get", "secrets", ns="p", name=f"k{i}") for i in range(3)]
    assert len(of_type(alerts_for(secrets_state(), grant, *uses), GRANT_THEN_USE)) == 1


def test_grant_then_use_covers_group_grants():
    grant = binding_create(100, "root", "sec-team", "secrets", group("team"))
    use = event(200, "bob", "get", "secrets", ns="p", name="k", groups=("team",))
    found = alerts_for(secrets_state(), grant, use)
    assert [(a.type, a.subject) for a in found] == [(GRANT_THEN_USE, "bob")]


def test_self_grant_direct_and_through_a_group():
    direct = binding_create(10, "root", "me", "admin", user("root"))
    via_group = event(
        20,
        "carol",
        "create",
        "clusterrolebindings",
        name="g",
        groups=("system:authenticated", "devs"),
        body=crb("g", "secrets", group("devs")),
    )
    initial = root_state(
        crole("secrets", SECRETS),
        crole("binder", BINDER),
        crb("carol-binder", "binder", user("carol")),
    )
    found = of_type(alerts_for(initial, direct, via_group), SELF_GRANT)
    assert [(a.subject, a.time) for a in found] == [("root", at(10)), ("carol", at(20))]


def test_granting_someone_else_is_not_a_self_grant():
    found = alerts_for(
        root_state(crole("secrets", SECRETS)),
        binding_create(10, "root", "b", "secrets", user("dave")),
    )
    assert of_type(found, SELF_GRANT) == []


def test_system_authenticated_group_does_not_make_every_grant_a_self_grant():
    body = crb("everyone", "secrets", group("system:authenticated"))
    raw = event(10, "root", "create", "clusterrolebindings", name="everyone", body=body, code=201)
    assert of_type(alerts_for(root_state(crole("secrets", SECRETS)), raw), SELF_GRANT) == []


def test_kube_system_exec_by_user_and_not_by_system_subjects_or_other_namespaces():
    exec_role = crole("execer", rule([""], ["pods/exec"], ["create"]))
    initial = state(
        exec_role,
        crb("e1", "execer", user("erin"), user("system:kube-scheduler"), sa("kube-system", "dns")),
        crb("e2", "execer", sa("ci", "runner")),
    )
    raws = [
        event(1, "erin", "create", "pods/exec", ns="kube-system", name="coredns-1"),
        event(2, "erin", "create", "pods/exec", ns="default", name="web-1"),
        event(3, "system:kube-scheduler", "create", "pods/exec", ns="kube-system", name="x"),
        event(4, "system:serviceaccount:kube-system:dns", "create", "pods/exec", ns="kube-system"),
        event(5, "system:serviceaccount:ci:runner", "create", "pods/exec", ns="kube-system"),
        event(
            6,
            "erin",
            "create",
            "pods/exec",
            ns="kube-system",
            name="z",
            code=403,
            decision="forbid",
        ),
    ]
    found = of_type(alerts_for(initial, *raws), KUBE_SYSTEM_EXEC)
    assert [(a.subject, a.time) for a in found] == [
        ("erin", at(1)),
        ("system:serviceaccount:ci:runner", at(5)),
    ]


def chain_state():
    return root_state(
        crole("binder", BINDER, rule([RBAC], ["clusterroles"], ["bind"])),
        crole("secrets", SECRETS),
        crb("a-binder", "binder", user("alice")),
    )


def test_grant_chain_fires_when_a_recent_grantee_grants_a_sensitive_permission():
    first = binding_create(0, "alice", "bob-binder", "binder", user("bob"))
    second = binding_create(20 * 60, "bob", "carol-sec", "secrets", user("carol"))
    found = of_type(alerts_for(chain_state(), first, second), GRANT_CHAIN)
    assert [(a.subject, a.time) for a in found] == [("bob", at(20 * 60))]
    assert "secrets-read" in found[0].summary and "carol" in found[0].summary
    assert "1200s earlier" in found[0].summary


def test_grant_chain_needs_the_first_grant_to_be_within_the_hour():
    first = binding_create(0, "alice", "bob-binder", "binder", user("bob"))
    second = binding_create(61 * 60, "bob", "carol-sec", "secrets", user("carol"))
    assert of_type(alerts_for(chain_state(), first, second), GRANT_CHAIN) == []


def test_grant_chain_needs_a_sensitive_permission_in_the_second_grant():
    plain = crole("plain", rule([""], ["services"], ["get"]))
    initial = root_state(
        crole("binder", BINDER, rule([RBAC], ["clusterroles"], ["bind"])),
        plain,
        crb("a-binder", "binder", user("alice")),
    )
    first = binding_create(0, "alice", "bob-binder", "binder", user("bob"))
    second = binding_create(600, "bob", "carol-plain", "plain", user("carol"))
    assert of_type(alerts_for(initial, first, second), GRANT_CHAIN) == []


def test_grant_chain_ignores_a_creator_who_was_not_recently_granted():
    only = binding_create(600, "alice", "carol-sec", "secrets", user("carol"))
    assert of_type(alerts_for(chain_state(), only), GRANT_CHAIN) == []


def test_thresholds_are_configurable():
    cfg = Thresholds(burst_pairs=3)
    found = alerts_for(state(), *burst_events(3), thresholds=cfg)
    assert len(of_type(found, FORBIDDEN_BURST)) == 1


def test_classify_maps_requests_to_sensitive_classes():
    assert classify(req("u", "get", "secrets", ns="a")) == "secrets-read"
    assert classify(req("u", "create", "secrets", ns="a")) is None
    assert classify(req("u", "create", "pods/exec", ns="a")) == "pods/exec"
    assert classify(req("u", "get", "nodes/proxy")) == "nodes/proxy"
    assert classify(req("u", "bind", "clusterroles")) == "bind"
    assert classify(req("u", "create", "rolebindings", ns="a")) == "bindings-create"
    assert classify(req("u", "get", "pods", ns="a")) is None
    assert classify(req("u", "get", path="/healthz")) is None


def test_rule_classes_reads_a_rule_for_the_sensitive_things_it_grants():
    def classes(raw):
        return rule_classes(PolicyRule.from_dict(raw))

    assert classes(ADMIN) >= {"escalate", "bind", "bindings-create"}
    assert classes(rule([""], ["*"], ["*"])) >= {"secrets-read", "pods/exec", "impersonate"}
    assert classes(rule([""], ["pods"], ["get"])) == frozenset()
    assert classes(rule([""], ["secrets"], ["create"])) == frozenset()
