"""Seeded audit traffic and the injected scenarios.

Every logged decision comes from ``PermissionModel`` (an explicit tuple table), which is updated
on each successful RBAC write the generator performs. The authorizer is never consulted.
"""

from __future__ import annotations

import json
import uuid
from bisect import bisect_right
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from itertools import accumulate
from pathlib import Path
from random import Random
from typing import Any

import yaml

from rbacreplay.gen import cluster as C
from rbacreplay.gen.perms import NONRESOURCE, RESOURCES, PermissionModel

START = datetime(2026, 3, 9, tzinfo=UTC)
END = START + timedelta(hours=48)
DEFAULT_SEED = 29
DEFAULT_EVENTS = 25000

GROUP_OF = {res: group for group, res in RESOURCES}
NAMESPACED_RESOURCES = {
    res
    for _, res in RESOURCES
    if res.split("/")[0]
    not in {
        "nodes",
        "namespaces",
        "persistentvolumes",
        "users",
        "groups",
        "clusterroles",
        "clusterrolebindings",
    }
}

DEPLOYER = C.sa_user("ci", "deployer")
ACTORS = {
    DEPLOYER,
    "dev-7",
    "ops-a",
    "ops-b",
    "ops-c",
    "contractor-1",
    "intern-1",
    "admin-1",
    "admin-2",
    "search-1",
}

POOLS = {
    "pod": [
        f"{app}-{i}"
        for app in ("api", "worker", "web", "cache", "queue", "batch")
        for i in range(5)
    ],
    "dep": ["api", "worker", "frontend", "gateway", "indexer", "scheduler"],
    "cm": ["app-config", "feature-flags", "ratelimits", "legacy-config"],
    "sec": ["db-credentials", "stripe-key", "jwt-secret", "tls-cert"],
    "paysec": ["stripe-key", "db-credentials", "stripe-key", "db-credentials", "jwt-secret"],
    "ordsec": ["order-db", "order-db", "order-db", "order-db", "cache-pass"],
    "node": [f"node-{i}" for i in range(1, 7)],
    "job": [f"job-{i}" for i in range(1, 9)],
    "pvc": ["data-0", "data-1", "scratch"],
    "crole": ["view", "edit", "cluster-admin"],
    "user": ["dev-1", "dev-2"],
}

Template = tuple[int, str, str, str, str]  # weight, verb, resource, namespace mode, name mode

HEALTH: Template = (1, "get", "url:/healthz", "cluster", "none")

DEV: list[Template] = [
    (30, "get", "pods", "any", "pod"),
    (25, "list", "pods", "any", "none"),
    (10, "get", "pods/log", "any", "pod"),
    (10, "list", "deployments", "any", "none"),
    (6, "get", "deployments", "any", "dep"),
    (5, "patch", "deployments", "any", "dep"),
    (4, "update", "configmaps", "any", "cm"),
    (6, "get", "configmaps", "any", "cm"),
    (4, "list", "services", "any", "none"),
    (3, "list", "namespaces", "cluster", "none"),
    (3, "create", "pods/exec", "=staging", "pod"),
    (2, "create", "configmaps", "any", "cm"),
    HEALTH,
]
DEV_PROBES: list[Template] = [
    (1, "list", "secrets", "any", "none"),
    (1, "list", "ingresses", "any", "none"),
    (1, "get", "nodes", "cluster", "node"),
    (1, "create", "pods/exec", "=default", "pod"),
    (1, "list", "clusterroles", "cluster", "none"),
]
SRE: list[Template] = [
    (30, "get", "pods", "any", "pod"),
    (20, "list", "pods", "any", "none"),
    (8, "get", "pods/log", "any", "pod"),
    (8, "patch", "deployments", "sre", "dep"),
    (5, "create", "deployments", "sre", "dep"),
    (8, "list", "nodes", "cluster", "none"),
    (5, "get", "nodes", "cluster", "node"),
    (5, "list", "rolebindings", "any", "none"),
    (5, "list", "events", "any", "none"),
    (3, "get", "configmaps", "any", "cm"),
    HEALTH,
]
SRE_PROBES: list[Template] = [
    (1, "get", "secrets", "any", "sec"),
    (1, "create", "pods/exec", "=staging", "pod"),
    (1, "list", "ingresses", "any", "none"),
]
ADMIN: list[Template] = [
    (25, "list", "pods", "any", "none"),
    (15, "get", "secrets", "any", "sec"),
    (10, "list", "rolebindings", "any", "none"),
    (10, "list", "clusterrolebindings", "cluster", "none"),
    (10, "get", "nodes", "cluster", "node"),
    (10, "list", "deployments", "any", "none"),
    (10, "list", "namespaces", "cluster", "none"),
    (5, "get", "clusterroles", "cluster", "crole"),
    (5, "patch", "deployments", "any", "dep"),
    HEALTH,
]
DATA: list[Template] = [
    (30, "list", "pods", "=data", "none"),
    (20, "get", "jobs", "=data", "job"),
    (15, "create", "jobs", "=data", "job"),
    (10, "get", "persistentvolumeclaims", "=data", "pvc"),
    (10, "list", "configmaps", "=data", "none"),
    (5, "list", "pods", "any", "none"),
    HEALTH,
]
DATA_PROBES: list[Template] = [
    (1, "get", "secrets", "=data", "sec"),
    (1, "list", "deployments", "=data", "none"),
]
CONTRACTOR: list[Template] = [
    (40, "list", "pods", "c", "none"),
    (30, "get", "pods", "c", "pod"),
    (10, "get", "pods/log", "c", "pod"),
    HEALTH,
]
CONTRACTOR_PROBES: list[Template] = [
    (2, "list", "secrets", "c", "none"),
    (1, "list", "deployments", "c", "none"),
]
SEARCH: list[Template] = [
    (30, "list", "pods", "=search", "none"),
    (20, "get", "pods", "=search", "pod"),
    (10, "create", "pods/exec", "=search", "pod"),
    (10, "get", "secrets", "=search", "sec"),
    (10, "get", "pods/log", "=search", "pod"),
    (5, "delete", "pods", "=search", "pod"),
    (5, "create", "pods", "=search", "pod"),
    HEALTH,
]
SEARCH_PROBES: list[Template] = [
    (1, "list", "secrets", "=search", "none"),
    (1, "list", "deployments", "=search", "none"),
]
SA_DEFAULT: list[Template] = [
    (40, "list", "pods", "own", "none"),
    (25, "get", "pods", "own", "pod"),
    (20, "get", "configmaps", "own", "cm"),
    (10, "list", "services", "own", "none"),
    (5, "list", "endpoints", "own", "none"),
    (5, "watch", "pods", "own", "none"),
    HEALTH,
]
SCRAPER: list[Template] = [
    (30, "get", "url:/metrics", "cluster", "none"),
    (20, "list", "pods", "all", "none"),
    (20, "get", "nodes", "cluster", "node"),
    (15, "list", "nodes", "cluster", "none"),
    (10, "get", "nodes/metrics", "cluster", "node"),
    HEALTH,
]
SA_SPECIAL: dict[tuple[str, str], list[Template]] = {
    ("kube-system", "coredns"): [
        (40, "list", "services", "all", "none"),
        (40, "list", "endpoints", "all", "none"),
        (20, "watch", "pods", "all", "none"),
        HEALTH,
    ],
    ("kube-system", "metrics-agent"): SCRAPER,
    ("monitoring", "prometheus"): SCRAPER,
    ("ci", "runner"): [
        (30, "create", "pods", "=ci", "pod"),
        (30, "get", "pods/log", "=ci", "pod"),
        (20, "delete", "pods", "=ci", "pod"),
        (10, "create", "jobs", "=ci", "job"),
        (10, "list", "pods", "=ci", "none"),
        HEALTH,
    ],
    ("ci", "deployer"): [
        (40, "patch", "deployments", "=ci", "dep"),
        (30, "get", "deployments", "=ci", "dep"),
        (20, "list", "pods", "=ci", "none"),
        (10, "update", "deployments/scale", "=ci", "dep"),
        HEALTH,
    ],
    ("platform", "operator"): [
        (30, "list", "pods", "=platform", "none"),
        (30, "create", "deployments", "=platform", "dep"),
        (20, "list", "secrets", "=platform", "none"),
        (20, "delete", "pods", "=platform", "pod"),
        HEALTH,
    ],
    ("platform", "controller"): [
        (50, "patch", "deployments/scale", "=platform", "dep"),
        (50, "list", "deployments", "=platform", "none"),
        HEALTH,
    ],
    ("web", "gateway"): [*SA_DEFAULT, (20, "list", "ingresses", "own", "none")],
    ("payments", "api"): [*SA_DEFAULT, (20, "get", "secrets", "=payments", "paysec")],
    ("orders", "api"): [*SA_DEFAULT, (20, "get", "secrets", "=orders", "ordsec")],
}

SEARCH_USERS = [u for u, g in C.USERS.items() if g == ["search-team"]]

# Scenario clock (all relative to START, a Monday 00:00 UTC).
T_AGGREGATE = START + timedelta(hours=12)
T_SEARCH_BINDING = START + timedelta(hours=9, seconds=21)
T_SEARCH_FIRST_USE = START + timedelta(hours=31, minutes=45, seconds=10)
T_OPS_GRANT = START + timedelta(hours=11, seconds=5)
T_OPS_CHAIN = T_OPS_GRANT + timedelta(minutes=20, seconds=4)
T_DEPLOYER = START + timedelta(hours=14, minutes=7, seconds=12)
T_DEPLOYER_USE = T_DEPLOYER + timedelta(minutes=4, seconds=3)
T_INTERN = START + timedelta(hours=16, minutes=20, seconds=44)
T_CONFIG_UPDATE = START + timedelta(hours=18)
T_EXEC = START + timedelta(hours=22, minutes=40, seconds=31)
T_REVOKE = START + timedelta(hours=26)
T_BURST = START + timedelta(hours=27, minutes=15)
T_PATCH = START + timedelta(hours=29, minutes=30)
T_DUPLICATE = START + timedelta(hours=34)

BURST_PAIRS = [
    ("list", "secrets", "payments"),
    ("get", "secrets", "payments"),
    ("create", "secrets", "payments"),
    ("list", "nodes", ""),
    ("get", "nodes", ""),
    ("create", "clusterrolebindings", ""),
    ("list", "clusterrolebindings", ""),
    ("list", "clusterroles", ""),
    ("create", "pods/exec", "kube-system"),
    ("delete", "namespaces", ""),
    ("list", "persistentvolumes", ""),
    ("list", "roles", "kube-system"),
    ("delete", "clusterrolebindings", ""),
    ("patch", "nodes", ""),
]


def _stamp(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _profile(user: str) -> tuple[list[Template], list[Template]]:
    if user.startswith("system:serviceaccount:"):
        _, _, ns, name = user.split(":")
        return SA_SPECIAL.get((ns, name), SA_DEFAULT), []
    groups = C.USERS[user]
    typical, probes = {
        "platform-admins": (ADMIN, []),
        "sre": (SRE, SRE_PROBES),
        "developers": (DEV, DEV_PROBES),
        "data-team": (DATA, DATA_PROBES),
        "contractors": (CONTRACTOR, CONTRACTOR_PROBES),
        "search-team": (SEARCH, SEARCH_PROBES),
    }[groups[0]]
    extra: list[Template] = []
    if user == "ops-d":
        extra = [(3, "get", "nodes/proxy", "cluster", "node")]
    elif user == "ops-a":
        extra = [(2, "list", "rolebindings", "=payments", "none")]
    elif user == "admin-1":
        extra = [(2, "impersonate", "users", "cluster", "user")]
    return [*typical, *extra], probes


@dataclass
class Dataset:
    snapshot: list[dict[str, Any]]
    events: list[dict[str, Any]]
    truth: dict[str, dict[str, str]]
    seed: int
    _initial: PermissionModel
    _log: list[tuple[Any, ...]] = field(default_factory=list, repr=False)

    def lost_without(self, kind: str, namespace: str, name: str) -> list[str]:
        """Audit ids of requests the permission table allowed only through this initial binding.

        The table is rebuilt without the binding and the recorded RBAC writes are replayed on it,
        so the answer does not depend on the authorizer.
        """
        model = self._initial.without_binding(kind, namespace, name)
        lost = []
        for entry in self._log:
            if entry[0] == "mut":
                model.apply(*entry[1:])
            else:
                _, audit_id, user, verb, group, res, ns, nm, allowed = entry
                if allowed and not model.allows(user, verb, group, res, ns, nm):
                    lost.append(audit_id)
        return lost

    def snapshot_yaml(self) -> str:
        return yaml.safe_dump_all(self.snapshot, sort_keys=False)

    def write(self, out_dir: str | Path) -> tuple[Path, Path]:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        snap = out / "rbac-snapshot.yaml"
        audit = out / "audit.jsonl"
        snap.write_text(self.snapshot_yaml(), encoding="utf-8")
        with audit.open("w", encoding="utf-8") as handle:
            for event in self.events:
                handle.write(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n")
        return snap, audit


class _Builder:
    def __init__(self, seed: int) -> None:
        self.rng = Random(seed)
        self.seed = seed
        self.snapshot = C.build_snapshot()
        principals = {u: (C.user_info(u)[1], "") for u in C.all_principals()}
        self.model = PermissionModel(self.snapshot, principals)
        self.initial = PermissionModel(self.snapshot, principals)
        self.events: list[dict[str, Any]] = []
        self.log: list[tuple[Any, ...]] = []
        self.truth: dict[str, dict[str, str]] = {}
        self.plans: list[tuple[datetime, int, Callable[[datetime], None]]] = []

    # -- emitting -------------------------------------------------------------------------

    def _audit_id(self) -> str:
        return str(uuid.UUID(int=self.rng.getrandbits(128), version=4))

    def _uri(self, group: str, resource: str, namespace: str, name: str) -> str:
        base = "/api/v1" if group == "" else f"/apis/{group}/v1"
        res, _, sub = resource.partition("/")
        if namespace and res in NAMESPACED_RESOURCES:
            base += f"/namespaces/{namespace}"
        path = f"{base}/{res}"
        if name:
            path += f"/{name}"
        if sub:
            path += f"/{sub}"
        return path

    def emit(
        self,
        ts: datetime,
        user: str,
        verb: str,
        resource: str,
        *,
        namespace: str = "",
        name: str = "",
        code: int | None = None,
        body: dict[str, Any] | None = None,
        url: str = "",
    ) -> tuple[str, bool]:
        """Log one request, deciding it from the permission table. Returns (audit id, allowed)."""
        audit_id = self._audit_id()
        username, groups = C.user_info(user)
        if url:
            group, res, sub = NONRESOURCE, url, ""
            allowed = self.model.allows(user, verb, group, url, "", "")
        else:
            group = GROUP_OF[resource]
            res, _, sub = resource.partition("/")
            allowed = self.model.allows(user, verb, group, resource, namespace, name)
        if not allowed:
            status = 403
        elif code is not None:
            status = code
        else:
            status = {"create": 201, "get": 200}.get(verb, 200)
            if verb == "get" and self.rng.random() < 0.04:
                status = 404
        event: dict[str, Any] = {
            "apiVersion": "audit.k8s.io/v1",
            "kind": "Event",
            "level": "RequestResponse" if body is not None else "Metadata",
            "auditID": audit_id,
            "stage": "ResponseComplete",
            "verb": verb,
            "user": {"username": username, "groups": groups},
            "requestReceivedTimestamp": _stamp(ts - timedelta(milliseconds=3)),
            "stageTimestamp": _stamp(ts),
            "responseStatus": {"code": status},
            "annotations": {"authorization.k8s.io/decision": "allow" if allowed else "forbid"},
        }
        if url:
            event["requestURI"] = url
        else:
            event["requestURI"] = self._uri(group, resource, namespace, name)
            ref: dict[str, Any] = {"resource": res}
            if group:
                ref["apiGroup"] = group
            if namespace:
                ref["namespace"] = namespace
            if name:
                ref["name"] = name
            if sub:
                ref["subresource"] = sub
            event["objectRef"] = ref
        if body is not None:
            event["requestObject"] = body
        self.events.append(event)
        if url:
            self.log.append(("req", audit_id, user, verb, NONRESOURCE, url, "", "", allowed))
        else:
            ns = namespace if resource.split("/")[0] in NAMESPACED_RESOURCES else ""
            self.log.append(("req", audit_id, user, verb, group, resource, ns, name, allowed))
        return audit_id, allowed

    def write(
        self,
        ts: datetime,
        user: str,
        verb: str,
        kind: str,
        namespace: str,
        name: str,
        body: dict[str, Any] | None,
        *,
        code: int | None = None,
        applies: bool = True,
    ) -> tuple[str, bool]:
        """Log an RBAC write and, if it succeeds, apply it to the permission table."""
        resource = kind.lower() + "s"
        audit_id, allowed = self.emit(
            ts, user, verb, resource, namespace=namespace, name=name, code=code, body=body
        )
        status = self.events[-1]["responseStatus"]["code"]
        if allowed and applies and 200 <= status < 300:
            op = {"create": "put", "update": "put", "patch": "patch", "delete": "delete"}[verb]
            self.log.append(("mut", op, kind, namespace, name, body))
            self.model.apply(op, kind, namespace, name, body)
        return audit_id, allowed

    # -- scenarios ------------------------------------------------------------------------

    def plan(self, ts: datetime, fn: Callable[[datetime], None]) -> None:
        self.plans.append((ts, len(self.plans), fn))

    def scenarios(self) -> None:
        sa = C.subject
        rng = self.rng

        def create_crb(ts: datetime) -> None:
            body = C.binding(
                "",
                "ci-deployer-bootstrap",
                "ClusterRole",
                "cluster-admin",
                [sa("ServiceAccount", "deployer", "ci")],
            )
            aid, ok = self.write(
                ts, DEPLOYER, "create", "ClusterRoleBinding", "", "ci-deployer-bootstrap", body
            )
            assert ok
            self.truth["self_grant"] = {"subject": DEPLOYER, "audit_id": aid}

        self.plan(T_DEPLOYER, create_crb)

        def deployer_read(verb: str, name: str) -> Callable[[datetime], None]:
            def run(ts: datetime) -> None:
                aid, ok = self.emit(ts, DEPLOYER, verb, "secrets", namespace="payments", name=name)
                assert ok
                self.truth.setdefault("grant_then_use", {"subject": DEPLOYER, "audit_id": aid})

            return run

        for off, (verb, name) in zip(
            (0, 1, 4), (("list", ""), ("get", "stripe-key"), ("get", "db-credentials")), strict=True
        ):
            self.plan(T_DEPLOYER_USE + timedelta(seconds=off), deployer_read(verb, name))

        # stolen token: 30 forbidden requests over 14 distinct (verb, resource) pairs in 2 minutes
        picks = [*BURST_PAIRS, *(rng.choice(BURST_PAIRS) for _ in range(16))]
        rng.shuffle(picks)
        offsets = sorted(rng.randrange(0, 119_000_000) for _ in picks)

        def burst(pair: tuple[str, str, str], first: bool) -> Callable[[datetime], None]:
            def run(ts: datetime) -> None:
                verb, res, ns = pair
                aid, ok = self.emit(
                    ts,
                    "dev-7",
                    verb,
                    res,
                    namespace=ns,
                    name="x" if verb in ("get", "delete", "patch") else "",
                )
                assert not ok, pair
                self.truth.setdefault("forbidden_burst", {"subject": "dev-7", "audit_id": aid})

            return run

        for off, pair in zip(offsets, picks, strict=True):
            self.plan(T_BURST + timedelta(microseconds=off), burst(pair, False))

        def exec_kube_system(ts: datetime) -> None:
            aid, ok = self.emit(
                ts,
                "ops-c",
                "create",
                "pods/exec",
                namespace="kube-system",
                name="coredns-5d78c9869d-x7k2p",
                code=101,
            )
            assert ok
            self.truth["kube_system_exec"] = {"subject": "ops-c", "audit_id": aid}

        self.plan(T_EXEC, exec_kube_system)

        # grant chain: ops-a gives ops-b the bind verb; 20 minutes later ops-b gives
        # contractor-1 secrets read
        def ops_grant(ts: datetime) -> None:
            body = C.binding(
                "payments", "ops-b-rbac-binder", "ClusterRole", "rbac-binder", [sa("User", "ops-b")]
            )
            _, ok = self.write(
                ts, "ops-a", "create", "RoleBinding", "payments", "ops-b-rbac-binder", body
            )
            assert ok

        def ops_chain(ts: datetime) -> None:
            body = C.binding(
                "payments",
                "contractor-1-secrets",
                "ClusterRole",
                "secrets-reader",
                [sa("User", "contractor-1")],
            )
            aid, ok = self.write(
                ts, "ops-b", "create", "RoleBinding", "payments", "contractor-1-secrets", body
            )
            assert ok
            self.truth["grant_chain"] = {"subject": "ops-b", "audit_id": aid}

        self.plan(T_OPS_GRANT, ops_grant)
        self.plan(T_OPS_CHAIN, ops_chain)

        # benign: a new team is bound by an admin and first uses the access the next day
        def search_binding(ts: datetime) -> None:
            body = C.binding(
                "search",
                "search-team-operators",
                "ClusterRole",
                "search-operator",
                [sa("Group", "search-team")],
            )
            _, ok = self.write(
                ts, "admin-2", "create", "RoleBinding", "search", "search-team-operators", body
            )
            assert ok

        def search_first_use(ts: datetime) -> None:
            aid, ok = self.emit(
                ts, "search-1", "get", "secrets", namespace="search", name="db-credentials"
            )
            assert ok
            self.truth["benign_first_use"] = {"subject": "search-1", "audit_id": aid}

        self.plan(T_SEARCH_BINDING, search_binding)
        self.plan(T_SEARCH_FIRST_USE, search_first_use)
        self.plan(
            T_SEARCH_FIRST_USE + timedelta(seconds=40),
            lambda ts: self.emit(
                ts, "search-1", "create", "pods/exec", namespace="search", name="api-1", code=101
            ),
        )

        # a 403 write that must not change state
        def intern(ts: datetime) -> None:
            body = C.binding(
                "", "intern-1-admin", "ClusterRole", "cluster-admin", [sa("User", "intern-1")]
            )
            aid, ok = self.write(
                ts, "intern-1", "create", "ClusterRoleBinding", "", "intern-1-admin", body
            )
            assert not ok
            self.truth["failed_write"] = {"subject": "intern-1", "audit_id": aid}

        self.plan(T_INTERN, intern)

        # benign RBAC churn: aggregation, update, delete, patch, duplicate create (409)
        def aggregate(ts: datetime) -> None:
            body = C.cluster_role(
                "view-ingress",
                [C.rule(["networking.k8s.io"], ["ingresses"], C.READ)],
                labels=C.AGG_VIEW,
            )
            aid, ok = self.write(ts, "admin-1", "create", "ClusterRole", "", "view-ingress", body)
            assert ok
            self.truth["aggregation"] = {"subject": "admin-1", "audit_id": aid, "time": _stamp(ts)}

        def update_role(ts: datetime) -> None:
            body = C.role(
                "web",
                "config-editor",
                [
                    C.rule(
                        [""],
                        ["configmaps"],
                        ["get", "list", "create", "update", "patch"],
                        names=["app-config", "feature-flags", "ratelimits"],
                    )
                ],
            )
            _, ok = self.write(ts, "admin-1", "update", "Role", "web", "config-editor", body)
            assert ok

        def revoke(ts: datetime) -> None:
            _, ok = self.write(
                ts, "admin-1", "delete", "RoleBinding", "web", "contractors-pod-reader", None
            )
            assert ok

        def patch_binding(ts: datetime) -> None:
            body = {"subjects": [C.subject("Group", "sre"), C.subject("Group", "data-team")]}
            _, ok = self.write(
                ts, "admin-1", "patch", "RoleBinding", "monitoring", "sre-edit", body
            )
            assert ok

        def duplicate(ts: datetime) -> None:
            body = C.binding(
                "web", "developers-view", "ClusterRole", "view", [sa("Group", "developers")]
            )
            _, ok = self.write(
                ts, "admin-2", "create", "RoleBinding", "web", "developers-view", body, code=409
            )
            assert ok

        self.plan(T_AGGREGATE, aggregate)
        self.plan(T_CONFIG_UPDATE, update_role)
        self.plan(T_REVOKE, revoke)
        self.plan(T_PATCH, patch_binding)
        self.plan(T_DUPLICATE, duplicate)

    # -- background traffic -----------------------------------------------------------------

    def background(self, count: int) -> None:
        rng = self.rng
        weights: dict[str, float] = {}
        for user, groups in C.USERS.items():
            weights[user] = {
                "platform-admins": 3.0,
                "sre": 2.5,
                "developers": 1.5,
                "data-team": 1.3,
                "contractors": 0.75,
                "search-team": 1.0,
            }[groups[0]]
        for ns, name in C.SERVICE_ACCOUNTS:
            weights[C.sa_user(ns, name)] = 1.56
        users = list(weights)
        cum = list(accumulate(weights[u] for u in users))
        compiled = {u: self._compile(u) for u in users}
        span_us = int((END - START).total_seconds() * 1_000_000)

        for _ in range(count):
            user = users[bisect_right(cum, rng.random() * cum[-1])]
            if user in SEARCH_USERS:
                lo = T_SEARCH_FIRST_USE + timedelta(seconds=60)
            else:
                lo = START
            width = int((END - lo).total_seconds() * 1_000_000)
            ts = lo + timedelta(microseconds=rng.randrange(min(width, span_us)))
            self.plan(ts, self._background_fn(user, compiled[user]))

    def _compile(self, user: str) -> tuple[list[Template], list[int], int]:
        typical, probes = _profile(user)
        pool = list(typical) + (list(probes) if user not in ACTORS else [])
        return pool, list(accumulate(t[0] for t in pool)), len(pool)

    def _background_fn(
        self, user: str, compiled: tuple[list[Template], list[int], int]
    ) -> Callable[[datetime], None]:
        pool, cum, _ = compiled

        def run(ts: datetime) -> None:
            _, verb, res, ns_mode, name_mode = pool[bisect_right(cum, self.rng.random() * cum[-1])]
            ns = self._namespace(user, ns_mode)
            name = "" if name_mode == "none" else self.rng.choice(POOLS[name_mode])
            if res.startswith("url:"):
                self.emit(ts, user, verb, "", url=res[4:])
            else:
                if res.split("/")[0] not in NAMESPACED_RESOURCES:
                    ns = ""
                code = 101 if res == "pods/exec" else None
                self.emit(ts, user, verb, res, namespace=ns, name=name, code=code)

        return run

    def _namespace(self, user: str, mode: str) -> str:
        if mode.startswith("="):
            return mode[1:]
        if mode == "own":
            return user.split(":")[2]
        if mode == "any":
            return self.rng.choice(C.APP_NAMESPACES)
        if mode == "sre":
            return self.rng.choice(C.SRE_NAMESPACES)
        if mode == "c":
            return self.rng.choice(C.CONTRACTOR_NAMESPACES)
        return ""  # "all" and "cluster"

    # -- run ------------------------------------------------------------------------------

    def run(self, total: int) -> Dataset:
        self.scenarios()
        injected = len(self.plans)
        if total < injected:
            raise ValueError(f"need at least {injected} events to hold the injected scenarios")
        self.background(total - injected)
        for ts, _, fn in sorted(self.plans, key=lambda p: (p[0], p[1])):
            fn(ts)
        return Dataset(self.snapshot, self.events, self.truth, self.seed, self.initial, self.log)


def generate(seed: int = DEFAULT_SEED, events: int = DEFAULT_EVENTS) -> Dataset:
    """Build the cluster snapshot and about ``events`` audit events (exactly ``events``)."""
    return _Builder(seed).run(events)
