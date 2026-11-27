"""The synthetic cluster: namespaces, people, service accounts and the initial RBAC snapshot.

Everything here is plain dictionaries in Kubernetes shape. Nothing imports the authorizer.
"""

from __future__ import annotations

from typing import Any

RBAC = "rbac.authorization.k8s.io"
AGG_VIEW = {"rbac.authorization.k8s.io/aggregate-to-view": "true"}

NAMESPACES = [
    "kube-system",
    "default",
    "payments",
    "ci",
    "orders",
    "inventory",
    "search",
    "web",
    "data",
    "monitoring",
    "staging",
    "platform",
]
APP_NAMESPACES = [n for n in NAMESPACES if n != "kube-system"]
DEPLOY_NAMESPACES = ["default", "orders", "inventory", "web", "staging", "platform", "data"]
CONTRACTOR_NAMESPACES = ["default", "web", "orders", "inventory", "staging", "monitoring"]
SRE_NAMESPACES = ["staging", "monitoring", "platform", "orders", "inventory", "web"]

GROUPS = ["platform-admins", "sre", "developers", "data-team", "contractors", "search-team"]

# username -> groups (without the implicit system:authenticated)
USERS: dict[str, list[str]] = {}
for _i in (1, 2):
    USERS[f"admin-{_i}"] = ["platform-admins"]
for _c in "abcd":
    USERS[f"ops-{_c}"] = ["sre"]
for _i in range(1, 20):
    USERS[f"dev-{_i}"] = ["developers"]
USERS["intern-1"] = ["developers"]
for _i in range(1, 7):
    USERS[f"data-{_i}"] = ["data-team"]
for _i in range(1, 5):
    USERS[f"contractor-{_i}"] = ["contractors"]
for _i in range(1, 5):
    USERS[f"search-{_i}"] = ["search-team"]

SERVICE_ACCOUNTS = [
    ("ci", "deployer"),
    ("ci", "runner"),
    ("kube-system", "coredns"),
    ("kube-system", "metrics-agent"),
    ("monitoring", "prometheus"),
    ("monitoring", "alertmanager"),
    ("payments", "api"),
    ("payments", "worker"),
    ("payments", "reconciler"),
    ("orders", "api"),
    ("orders", "worker"),
    ("orders", "cron"),
    ("inventory", "api"),
    ("inventory", "sync"),
    ("search", "indexer"),
    ("search", "api"),
    ("web", "frontend"),
    ("web", "gateway"),
    ("data", "etl"),
    ("data", "exporter"),
    ("staging", "tester"),
    ("staging", "deployer"),
    ("platform", "operator"),
    ("platform", "controller"),
    ("default", "batch"),
]


def sa_user(namespace: str, name: str) -> str:
    return f"system:serviceaccount:{namespace}:{name}"


def user_info(username: str) -> tuple[str, list[str]]:
    """(username, groups) as the API server would put them in the audit event."""
    if username.startswith("system:serviceaccount:"):
        ns = username.split(":")[2]
        return username, [
            "system:serviceaccounts",
            f"system:serviceaccounts:{ns}",
            "system:authenticated",
        ]
    return username, [*USERS[username], "system:authenticated"]


def all_principals() -> list[str]:
    return [*USERS, *(sa_user(ns, n) for ns, n in SERVICE_ACCOUNTS)]


def rule(
    groups: list[str],
    resources: list[str],
    verbs: list[str],
    names: list[str] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {"apiGroups": groups, "resources": resources}
    if names:
        out["resourceNames"] = names
    out["verbs"] = verbs
    return out


def url_rule(urls: list[str], verbs: list[str]) -> dict[str, Any]:
    return {"nonResourceURLs": urls, "verbs": verbs}


READ = ["get", "list", "watch"]
WRITE = ["create", "update", "patch", "delete"]


def cluster_role(
    name: str,
    rules: list[dict[str, Any]],
    labels: dict[str, str] | None = None,
    aggregate: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name}
    if labels:
        meta["labels"] = labels
    doc: dict[str, Any] = {
        "apiVersion": f"{RBAC}/v1",
        "kind": "ClusterRole",
        "metadata": meta,
        "rules": rules,
    }
    if aggregate is not None:
        doc["aggregationRule"] = {"clusterRoleSelectors": [{"matchLabels": m} for m in aggregate]}
    return doc


def role(namespace: str, name: str, rules: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "apiVersion": f"{RBAC}/v1",
        "kind": "Role",
        "metadata": {"name": name, "namespace": namespace},
        "rules": rules,
    }


def subject(kind: str, name: str, namespace: str = "") -> dict[str, Any]:
    if kind == "ServiceAccount":
        return {"kind": kind, "name": name, "namespace": namespace}
    return {"kind": kind, "name": name, "apiGroup": RBAC}


def binding(
    namespace: str, name: str, role_kind: str, role_name: str, subjects: list[dict[str, Any]]
) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name}
    kind = "ClusterRoleBinding"
    if namespace:
        meta["namespace"] = namespace
        kind = "RoleBinding"
    return {
        "apiVersion": f"{RBAC}/v1",
        "kind": kind,
        "metadata": meta,
        "roleRef": {"apiGroup": RBAC, "kind": role_kind, "name": role_name},
        "subjects": subjects,
    }


def build_cluster_roles() -> list[dict[str, Any]]:
    core_view = [
        "pods",
        "pods/log",
        "services",
        "configmaps",
        "endpoints",
        "persistentvolumeclaims",
        "events",
    ]
    edit_res = [
        "pods",
        "pods/log",
        "services",
        "configmaps",
        "deployments",
        "replicasets",
        "jobs",
        "cronjobs",
        "persistentvolumeclaims",
    ]
    return [
        cluster_role("cluster-admin", [rule(["*"], ["*"], ["*"]), url_rule(["*"], ["*"])]),
        cluster_role("admin", [rule(["", "apps", "batch", "networking.k8s.io"], ["*"], ["*"])]),
        cluster_role("edit", [rule(["", "apps", "batch"], edit_res, [*READ, *WRITE])]),
        cluster_role("view", [], aggregate=[AGG_VIEW]),
        cluster_role("view-core", [rule([""], core_view, READ)], labels=AGG_VIEW),
        cluster_role(
            "view-apps",
            [rule(["apps"], ["deployments", "replicasets", "statefulsets", "daemonsets"], READ)],
            labels=AGG_VIEW,
        ),
        cluster_role("view-batch", [rule(["batch"], ["jobs", "cronjobs"], READ)], labels=AGG_VIEW),
        cluster_role("node-reader", [rule([""], ["nodes"], READ)]),
        cluster_role("node-debug", [rule([""], ["nodes/proxy"], ["get", "create"])]),
        cluster_role("secrets-reader", [rule([""], ["secrets"], READ)]),
        cluster_role(
            "pod-exec",
            [rule([""], ["pods"], ["get", "list"]), rule([""], ["pods/exec"], ["create"])],
        ),
        cluster_role(
            "rbac-viewer",
            [rule([RBAC], ["roles", "rolebindings", "clusterroles", "clusterrolebindings"], READ)],
        ),
        cluster_role(
            "rbac-editor",
            [
                rule([RBAC], ["rolebindings"], ["get", "list", "create", "update", "delete"]),
                rule([RBAC], ["clusterroles"], ["bind"], names=["rbac-binder"]),
            ],
        ),
        cluster_role(
            "rbac-binder",
            [
                rule([RBAC], ["rolebindings"], ["get", "list", "create"]),
                rule([RBAC], ["clusterroles"], ["bind"], names=["secrets-reader", "view"]),
            ],
        ),
        cluster_role(
            "ci-pipeline",
            [
                rule([RBAC], ["clusterrolebindings"], ["get", "list", "create"]),
                rule([RBAC], ["clusterroles"], ["bind"], names=["cluster-admin"]),
                rule([""], ["namespaces"], ["get", "list"]),
            ],
        ),
        cluster_role(
            "monitoring-scraper",
            [
                url_rule(["/metrics"], ["get"]),
                rule([""], ["nodes", "nodes/metrics", "pods"], READ),
            ],
        ),
        cluster_role(
            "discovery",
            [
                url_rule(
                    [
                        "/healthz",
                        "/livez",
                        "/readyz",
                        "/version",
                        "/api",
                        "/api/*",
                        "/apis",
                        "/apis/*",
                    ],
                    ["get"],
                )
            ],
        ),
        cluster_role("ns-lister", [rule([""], ["namespaces"], ["get", "list", "watch"])]),
        cluster_role(
            "data-reader",
            [
                rule(
                    [""],
                    ["configmaps", "pods", "pods/log", "persistentvolumeclaims", "services"],
                    READ,
                ),
                rule(["batch"], ["jobs"], READ),
            ],
        ),
        cluster_role("support-impersonator", [rule([""], ["users", "groups"], ["impersonate"])]),
        cluster_role(
            "deployments-scaler",
            [
                rule(["apps"], ["deployments/scale"], ["get", "update", "patch"]),
                rule(["apps"], ["deployments"], ["get", "list"]),
            ],
        ),
        cluster_role("pod-log-reader", [rule([""], ["pods/log"], ["get"])]),
        cluster_role(
            "search-operator",
            [
                rule([""], ["pods"], [*READ, "create", "delete"]),
                rule([""], ["pods/exec"], ["create"]),
                rule([""], ["pods/log"], ["get"]),
                rule([""], ["secrets"], ["get"]),
            ],
        ),
    ]


def build_roles() -> list[dict[str, Any]]:
    out = []
    for ns in NAMESPACES:
        out.append(
            role(
                ns,
                "app-deployer",
                [
                    rule(
                        ["apps"],
                        ["deployments", "deployments/scale", "replicasets"],
                        [*READ, *WRITE],
                    ),
                    rule([""], ["pods", "pods/log"], READ),
                    rule([""], ["configmaps"], READ),
                ],
            )
        )
        out.append(
            role(
                ns,
                "config-editor",
                [
                    rule(
                        [""],
                        ["configmaps"],
                        ["get", "list", "create", "update", "patch"],
                        names=["app-config", "feature-flags"],
                    )
                ],
            )
        )
        out.append(role(ns, "pod-reader", [rule([""], ["pods", "pods/log"], READ)]))
    out += [
        role(
            "payments",
            "payments-secret-reader",
            [rule([""], ["secrets"], ["get"], names=["stripe-key", "db-credentials"])],
        ),
        role(
            "orders", "orders-secret-reader", [rule([""], ["secrets"], ["get"], names=["order-db"])]
        ),
        role(
            "data",
            "job-runner",
            [
                rule(["batch"], ["jobs", "cronjobs"], ["*"]),
                rule([""], ["persistentvolumeclaims"], ["get", "list", "create"]),
            ],
        ),
        role(
            "ci",
            "pipeline-runner",
            [
                rule([""], ["pods", "pods/log"], [*READ, "create", "delete"]),
                rule(["batch"], ["jobs"], [*READ, "create", "delete"]),
            ],
        ),
        role(
            "kube-system",
            "kube-ops",
            [
                rule([""], ["pods"], READ),
                rule([""], ["pods/exec"], ["create"]),
                rule([""], ["pods/log"], ["get"]),
            ],
        ),
        role(
            "monitoring",
            "scrape-config",
            [rule([""], ["configmaps"], [*READ, "update"], names=["prometheus-config"])],
        ),
    ]
    return out


def build_bindings() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    grp = lambda name: subject("Group", name)  # noqa: E731
    sa = lambda ns, name: subject("ServiceAccount", name, ns)  # noqa: E731
    usr = lambda name: subject("User", name)  # noqa: E731

    out += [
        binding(
            "", "cluster-admin-admins", "ClusterRole", "cluster-admin", [grp("platform-admins")]
        ),
        binding(
            "", "discovery-authenticated", "ClusterRole", "discovery", [grp("system:authenticated")]
        ),
        binding("", "sre-view", "ClusterRole", "view", [grp("sre")]),
        binding("", "sre-node-reader", "ClusterRole", "node-reader", [grp("sre")]),
        binding("", "sre-log-reader", "ClusterRole", "pod-log-reader", [grp("sre")]),
        binding("", "sre-rbac-viewer", "ClusterRole", "rbac-viewer", [grp("sre")]),
        binding("", "developers-ns-lister", "ClusterRole", "ns-lister", [grp("developers")]),
        binding(
            "",
            "scraper-prometheus",
            "ClusterRole",
            "monitoring-scraper",
            [sa("monitoring", "prometheus")],
        ),
        binding(
            "",
            "scraper-metrics-agent",
            "ClusterRole",
            "monitoring-scraper",
            [sa("kube-system", "metrics-agent")],
        ),
        binding("", "coredns-view", "ClusterRole", "view", [sa("kube-system", "coredns")]),
        binding("", "ci-deployer-pipeline", "ClusterRole", "ci-pipeline", [sa("ci", "deployer")]),
        binding("", "node-debug-ops-d", "ClusterRole", "node-debug", [usr("ops-d")]),
        binding("", "impersonate-admin-1", "ClusterRole", "support-impersonator", [usr("admin-1")]),
    ]
    for ns in APP_NAMESPACES:
        out.append(binding(ns, "developers-view", "ClusterRole", "view", [grp("developers")]))
    for ns in DEPLOY_NAMESPACES:
        out.append(binding(ns, "developers-deploy", "Role", "app-deployer", [grp("developers")]))
    for ns in APP_NAMESPACES:
        out.append(binding(ns, "developers-config", "Role", "config-editor", [grp("developers")]))
    for ns in CONTRACTOR_NAMESPACES:
        out.append(
            binding(ns, "contractors-pod-reader", "Role", "pod-reader", [grp("contractors")])
        )
    for ns, name in SERVICE_ACCOUNTS:
        if ns in ("kube-system", "ci"):
            continue
        out.append(binding(ns, f"sa-{name}-view", "ClusterRole", "view", [sa(ns, name)]))
    for ns in SRE_NAMESPACES:
        out.append(binding(ns, "sre-edit", "ClusterRole", "edit", [grp("sre")]))
    out += [
        binding("data", "data-team-jobs", "Role", "job-runner", [grp("data-team")]),
        binding("data", "data-team-view", "ClusterRole", "data-reader", [grp("data-team")]),
        binding(
            "payments",
            "payments-api-secrets",
            "Role",
            "payments-secret-reader",
            [sa("payments", "api")],
        ),
        binding(
            "orders", "orders-api-secrets", "Role", "orders-secret-reader", [sa("orders", "api")]
        ),
        binding("ci", "ci-runner-pipeline", "Role", "pipeline-runner", [sa("ci", "runner")]),
        binding("ci", "ci-deployer-deploy", "Role", "app-deployer", [sa("ci", "deployer")]),
        binding("kube-system", "ops-c-kube-ops", "Role", "kube-ops", [usr("ops-c")]),
        binding("payments", "ops-a-rbac-editor", "ClusterRole", "rbac-editor", [usr("ops-a")]),
        binding("platform", "operator-admin", "ClusterRole", "admin", [sa("platform", "operator")]),
        binding(
            "platform",
            "controller-scaler",
            "ClusterRole",
            "deployments-scaler",
            [sa("platform", "controller")],
        ),
        binding("staging", "developers-exec", "ClusterRole", "pod-exec", [grp("developers")]),
    ]
    return out


def build_snapshot() -> list[dict[str, Any]]:
    return [*build_cluster_roles(), *build_roles(), *build_bindings()]
