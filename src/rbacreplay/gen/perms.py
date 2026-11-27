"""An explicit permission table, maintained independently of the authorizer.

Roles are expanded by enumeration over a finite universe of resources, verbs, namespaces and
names into concrete (verb, apiGroup, resource, namespace, name) tuples. A subject's permissions
are the union of the tuples of every binding that names it. A request is allowed when its tuple
is in the set. No code is shared with ``rbacreplay.authorizer``, so a bug there cannot hide
itself by also being in the generator.

Tuple conventions: ``name == "*"`` means "any name" (a rule without resourceNames), ``namespace
== ""`` is the cluster scope or an all-namespaces request, and non-resource URLs use the API
group ``"nonresource"`` with the path as the resource.
"""

from __future__ import annotations

import copy
from typing import Any

from rbacreplay.gen.cluster import NAMESPACES

VERBS = [
    "get",
    "list",
    "watch",
    "create",
    "update",
    "patch",
    "delete",
    "deletecollection",
    "escalate",
    "bind",
    "impersonate",
]
RBAC = "rbac.authorization.k8s.io"
# (apiGroup, resource or resource/subresource)
RESOURCES = [
    ("", "pods"),
    ("", "pods/log"),
    ("", "pods/exec"),
    ("", "services"),
    ("", "configmaps"),
    ("", "secrets"),
    ("", "endpoints"),
    ("", "persistentvolumeclaims"),
    ("", "events"),
    ("", "serviceaccounts"),
    ("", "nodes"),
    ("", "nodes/proxy"),
    ("", "nodes/metrics"),
    ("", "namespaces"),
    ("", "persistentvolumes"),
    ("", "users"),
    ("", "groups"),
    ("apps", "deployments"),
    ("apps", "deployments/scale"),
    ("apps", "replicasets"),
    ("apps", "statefulsets"),
    ("apps", "daemonsets"),
    ("batch", "jobs"),
    ("batch", "cronjobs"),
    ("networking.k8s.io", "ingresses"),
    (RBAC, "roles"),
    (RBAC, "rolebindings"),
    (RBAC, "clusterroles"),
    (RBAC, "clusterrolebindings"),
]
URLS = [
    "/healthz",
    "/livez",
    "/readyz",
    "/version",
    "/metrics",
    "/api",
    "/api/v1",
    "/apis",
    "/apis/apps",
]
NONRESOURCE = "nonresource"
NAMELESS = {"create", "deletecollection"}

Tuple5 = tuple[str, str, str, str, str]
Tuple4 = tuple[str, str, str, str]


def _expand_rule(rule: dict[str, Any]) -> set[Tuple4]:
    """All (verb, group, resource, name) tuples one rule allows, ignoring namespaces."""
    verbs = [v for v in VERBS if "*" in rule["verbs"] or v in rule["verbs"]]
    out: set[Tuple4] = set()
    for url_pat in rule.get("nonResourceURLs", []):
        for url in URLS:
            if (
                url_pat == "*"
                or url == url_pat
                or (url_pat.endswith("*") and url.startswith(url_pat[:-1]))
            ):
                out.update((v, NONRESOURCE, url, "*") for v in verbs)
    groups = rule.get("apiGroups", [])
    for group, res in RESOURCES:
        if "*" not in groups and group not in groups:
            continue
        sub = res.split("/", 1)[1] if "/" in res else ""
        if not any(
            r == "*" or r == res or (sub and r == f"*/{sub}") for r in rule.get("resources", [])
        ):
            continue
        names = rule.get("resourceNames")
        for verb in verbs:
            if names:
                if verb not in NAMELESS:
                    out.update((verb, group, res, n) for n in names)
            else:
                out.add((verb, group, res, "*"))
    return out


class PermissionModel:
    """Objects as plain dicts, expanded into per-principal tuple sets."""

    def __init__(self, docs: list[dict[str, Any]], principals: dict[str, tuple[list[str], str]]):
        """``principals`` maps user name -> (groups, service-account-id-or-empty)."""
        self.roles: dict[tuple[str, str], dict[str, Any]] = {}
        self.cluster_roles: dict[str, dict[str, Any]] = {}
        self.bindings: dict[tuple[str, str, str], dict[str, Any]] = {}
        for doc in docs:
            self._store(doc)
        self.principals = principals
        self.table: dict[str, set[Tuple5]] = {}
        self.rebuild()

    @staticmethod
    def _key(kind: str, namespace: str, name: str) -> tuple[str, str, str]:
        return (kind, namespace, name)

    def _store(self, doc: dict[str, Any]) -> None:
        meta = doc["metadata"]
        kind, ns, name = doc["kind"], meta.get("namespace", ""), meta["name"]
        if kind == "Role":
            self.roles[(ns, name)] = doc
        elif kind == "ClusterRole":
            self.cluster_roles[name] = doc
        else:
            self.bindings[(kind, ns, name)] = doc

    def copy(self) -> PermissionModel:
        clone = PermissionModel.__new__(PermissionModel)
        clone.roles = dict(self.roles)
        clone.cluster_roles = dict(self.cluster_roles)
        clone.bindings = dict(self.bindings)
        clone.principals = self.principals
        clone.table = {}
        return clone

    def without_binding(self, kind: str, namespace: str, name: str) -> PermissionModel:
        clone = self.copy()
        del clone.bindings[(kind, namespace, name)]
        clone.rebuild()
        return clone

    # -- mutations ----------------------------------------------------------------------

    def apply(
        self, op: str, kind: str, namespace: str, name: str, body: dict[str, Any] | None
    ) -> None:
        if op == "put":
            assert body is not None
            self._store(body)
        elif op == "delete":
            if kind == "Role":
                self.roles.pop((namespace, name), None)
            elif kind == "ClusterRole":
                self.cluster_roles.pop(name, None)
            elif kind in ("RoleBinding", "ClusterRoleBinding"):
                self.bindings.pop((kind, namespace, name), None)
        elif op == "patch":
            assert body is not None
            current = self._lookup(kind, namespace, name)
            if current is None:
                return
            merged = copy.deepcopy(current)
            for key, value in body.items():
                merged[key] = value  # the generator's patches are top-level replacements
            self._store(merged)
        self.rebuild()

    def _lookup(self, kind: str, namespace: str, name: str) -> dict[str, Any] | None:
        if kind == "Role":
            return self.roles.get((namespace, name))
        if kind == "ClusterRole":
            return self.cluster_roles.get(name)
        return self.bindings.get((kind, namespace, name))

    # -- expansion ------------------------------------------------------------------------

    def _role_tuples(self, ref_kind: str, namespace: str, name: str) -> set[Tuple4]:
        if ref_kind == "Role":
            doc = self.roles.get((namespace, name))
            return self._rules_tuples(doc["rules"]) if doc else set()
        doc = self.cluster_roles.get(name)
        if doc is None:
            return set()
        selectors = doc.get("aggregationRule", {}).get("clusterRoleSelectors")
        if selectors is None:
            return self._rules_tuples(doc["rules"])
        out: set[Tuple4] = set()
        for other_name, other in self.cluster_roles.items():
            labels = other["metadata"].get("labels", {})
            if other_name != name and any(
                all(labels.get(k) == v for k, v in sel["matchLabels"].items()) for sel in selectors
            ):
                out |= self._rules_tuples(other["rules"])
        return out

    @staticmethod
    def _rules_tuples(rules: list[dict[str, Any]]) -> set[Tuple4]:
        out: set[Tuple4] = set()
        for r in rules:
            out |= _expand_rule(r)
        return out

    def _binding_tuples(self, doc: dict[str, Any]) -> set[Tuple5]:
        ns = doc["metadata"].get("namespace", "")
        ref = doc["roleRef"]
        base = self._role_tuples(ref["kind"], ns, ref["name"])
        out: set[Tuple5] = set()
        if doc["kind"] == "RoleBinding":
            out.update((v, g, r, ns, n) for v, g, r, n in base if g != NONRESOURCE)
        else:
            for v, g, r, n in base:
                if g == NONRESOURCE:
                    out.add((v, g, r, "", n))
                else:
                    out.update((v, g, r, scope, n) for scope in ["", *NAMESPACES])
        return out

    def rebuild(self) -> None:
        per_binding = {key: self._binding_tuples(doc) for key, doc in self.bindings.items()}
        self.table = {}
        for user, (groups, _) in self.principals.items():
            allowed: set[Tuple5] = set()
            for key, doc in self.bindings.items():
                if any(_names(s, user, groups) for s in doc.get("subjects", [])):
                    allowed |= per_binding[key]
            self.table[user] = allowed

    # -- queries --------------------------------------------------------------------------

    def allows(
        self, user: str, verb: str, group: str, resource: str, namespace: str, name: str
    ) -> bool:
        if verb in NAMELESS:
            name = ""
        perms = self.table[user]
        return (verb, group, resource, namespace, name) in perms or (
            verb,
            group,
            resource,
            namespace,
            "*",
        ) in perms


def _names(subject: dict[str, Any], user: str, groups: list[str]) -> bool:
    kind = subject["kind"]
    if kind == "User":
        return subject["name"] == user
    if kind == "Group":
        return subject["name"] in groups
    return user == f"system:serviceaccount:{subject['namespace']}:{subject['name']}"
