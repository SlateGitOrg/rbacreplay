"""The RBAC decision, following the Kubernetes RBAC authorizer.

* Deny by default. A request is allowed when any rule of any applicable binding matches.
* ClusterRoleBindings apply everywhere (including cluster-scoped and all-namespaces requests);
  RoleBindings apply only to requests inside the binding's own namespace, whether they point at
  a Role of that namespace or at a ClusterRole.
* Subjects match on the request's user name and the groups carried in the request's user info.
  A ServiceAccount subject is the user ``system:serviceaccount:<ns>:<name>``.
* Resource matching: ``*``, an exact ``resource`` or ``resource/subresource``, or ``*/subresource``.
  (``pods/*`` is not a wildcard in Kubernetes, and it is not one here.)
* resourceNames only match requests that carry a name; ``create`` and ``deletecollection`` never
  carry one.
* Non-resource URLs match exactly, as ``*``, or by a trailing ``*`` prefix, and only through
  ClusterRoleBindings.
* An aggregated ClusterRole has the rules of every ClusterRole whose labels match one of its
  selectors, recomputed from the state it is evaluated against.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Final

from rbacreplay.model import (
    Binding,
    ClusterRole,
    PolicyRule,
    RBACObject,
    Role,
)

NAMELESS_VERBS: Final = frozenset({"create", "deletecollection"})

# API group of the resources the CLI and generator talk about, so `--resource secrets` works.
DEFAULT_API_GROUPS: Final = {
    "pods": "",
    "services": "",
    "configmaps": "",
    "secrets": "",
    "endpoints": "",
    "events": "",
    "nodes": "",
    "namespaces": "",
    "persistentvolumes": "",
    "persistentvolumeclaims": "",
    "serviceaccounts": "",
    "users": "",
    "groups": "",
    "deployments": "apps",
    "replicasets": "apps",
    "statefulsets": "apps",
    "daemonsets": "apps",
    "jobs": "batch",
    "cronjobs": "batch",
    "ingresses": "networking.k8s.io",
    "roles": "rbac.authorization.k8s.io",
    "rolebindings": "rbac.authorization.k8s.io",
    "clusterroles": "rbac.authorization.k8s.io",
    "clusterrolebindings": "rbac.authorization.k8s.io",
}


@dataclass(frozen=True)
class Request:
    """The attributes the authorizer sees. ``path`` is set for non-resource requests."""

    user: str
    groups: tuple[str, ...]
    verb: str
    api_group: str = ""
    resource: str = ""
    subresource: str = ""
    namespace: str = ""
    name: str = ""
    path: str = ""

    @property
    def is_resource(self) -> bool:
        return bool(self.resource)

    @property
    def combined_resource(self) -> str:
        return f"{self.resource}/{self.subresource}" if self.subresource else self.resource

    @property
    def effective_name(self) -> str:
        return "" if self.verb in NAMELESS_VERBS else self.name

    @property
    def subject_keys(self) -> tuple[tuple[str, str], ...]:
        return (("User", self.user), *(("Group", g) for g in sorted(set(self.groups))))

    def describe(self) -> str:
        if not self.is_resource:
            return f"{self.user} {self.verb} {self.path}"
        what = self.combined_resource + (f"/{self.name}" if self.name else "")
        where = f" in {self.namespace}" if self.namespace else ""
        return f"{self.user} {self.verb} {what}{where}"


@dataclass(frozen=True)
class RuleSource:
    """A rule as the authorizer sees it, with the role that really holds it."""

    rule: PolicyRule
    source_kind: str
    source_namespace: str
    source_name: str
    index: int


@dataclass(frozen=True)
class Grant:
    """One reason a request was allowed."""

    binding: Binding
    role_kind: str
    role_namespace: str
    role_name: str
    source: RuleSource

    @property
    def via_aggregation(self) -> bool:
        return self.source.source_name != self.role_name or self.source.source_kind != (
            self.role_kind
        )


def non_resource_url_matches(patterns: Iterable[str], path: str) -> bool:
    for pat in patterns:
        if pat == "*" or pat == path:
            return True
        if pat.endswith("*") and path.startswith(pat[:-1]):
            return True
    return False


def resource_matches(rule_resources: Iterable[str], req: Request) -> bool:
    combined = req.combined_resource
    for res in rule_resources:
        if res == "*" or res == combined:
            return True
        if req.subresource and res == f"*/{req.subresource}":
            return True
    return False


def rule_matches(rule: PolicyRule, req: Request) -> bool:
    if "*" not in rule.verbs and req.verb not in rule.verbs:
        return False
    if not req.is_resource:
        return non_resource_url_matches(rule.non_resource_urls, req.path)
    if "*" not in rule.api_groups and req.api_group not in rule.api_groups:
        return False
    if not resource_matches(rule.resources, req):
        return False
    if rule.resource_names:
        name = req.effective_name
        return bool(name) and name in rule.resource_names
    return True


class RBACState:
    """An immutable set of RBAC objects. Every write produces a new state."""

    def __init__(self, objects: Iterable[RBACObject] = ()) -> None:
        self.roles: dict[tuple[str, str], Role] = {}
        self.cluster_roles: dict[str, ClusterRole] = {}
        self.role_bindings: dict[tuple[str, str], Binding] = {}
        self.cluster_role_bindings: dict[str, Binding] = {}
        for obj in objects:
            self._put(obj)
        self._rules_cache: dict[tuple[str, str, str], tuple[RuleSource, ...]] = {}
        self._crb_index: dict[tuple[str, str], list[Binding]] | None = None
        self._rb_index: dict[tuple[str, tuple[str, str]], list[Binding]] | None = None

    # -- construction -------------------------------------------------------------------

    def _put(self, obj: RBACObject) -> None:
        if isinstance(obj, Role):
            self.roles[(obj.namespace, obj.name)] = obj
        elif isinstance(obj, ClusterRole):
            self.cluster_roles[obj.name] = obj
        elif obj.kind == "RoleBinding":
            self.role_bindings[(obj.namespace, obj.name)] = obj
        else:
            self.cluster_role_bindings[obj.name] = obj

    def _remove(self, kind: str, namespace: str, name: str) -> bool:
        table, key = {
            "Role": (self.roles, (namespace, name)),
            "ClusterRole": (self.cluster_roles, name),
            "RoleBinding": (self.role_bindings, (namespace, name)),
            "ClusterRoleBinding": (self.cluster_role_bindings, name),
        }[kind]
        return table.pop(key, None) is not None  # type: ignore[arg-type]

    def _clone(self) -> RBACState:
        new = RBACState()
        new.roles = dict(self.roles)
        new.cluster_roles = dict(self.cluster_roles)
        new.role_bindings = dict(self.role_bindings)
        new.cluster_role_bindings = dict(self.cluster_role_bindings)
        return new

    def with_put(self, obj: RBACObject) -> RBACState:
        new = self._clone()
        new._put(obj)
        return new

    def with_delete(self, kind: str, namespace: str, name: str) -> RBACState | None:
        """The state without the object, or ``None`` if it was not there."""
        new = self._clone()
        return new if new._remove(kind, namespace, name) else None

    def with_delete_collection(
        self, kind: str, namespace: str
    ) -> tuple[RBACState | None, tuple[str, ...]]:
        """The state without every object of ``kind`` in ``namespace`` (cluster-scoped kinds
        ignore it), and the deleted names; ``(None, ())`` if there was nothing to delete."""
        table = {
            "Role": {k: v for k, v in self.roles.items() if k[0] == namespace},
            "RoleBinding": {k: v for k, v in self.role_bindings.items() if k[0] == namespace},
            "ClusterRole": dict(self.cluster_roles),
            "ClusterRoleBinding": dict(self.cluster_role_bindings),
        }[kind]
        if not table:
            return None, ()
        new = self._clone()
        names = []
        for key in sorted(table, key=str):
            name = key[1] if isinstance(key, tuple) else key
            new._remove(kind, namespace, name)
            names.append(name)
        return new, tuple(names)

    def get(self, kind: str, namespace: str, name: str) -> RBACObject | None:
        if kind == "Role":
            return self.roles.get((namespace, name))
        if kind == "ClusterRole":
            return self.cluster_roles.get(name)
        if kind == "RoleBinding":
            return self.role_bindings.get((namespace, name))
        return self.cluster_role_bindings.get(name)

    def objects(self) -> list[RBACObject]:
        out: list[RBACObject] = []
        out += [self.roles[k] for k in sorted(self.roles)]
        out += [self.cluster_roles[k] for k in sorted(self.cluster_roles)]
        out += [self.role_bindings[k] for k in sorted(self.role_bindings)]
        out += [self.cluster_role_bindings[k] for k in sorted(self.cluster_role_bindings)]
        return out

    # -- rules and bindings ---------------------------------------------------------------

    def effective_rules(self, kind: str, namespace: str, name: str) -> tuple[RuleSource, ...]:
        """Rules a binding to this role grants (empty when the role does not exist)."""
        key = (kind, namespace if kind == "Role" else "", name)
        cached = self._rules_cache.get(key)
        if cached is not None:
            return cached
        rules: list[RuleSource] = []
        if kind == "Role":
            role = self.roles.get((namespace, name))
            if role is not None:
                rules = [
                    RuleSource(r, "Role", namespace, name, i) for i, r in enumerate(role.rules)
                ]
        else:
            crole = self.cluster_roles.get(name)
            if crole is not None and crole.aggregation is None:
                rules = [
                    RuleSource(r, "ClusterRole", "", name, i) for i, r in enumerate(crole.rules)
                ]
            elif crole is not None:
                for other_name in sorted(self.cluster_roles):
                    other = self.cluster_roles[other_name]
                    if other_name == name or not _selected(crole.aggregation or (), other.labels):
                        continue
                    rules += [
                        RuleSource(r, "ClusterRole", "", other_name, i)
                        for i, r in enumerate(other.rules)
                    ]
        result = tuple(rules)
        self._rules_cache[key] = result
        return result

    def _build_indexes(self) -> None:
        crb: dict[tuple[str, str], list[Binding]] = {}
        for name in sorted(self.cluster_role_bindings):
            binding = self.cluster_role_bindings[name]
            for subject in binding.subjects:
                crb.setdefault(subject.key, []).append(binding)
        rb: dict[tuple[str, tuple[str, str]], list[Binding]] = {}
        for ns, name in sorted(self.role_bindings):
            binding = self.role_bindings[(ns, name)]
            for subject in binding.subjects:
                rb.setdefault((ns, subject.key), []).append(binding)
        self._crb_index, self._rb_index = crb, rb

    def bindings_for(self, req: Request) -> list[Binding]:
        """Bindings that name the requester (user or one of its groups) and apply to the
        request's scope, in evaluation order."""
        if self._crb_index is None or self._rb_index is None:
            self._build_indexes()
        assert self._crb_index is not None and self._rb_index is not None
        found: dict[tuple[str, str, str], Binding] = {}
        for key in req.subject_keys:
            for b in self._crb_index.get(key, ()):
                found.setdefault(b.id, b)
        if req.is_resource and req.namespace:
            for key in req.subject_keys:
                for b in self._rb_index.get((req.namespace, key), ()):
                    found.setdefault(b.id, b)
        return list(found.values())


def _selected(selectors: Iterable[dict[str, str]] | Iterable, labels) -> bool:
    for selector in selectors:
        if all(labels.get(k) == v for k, v in selector.items()):
            return True
    return False


def _binding_grants(state: RBACState, binding: Binding, req: Request) -> Iterator[Grant]:
    ref = binding.role_ref
    for src in state.effective_rules(ref.kind, binding.namespace, ref.name):
        if rule_matches(src.rule, req):
            yield Grant(binding, ref.kind, binding.namespace, ref.name, src)


def authorize(state: RBACState, req: Request) -> bool:
    for binding in state.bindings_for(req):
        if next(_binding_grants(state, binding, req), None) is not None:
            return True
    return False


def grants(state: RBACState, req: Request) -> list[Grant]:
    """Every (binding, rule) pair that allows the request, in evaluation order."""
    out: list[Grant] = []
    seen: set[tuple[tuple[str, str, str], str, str, int]] = set()
    for binding in state.bindings_for(req):
        for grant in _binding_grants(state, binding, req):
            ident = (
                binding.id,
                grant.source.source_kind,
                grant.source.source_name,
                grant.source.index,
            )
            if ident not in seen:
                seen.add(ident)
                out.append(grant)
    return out
