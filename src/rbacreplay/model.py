"""RBAC objects and their parsers.

Objects are parsed from YAML snapshots (``kubectl get ... -o yaml`` style, one or many
documents, or a ``List``) and from the ``requestObject`` of audit events. Every object
round-trips through ``to_dict`` so a JSON merge patch can be applied to it.
"""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import yaml

RBAC_GROUP = "rbac.authorization.k8s.io"

KIND_BY_RESOURCE = {
    "roles": "Role",
    "rolebindings": "RoleBinding",
    "clusterroles": "ClusterRole",
    "clusterrolebindings": "ClusterRoleBinding",
}
NAMESPACED_KINDS = frozenset({"Role", "RoleBinding"})


class ModelError(ValueError):
    """Raised when an RBAC document is malformed."""


def _strs(value: Any, what: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list | tuple) or not all(isinstance(v, str) for v in value):
        raise ModelError(f"{what} must be a list of strings, got {value!r}")
    return tuple(value)


@dataclass(frozen=True)
class PolicyRule:
    api_groups: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    verbs: tuple[str, ...] = ()
    resource_names: tuple[str, ...] = ()
    non_resource_urls: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PolicyRule:
        if not isinstance(data, Mapping):
            raise ModelError(f"policy rule must be a mapping, got {data!r}")
        return cls(
            api_groups=_strs(data.get("apiGroups"), "apiGroups"),
            resources=_strs(data.get("resources"), "resources"),
            verbs=_strs(data.get("verbs"), "verbs"),
            resource_names=_strs(data.get("resourceNames"), "resourceNames"),
            non_resource_urls=_strs(data.get("nonResourceURLs"), "nonResourceURLs"),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.api_groups:
            out["apiGroups"] = list(self.api_groups)
        if self.resources:
            out["resources"] = list(self.resources)
        if self.resource_names:
            out["resourceNames"] = list(self.resource_names)
        if self.non_resource_urls:
            out["nonResourceURLs"] = list(self.non_resource_urls)
        out["verbs"] = list(self.verbs)
        return out

    def describe(self) -> str:
        parts = []
        if self.non_resource_urls:
            parts.append(f"nonResourceURLs=[{','.join(self.non_resource_urls)}]")
        else:
            parts.append(f"apiGroups=[{','.join(self.api_groups)}]")
            parts.append(f"resources=[{','.join(self.resources)}]")
            if self.resource_names:
                parts.append(f"resourceNames=[{','.join(self.resource_names)}]")
        parts.append(f"verbs=[{','.join(self.verbs)}]")
        return " ".join(parts)


@dataclass(frozen=True)
class Subject:
    kind: str
    name: str
    namespace: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Subject:
        kind = data.get("kind")
        name = data.get("name")
        if kind not in ("User", "Group", "ServiceAccount") or not isinstance(name, str):
            raise ModelError(f"bad subject {dict(data)!r}")
        namespace = data.get("namespace") or ""
        if kind == "ServiceAccount" and not namespace:
            raise ModelError(f"ServiceAccount subject {name!r} needs a namespace")
        return cls(kind, name, namespace if kind == "ServiceAccount" else "")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": self.kind, "name": self.name}
        if self.kind == "ServiceAccount":
            out["namespace"] = self.namespace
        else:
            out["apiGroup"] = RBAC_GROUP
        return out

    @property
    def key(self) -> tuple[str, str]:
        """What the API server compares: service accounts match by their user name."""
        if self.kind == "ServiceAccount":
            return ("User", f"system:serviceaccount:{self.namespace}:{self.name}")
        return (self.kind, self.name)

    def describe(self) -> str:
        if self.kind == "ServiceAccount":
            return f"ServiceAccount/{self.namespace}/{self.name}"
        return f"{self.kind}/{self.name}"


@dataclass(frozen=True)
class RoleRef:
    kind: str
    name: str

    def to_dict(self) -> dict[str, Any]:
        return {"apiGroup": RBAC_GROUP, "kind": self.kind, "name": self.name}


@dataclass(frozen=True)
class Role:
    namespace: str
    name: str
    rules: tuple[PolicyRule, ...] = ()
    kind: str = field(default="Role", init=False)

    @property
    def id(self) -> tuple[str, str, str]:
        return ("Role", self.namespace, self.name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "apiVersion": f"{RBAC_GROUP}/v1",
            "kind": "Role",
            "metadata": {"name": self.name, "namespace": self.namespace},
            "rules": [r.to_dict() for r in self.rules],
        }


@dataclass(frozen=True)
class ClusterRole:
    name: str
    rules: tuple[PolicyRule, ...] = ()
    labels: Mapping[str, str] = field(default_factory=dict)
    # None: plain role. Otherwise one matchLabels mapping per selector.
    aggregation: tuple[Mapping[str, str], ...] | None = None
    kind: str = field(default="ClusterRole", init=False)

    @property
    def namespace(self) -> str:
        return ""

    @property
    def id(self) -> tuple[str, str, str]:
        return ("ClusterRole", "", self.name)

    def to_dict(self) -> dict[str, Any]:
        meta: dict[str, Any] = {"name": self.name}
        if self.labels:
            meta["labels"] = dict(self.labels)
        out: dict[str, Any] = {
            "apiVersion": f"{RBAC_GROUP}/v1",
            "kind": "ClusterRole",
            "metadata": meta,
            "rules": [r.to_dict() for r in self.rules],
        }
        if self.aggregation is not None:
            out["aggregationRule"] = {
                "clusterRoleSelectors": [{"matchLabels": dict(m)} for m in self.aggregation]
            }
        return out


@dataclass(frozen=True)
class Binding:
    kind: str  # RoleBinding | ClusterRoleBinding
    namespace: str
    name: str
    role_ref: RoleRef
    subjects: tuple[Subject, ...] = ()

    @property
    def id(self) -> tuple[str, str, str]:
        return (self.kind, self.namespace, self.name)

    def describe(self) -> str:
        if self.kind == "RoleBinding":
            return f"RoleBinding/{self.namespace}/{self.name}"
        return f"ClusterRoleBinding/{self.name}"

    def to_dict(self) -> dict[str, Any]:
        meta: dict[str, Any] = {"name": self.name}
        if self.kind == "RoleBinding":
            meta["namespace"] = self.namespace
        return {
            "apiVersion": f"{RBAC_GROUP}/v1",
            "kind": self.kind,
            "metadata": meta,
            "roleRef": self.role_ref.to_dict(),
            "subjects": [s.to_dict() for s in self.subjects],
        }


RBACObject = Role | ClusterRole | Binding


def _rules(data: Mapping[str, Any]) -> tuple[PolicyRule, ...]:
    raw = data.get("rules") or []
    if not isinstance(raw, list):
        raise ModelError("rules must be a list")
    return tuple(PolicyRule.from_dict(r) for r in raw)


def parse_object(
    data: Mapping[str, Any], *, namespace: str = "", name: str = "", kind: str = ""
) -> RBACObject:
    """Build an RBAC object from a Kubernetes-style mapping.

    ``namespace``, ``name`` and ``kind`` are fallbacks for payloads that omit them, as audit
    ``requestObject`` bodies sometimes do.
    """
    if not isinstance(data, Mapping):
        raise ModelError("RBAC object must be a mapping")
    obj_kind = data.get("kind") or kind
    if obj_kind not in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"):
        raise ModelError(f"unsupported kind {obj_kind!r}")
    meta = data.get("metadata") or {}
    obj_name = meta.get("name") or name
    if not obj_name:
        raise ModelError(f"{obj_kind} has no name")
    obj_ns = ""
    if obj_kind in NAMESPACED_KINDS:
        obj_ns = meta.get("namespace") or namespace
        if not obj_ns:
            raise ModelError(f"{obj_kind}/{obj_name} has no namespace")

    if obj_kind == "Role":
        return Role(obj_ns, obj_name, _rules(data))
    if obj_kind == "ClusterRole":
        agg = data.get("aggregationRule")
        aggregation = None
        if agg is not None:
            selectors = agg.get("clusterRoleSelectors") or []
            aggregation = tuple(dict(s.get("matchLabels") or {}) for s in selectors)
        labels = {str(k): str(v) for k, v in (meta.get("labels") or {}).items()}
        return ClusterRole(obj_name, _rules(data), labels, aggregation)

    ref = data.get("roleRef")
    if not isinstance(ref, Mapping) or "kind" not in ref or "name" not in ref:
        raise ModelError(f"{obj_kind}/{obj_name} has no roleRef")
    subjects = tuple(Subject.from_dict(s) for s in (data.get("subjects") or []))
    return Binding(obj_kind, obj_ns, obj_name, RoleRef(ref["kind"], ref["name"]), subjects)


def object_from_audit(
    resource: str, request_object: Mapping[str, Any], *, namespace: str, name: str
) -> RBACObject:
    """Parse an audit ``requestObject`` for a write to an RBAC resource."""
    kind = KIND_BY_RESOURCE[resource]
    return parse_object(request_object, namespace=namespace, name=name, kind=kind)


def parse_snapshot(text: str) -> list[RBACObject]:
    """Parse a YAML snapshot: any mix of documents and ``List`` wrappers."""
    out: list[RBACObject] = []
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        raise ModelError(f"snapshot is not valid YAML: {exc}") from exc
    for doc in docs:
        if doc is None:
            continue
        if isinstance(doc, Mapping) and doc.get("kind") == "List":
            items: Iterable[Any] = doc.get("items") or []
        else:
            items = [doc]
        for item in items:
            if isinstance(item, Mapping) and item.get("kind") in (
                "Role",
                "ClusterRole",
                "RoleBinding",
                "ClusterRoleBinding",
            ):
                out.append(parse_object(item))
            elif isinstance(item, Mapping) and item.get("kind"):
                continue  # not RBAC: ignore, snapshots are often a full dump
            else:
                raise ModelError(f"snapshot document without a kind: {item!r}")
    return out


def merge_patch(target: Any, patch: Any) -> Any:
    """RFC 7386 JSON merge patch (lists are replaced, ``null`` deletes a key)."""
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    result = dict(target) if isinstance(target, dict) else {}
    for key, value in patch.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = merge_patch(result.get(key), value)
    return result
