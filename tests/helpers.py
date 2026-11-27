"""Small builders for hand-written RBAC states and audit events."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from rbacreplay.authorizer import DEFAULT_API_GROUPS, RBACState, Request
from rbacreplay.model import parse_object
from rbacreplay.replay import AuditEvent, parse_event

RBAC = "rbac.authorization.k8s.io"
T0 = datetime(2026, 1, 5, 9, 0, 0, tzinfo=UTC)


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def stamp(seconds: float) -> str:
    return at(seconds).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def rule(groups, resources, verbs, names=None, urls=None) -> dict[str, Any]:
    out: dict[str, Any] = {"verbs": list(verbs)}
    if urls:
        out["nonResourceURLs"] = list(urls)
    else:
        out["apiGroups"] = list(groups)
        out["resources"] = list(resources)
    if names:
        out["resourceNames"] = list(names)
    return out


def role(ns: str, name: str, *rules: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": "Role",
        "metadata": {"name": name, "namespace": ns},
        "rules": list(rules),
    }


def crole(name: str, *rules: dict[str, Any], labels=None, aggregate=None) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name}
    if labels:
        meta["labels"] = labels
    doc: dict[str, Any] = {"kind": "ClusterRole", "metadata": meta, "rules": list(rules)}
    if aggregate is not None:
        doc["aggregationRule"] = {"clusterRoleSelectors": [{"matchLabels": m} for m in aggregate]}
    return doc


def user(name: str) -> dict[str, str]:
    return {"kind": "User", "name": name, "apiGroup": RBAC}


def group(name: str) -> dict[str, str]:
    return {"kind": "Group", "name": name, "apiGroup": RBAC}


def sa(ns: str, name: str) -> dict[str, str]:
    return {"kind": "ServiceAccount", "name": name, "namespace": ns}


def rb(ns: str, name: str, ref_kind: str, ref_name: str, *subjects) -> dict[str, Any]:
    return {
        "kind": "RoleBinding",
        "metadata": {"name": name, "namespace": ns},
        "roleRef": {"kind": ref_kind, "name": ref_name, "apiGroup": RBAC},
        "subjects": list(subjects),
    }


def crb(name: str, ref_name: str, *subjects) -> dict[str, Any]:
    return {
        "kind": "ClusterRoleBinding",
        "metadata": {"name": name},
        "roleRef": {"kind": "ClusterRole", "name": ref_name, "apiGroup": RBAC},
        "subjects": list(subjects),
    }


def state(*docs: dict[str, Any]) -> RBACState:
    return RBACState(parse_object(d) for d in docs)


def req(
    user_name: str,
    verb: str,
    resource: str = "",
    *,
    ns: str = "",
    name: str = "",
    groups=(),
    api_group: str | None = None,
    path: str = "",
) -> Request:
    sub = ""
    if "/" in resource:
        resource, sub = resource.split("/", 1)
    if api_group is None:
        api_group = DEFAULT_API_GROUPS.get(resource, "")
    return Request(
        user_name,
        tuple(groups),
        verb,
        api_group,
        resource,
        sub,
        ns,
        name,
        path,
    )


def event(
    seconds: float,
    user_name: str,
    verb: str,
    resource: str = "",
    *,
    ns: str = "",
    name: str = "",
    groups=("system:authenticated",),
    decision: str | None = "allow",
    code: int = 200,
    body: dict[str, Any] | None = None,
    api_group: str | None = None,
    audit_id: str | None = None,
    stage: str = "ResponseComplete",
) -> dict[str, Any]:
    sub = ""
    if "/" in resource:
        resource, sub = resource.split("/", 1)
    if api_group is None:
        api_group = DEFAULT_API_GROUPS.get(resource, "")
    ref: dict[str, Any] = {"resource": resource}
    for key, value in (
        ("apiGroup", api_group),
        ("namespace", ns),
        ("name", name),
        ("subresource", sub),
    ):
        if value:
            ref[key] = value
    out: dict[str, Any] = {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "auditID": audit_id or f"ev-{seconds}-{user_name}-{verb}-{resource}-{name}",
        "stage": stage,
        "verb": verb,
        "user": {"username": user_name, "groups": list(groups)},
        "objectRef": ref,
        "responseStatus": {"code": code},
        "stageTimestamp": stamp(seconds),
        "annotations": {},
    }
    if decision is not None:
        out["annotations"]["authorization.k8s.io/decision"] = decision
    if body is not None:
        out["requestObject"] = body
    return out


def events(*raw: dict[str, Any]) -> list[AuditEvent]:
    parsed = [parse_event(r, i) for i, r in enumerate(raw)]
    return [p for p in parsed if p is not None]
