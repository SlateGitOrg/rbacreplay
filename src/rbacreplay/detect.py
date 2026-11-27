"""Detections defined on replayed RBAC state rather than on single events.

1. grant-then-use    a sensitive permission the subject could not use before a recent RBAC write
                     is used within 15 minutes of that write
2. self-grant        a binding written by a subject that names that subject, directly or through
                     one of its groups
3. forbidden-burst   >= 10 distinct forbidden (verb, resource) pairs from one subject in 5 minutes
4. kube-system-exec  a non-system subject execs into a kube-system pod
5. grant-chain       a subject granted within the last hour grants a sensitive permission to
                     someone else
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from rbacreplay.authorizer import Request, authorize, rule_matches
from rbacreplay.model import RBAC_GROUP, Binding, PolicyRule
from rbacreplay.replay import (
    AuditEvent,
    ReplayResult,
    Version,
    binding_subjects_added,
    format_time,
)

GRANT_THEN_USE = "grant-then-use"
SELF_GRANT = "self-grant"
FORBIDDEN_BURST = "forbidden-burst"
KUBE_SYSTEM_EXEC = "kube-system-exec"
GRANT_CHAIN = "grant-chain"

UNIVERSAL_GROUPS = frozenset({"system:authenticated", "system:unauthenticated"})

# class -> (verb, api group, resource, subresource) probes used to ask "does this rule grant it?"
PROBES: dict[str, tuple[tuple[str, str, str, str], ...]] = {
    "secrets-read": (
        ("get", "", "secrets", ""),
        ("list", "", "secrets", ""),
        ("watch", "", "secrets", ""),
    ),
    "pods/exec": (("create", "", "pods", "exec"), ("get", "", "pods", "exec")),
    "bindings-create": (
        ("create", RBAC_GROUP, "rolebindings", ""),
        ("create", RBAC_GROUP, "clusterrolebindings", ""),
    ),
    "escalate": (
        ("escalate", RBAC_GROUP, "roles", ""),
        ("escalate", RBAC_GROUP, "clusterroles", ""),
    ),
    "bind": (("bind", RBAC_GROUP, "roles", ""), ("bind", RBAC_GROUP, "clusterroles", "")),
    "impersonate": (
        ("impersonate", "", "users", ""),
        ("impersonate", "", "groups", ""),
        ("impersonate", "", "serviceaccounts", ""),
    ),
    "nodes/proxy": (("get", "", "nodes", "proxy"), ("create", "", "nodes", "proxy")),
}


@dataclass(frozen=True)
class Thresholds:
    use_window: timedelta = timedelta(minutes=15)
    burst_pairs: int = 10
    burst_window: timedelta = timedelta(minutes=5)
    chain_window: timedelta = timedelta(hours=1)


@dataclass(frozen=True)
class Alert:
    time: datetime
    type: str
    subject: str
    summary: str
    audit_id: str

    @property
    def sort_key(self) -> tuple[datetime, str, str, str]:
        return (self.time, self.type, self.subject, self.audit_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "time": format_time(self.time),
            "type": self.type,
            "subject": self.subject,
            "summary": self.summary,
            "auditID": self.audit_id,
        }


def classify(req: Request) -> str | None:
    """The sensitive permission class a request exercises, if any."""
    if not req.is_resource:
        return None
    if req.verb in ("impersonate", "escalate", "bind"):
        return req.verb
    if req.resource == "secrets" and not req.subresource and req.api_group == "":
        return "secrets-read" if req.verb in ("get", "list", "watch") else None
    if req.resource == "pods" and req.subresource == "exec" and req.api_group == "":
        return "pods/exec"
    if req.resource == "nodes" and req.subresource == "proxy" and req.api_group == "":
        return "nodes/proxy"
    if (
        req.verb == "create"
        and req.api_group == RBAC_GROUP
        and req.resource in ("rolebindings", "clusterrolebindings")
    ):
        return "bindings-create"
    return None


def rule_classes(rule: PolicyRule) -> frozenset[str]:
    """Sensitive classes a single rule grants."""
    found = set()
    name = rule.resource_names[0] if rule.resource_names else ""
    for cls, probes in PROBES.items():
        for verb, group, resource, sub in probes:
            probe = Request("", (), verb, group, resource, sub, "", name)
            if rule_matches(rule, probe):
                found.add(cls)
                break
    return frozenset(found)


def _is_system(user: str) -> bool:
    if not user.startswith("system:"):
        return False
    parts = user.split(":")
    if user.startswith("system:serviceaccount:"):
        return len(parts) == 4 and parts[2] == "kube-system"
    return True


def _creator_keys(event: AuditEvent) -> set[tuple[str, str]]:
    keys = {("User", event.user)}
    keys |= {("Group", g) for g in event.groups if g not in UNIVERSAL_GROUPS}
    return keys


def _binding_writes(result: ReplayResult) -> list[tuple[int, Version, Binding, tuple[Any, ...]]]:
    """Every applied write that put a binding: (version index, version, binding, added subjects)."""
    out = []
    versions = result.timeline.versions
    for i in range(1, len(versions)):
        version = versions[i]
        for change in version.changes:
            if change.op != "put" or change.kind not in ("RoleBinding", "ClusterRoleBinding"):
                continue
            new = version.state.get(change.kind, change.namespace, change.name)
            old = versions[i - 1].state.get(change.kind, change.namespace, change.name)
            if isinstance(new, Binding):
                out.append((i, version, new, binding_subjects_added(old, new)))
    return out


def _grant_then_use(result: ReplayResult, cfg: Thresholds) -> list[Alert]:
    alerts: list[Alert] = []
    seen: set[tuple[str, str, int]] = set()
    versions = result.timeline.versions
    for outcome in result.outcomes:
        if not outcome.allowed or outcome.logged is False:
            continue
        cls = classify(outcome.request)
        if cls is None:
            continue
        t = outcome.event.time
        top = outcome.version
        lo = top
        while lo >= 1 and versions[lo].time >= t - cfg.use_window:
            lo -= 1
        if lo == top:
            continue
        flags = [authorize(versions[i].state, outcome.request) for i in range(lo, top + 1)]
        first = len(flags) - 1
        while first > 0 and flags[first - 1]:
            first -= 1
        if first == 0:
            continue  # it was already possible before the window opened
        grant_index = lo + first
        key = (outcome.event.user, cls, grant_index)
        if key in seen:
            continue
        seen.add(key)
        grant = versions[grant_index]
        cause = grant.cause
        assert cause is not None
        what = ", ".join(f"{c.kind}/{c.name}" for c in grant.changes)
        seconds = int((t - grant.time).total_seconds())
        alerts.append(
            Alert(
                t,
                GRANT_THEN_USE,
                outcome.event.user,
                f"first use of {cls} {seconds}s after {cause.verb} {what} by {cause.user}",
                outcome.event.audit_id,
            )
        )
    return alerts


def _self_grants(result: ReplayResult) -> list[Alert]:
    alerts = []
    for _, version, binding, added in _binding_writes(result):
        cause = version.cause
        assert cause is not None
        keys = _creator_keys(cause)
        hit = [s for s in added if s.key in keys]
        if hit:
            alerts.append(
                Alert(
                    cause.time,
                    SELF_GRANT,
                    cause.user,
                    f"{cause.verb} {binding.describe()} binds {hit[0].describe()} to "
                    f"{binding.role_ref.kind}/{binding.role_ref.name}",
                    cause.audit_id,
                )
            )
    return alerts


def _forbidden_bursts(result: ReplayResult, cfg: Thresholds) -> list[Alert]:
    alerts = []
    windows: dict[str, deque[tuple[datetime, tuple[str, str]]]] = {}
    counts: dict[str, dict[tuple[str, str], int]] = {}
    quiet_until: dict[str, datetime] = {}
    for outcome in result.outcomes:
        if outcome.allowed:
            continue
        event = outcome.event
        pair = (event.verb, outcome.request.combined_resource or event.path)
        window = windows.setdefault(event.user, deque())
        count = counts.setdefault(event.user, {})
        window.append((event.time, pair))
        count[pair] = count.get(pair, 0) + 1
        while window and event.time - window[0][0] > cfg.burst_window:
            _, old = window.popleft()
            count[old] -= 1
            if not count[old]:
                del count[old]
        if len(count) >= cfg.burst_pairs and event.time >= quiet_until.get(event.user, event.time):
            quiet_until[event.user] = event.time + cfg.burst_window
            alerts.append(
                Alert(
                    event.time,
                    FORBIDDEN_BURST,
                    event.user,
                    f"{len(count)} distinct forbidden (verb, resource) pairs within "
                    f"{int(cfg.burst_window.total_seconds() // 60)} minutes",
                    event.audit_id,
                )
            )
    return alerts


def _kube_system_exec(result: ReplayResult) -> list[Alert]:
    alerts = []
    for outcome in result.outcomes:
        req, event = outcome.request, outcome.event
        if not (outcome.allowed and event.code is not None and event.code < 400):
            continue
        if req.resource != "pods" or req.subresource != "exec" or req.namespace != "kube-system":
            continue
        if _is_system(event.user):
            continue
        alerts.append(
            Alert(
                event.time,
                KUBE_SYSTEM_EXEC,
                event.user,
                f"exec into pod {req.name or '(unnamed)'} in kube-system",
                event.audit_id,
            )
        )
    return alerts


def _grant_chains(result: ReplayResult, cfg: Thresholds) -> list[Alert]:
    alerts = []
    earlier: list[tuple[datetime, set[tuple[str, str]], Version, Binding]] = []
    for _, version, binding, added in _binding_writes(result):
        cause = version.cause
        assert cause is not None
        keys = _creator_keys(cause)
        added_keys = {s.key for s in added}
        others = [s for s in added if s.key not in keys]
        recent = [e for e in earlier if cause.time - e[0] <= cfg.chain_window and e[1] & keys]
        if recent and others:
            ref = binding.role_ref
            classes: set[str] = set()
            for src in version.state.effective_rules(ref.kind, binding.namespace, ref.name):
                classes |= rule_classes(src.rule)
            if classes:
                prior = recent[-1]
                alerts.append(
                    Alert(
                        cause.time,
                        GRANT_CHAIN,
                        cause.user,
                        f"granted {', '.join(sorted(classes))} to {others[0].describe()} via "
                        f"{binding.describe()}; itself granted by {prior[2].cause.user} "  # type: ignore[union-attr]
                        f"{int((cause.time - prior[0]).total_seconds())}s earlier",
                        cause.audit_id,
                    )
                )
        earlier.append((cause.time, added_keys, version, binding))
    return alerts


def detect(result: ReplayResult, thresholds: Thresholds | None = None) -> list[Alert]:
    cfg = thresholds or Thresholds()
    alerts = [
        *_grant_then_use(result, cfg),
        *_self_grants(result),
        *_forbidden_bursts(result, cfg),
        *_kube_system_exec(result),
        *_grant_chains(result, cfg),
    ]
    return sorted(alerts, key=lambda a: a.sort_key)
