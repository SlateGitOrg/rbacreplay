"""Replay audit events over an initial RBAC snapshot, keeping a time-indexed state.

Events are processed in receipt-time order (``requestReceivedTimestamp``, falling back to
``stageTimestamp``), because the API server authorizes a request when it receives it. Each request
is authorized against the state in force just before it, then, if it is a successful write to an
RBAC object, applied to produce the next version (RBAC writes are quick, so receipt time stands in
for the instant the write takes effect). ``ReplayResult.can`` answers for any instant.
"""

from __future__ import annotations

import json
from bisect import bisect_right
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from rbacreplay.authorizer import (
    DEFAULT_API_GROUPS,
    RBACState,
    Request,
    authorize,
)
from rbacreplay.model import (
    KIND_BY_RESOURCE,
    RBAC_GROUP,
    Binding,
    ModelError,
    RBACObject,
    merge_patch,
    object_from_audit,
    parse_snapshot,
)

DECISION_ANNOTATION = "authorization.k8s.io/decision"
WRITE_VERBS = frozenset({"create", "update", "patch", "delete", "deletecollection"})
_EPOCH = datetime.min.replace(tzinfo=UTC)


def parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def format_time(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


@dataclass(frozen=True)
class AuditEvent:
    index: int
    audit_id: str
    time: datetime
    user: str
    groups: tuple[str, ...]
    verb: str
    api_group: str
    resource: str
    subresource: str
    namespace: str
    name: str
    path: str
    code: int | None
    decision: str | None
    request_object: dict[str, Any] | None
    selector: bool = False  # the request URI carried a label or field selector

    def request(self) -> Request:
        return Request(
            user=self.user,
            groups=self.groups,
            verb=self.verb,
            api_group=self.api_group,
            resource=self.resource,
            subresource=self.subresource,
            namespace=self.namespace,
            name=self.name,
            path=self.path,
        )

    @property
    def logged_allowed(self) -> bool | None:
        if self.decision is None:
            return None
        return self.decision == "allow"

    @property
    def succeeded(self) -> bool:
        return self.code is not None and 200 <= self.code < 300

    @property
    def is_rbac_write(self) -> bool:
        return (
            self.api_group == RBAC_GROUP
            and self.resource in KIND_BY_RESOURCE
            and not self.subresource
            and self.verb in WRITE_VERBS
        )


def parse_event(raw: dict[str, Any], index: int) -> AuditEvent | None:
    """Turn one audit.k8s.io/v1 Event into an ``AuditEvent``; ``None`` if it is not a completed
    request."""
    stage = raw.get("stage")
    if stage not in (None, "ResponseComplete"):
        return None
    user = raw.get("user") or {}
    ref = raw.get("objectRef") or {}
    # The API server authorizes a request when it receives it, so order and authorize by the
    # receipt time; a long exec/watch completes (stageTimestamp) long after it was decided.
    stamp = raw.get("requestReceivedTimestamp") or raw.get("stageTimestamp")
    if not stamp or not user.get("username") or not raw.get("verb"):
        raise ValueError(f"audit event {index} lacks a timestamp, user or verb")
    path = ""
    if not ref.get("resource"):
        path = str(raw.get("requestURI") or "").split("?", 1)[0]
    query = parse_qs(urlsplit(str(raw.get("requestURI") or "")).query)
    status = raw.get("responseStatus") or {}
    annotations = raw.get("annotations") or {}
    return AuditEvent(
        index=index,
        audit_id=str(raw.get("auditID") or f"event-{index}"),
        time=parse_time(stamp),
        user=user["username"],
        groups=tuple(user.get("groups") or ()),
        verb=raw["verb"],
        api_group=ref.get("apiGroup") or "",
        resource=ref.get("resource") or "",
        subresource=ref.get("subresource") or "",
        namespace=ref.get("namespace") or "",
        name=ref.get("name") or "",
        path=path,
        code=status.get("code"),
        decision=annotations.get(DECISION_ANNOTATION),
        request_object=raw.get("requestObject"),
        selector=bool(query.get("labelSelector") or query.get("fieldSelector")),
    )


def iter_events(lines: Iterable[str]) -> Iterator[AuditEvent]:
    index = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        event = parse_event(json.loads(line), index)
        index += 1
        if event is not None:
            yield event


def load_events(path: str | Path) -> list[AuditEvent]:
    with open(path, encoding="utf-8") as handle:
        return list(iter_events(handle))


def load_snapshot(path: str | Path) -> RBACState:
    return RBACState(parse_snapshot(Path(path).read_text(encoding="utf-8")))


@dataclass(frozen=True)
class Change:
    op: str  # put | delete
    kind: str
    namespace: str
    name: str


@dataclass(frozen=True)
class Version:
    """The RBAC state in force from ``time`` until the next version."""

    time: datetime
    state: RBACState
    cause: AuditEvent | None
    changes: tuple[Change, ...] = ()


@dataclass(frozen=True)
class Outcome:
    event: AuditEvent
    request: Request
    allowed: bool
    version: int  # index into Timeline.versions of the state used for the decision

    @property
    def logged(self) -> bool | None:
        return self.event.logged_allowed

    @property
    def agrees(self) -> bool:
        return self.logged is None or self.logged == self.allowed


class Timeline:
    def __init__(self, initial: RBACState) -> None:
        self.versions: list[Version] = [Version(_EPOCH, initial, None)]
        self._times: list[datetime] = [_EPOCH]

    def append(self, version: Version) -> int:
        self.versions.append(version)
        self._times.append(version.time)
        return len(self.versions) - 1

    def index_at(self, at: datetime) -> int:
        """Index of the last version whose time is <= ``at``."""
        return max(bisect_right(self._times, at) - 1, 0)

    def state_at(self, at: datetime) -> RBACState:
        return self.versions[self.index_at(at)].state

    def origin(self, kind: str, namespace: str, name: str, upto: int) -> Version | None:
        """The latest version at or before ``upto`` that put the object, or ``None`` if it came
        from the initial snapshot."""
        for i in range(upto, 0, -1):
            for ch in self.versions[i].changes:
                if ch.op == "put" and (ch.kind, ch.namespace, ch.name) == (kind, namespace, name):
                    return self.versions[i]
        return None


@dataclass
class ReplayResult:
    events: list[AuditEvent]
    outcomes: list[Outcome]
    timeline: Timeline
    known_groups: dict[str, tuple[str, ...]]
    applied_writes: int = 0
    failed_writes: int = 0
    unapplied: list[tuple[AuditEvent, str]] = field(default_factory=list)

    def request_for(
        self,
        user: str,
        verb: str,
        resource: str,
        *,
        groups: Iterable[str] = (),
        api_group: str | None = None,
        subresource: str = "",
        namespace: str = "",
        name: str = "",
        path: str = "",
    ) -> Request:
        """Build a request for ``user``; groups are those the audit log has seen for the user
        (plus the implicit ones for service accounts) and any given explicitly."""
        if "/" in resource and not subresource:
            resource, subresource = resource.split("/", 1)
        merged = set(self.known_groups.get(user, ())) | set(groups) | implicit_groups(user)
        if api_group is None:
            api_group = DEFAULT_API_GROUPS.get(resource, "")
        return Request(
            user=user,
            groups=tuple(sorted(merged)),
            verb=verb,
            api_group=api_group,
            resource=resource,
            subresource=subresource,
            namespace=namespace,
            name=name,
            path=path,
        )

    def can(self, request: Request, at: datetime) -> bool:
        return authorize(self.timeline.state_at(at), request)


def implicit_groups(user: str) -> set[str]:
    """Groups the API server adds to an authenticated user."""
    groups = {"system:authenticated"}
    if user.startswith("system:serviceaccount:"):
        parts = user.split(":")
        if len(parts) == 4:
            groups |= {"system:serviceaccounts", f"system:serviceaccounts:{parts[2]}"}
    return groups


def _apply(state: RBACState, event: AuditEvent) -> tuple[RBACState | None, tuple[Change, ...], str]:
    """Apply a successful RBAC write. Returns (new state or None if unchanged, changes, note)."""
    kind = KIND_BY_RESOURCE[event.resource]
    namespace = event.namespace if kind in ("Role", "RoleBinding") else ""
    if event.verb == "deletecollection":
        if event.selector:
            return None, (), "deletecollection with a selector (the matched objects are not logged)"
        new, names = state.with_delete_collection(kind, namespace)
        if new is None:
            return None, (), ""
        return new, tuple(Change("delete", kind, namespace, n) for n in names), ""
    if event.verb == "delete":
        new = state.with_delete(kind, namespace, event.name)
        if new is None:
            return None, (), "delete of an object the replay does not have"
        return new, (Change("delete", kind, namespace, event.name),), ""
    if not event.request_object:
        return None, (), f"{event.verb} without requestObject (audit level too low)"
    try:
        if event.verb == "patch":
            existing = state.get(kind, namespace, event.name)
            if existing is None:
                return None, (), "patch of an object the replay does not have"
            merged = merge_patch(existing.to_dict(), event.request_object)
            obj: RBACObject = object_from_audit(
                event.resource, merged, namespace=namespace, name=event.name
            )
        else:
            obj = object_from_audit(
                event.resource, event.request_object, namespace=namespace, name=event.name
            )
    except ModelError as exc:
        return None, (), f"unparseable requestObject: {exc}"
    return state.with_put(obj), (Change("put", obj.kind, obj.namespace, obj.name),), ""


def replay(initial: RBACState, events: Iterable[AuditEvent]) -> ReplayResult:
    ordered = sorted(events, key=lambda e: (e.time, e.index))
    timeline = Timeline(initial)
    known: dict[str, set[str]] = {}
    result = ReplayResult(ordered, [], timeline, {})
    current = 0
    for event in ordered:
        known.setdefault(event.user, set()).update(event.groups)
        request = event.request()
        allowed = authorize(timeline.versions[current].state, request)
        result.outcomes.append(Outcome(event, request, allowed, current))
        if not event.is_rbac_write:
            continue
        if not event.succeeded:
            result.failed_writes += 1
            continue
        new_state, changes, note = _apply(timeline.versions[current].state, event)
        if note:
            result.unapplied.append((event, note))
        if new_state is None:
            continue
        current = timeline.append(Version(event.time, new_state, event, changes))
        result.applied_writes += 1
    result.known_groups = {u: tuple(sorted(g)) for u, g in known.items()}
    return result


def binding_subjects_added(old: RBACObject | None, new: Binding) -> tuple[Any, ...]:
    """Subjects a write added to a binding (all of them for a create)."""
    before = set(old.subjects) if isinstance(old, Binding) else set()
    return tuple(s for s in new.subjects if s not in before)
