"""Explain why a request was allowed at a given time: binding, role and rule index."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from rbacreplay.authorizer import Grant, Request, grants
from rbacreplay.replay import AuditEvent, ReplayResult, Version, format_time


@dataclass(frozen=True)
class GrantExplanation:
    grant: Grant
    origin: Version | None  # None: present in the initial snapshot

    def lines(self) -> list[str]:
        g = self.grant
        src = g.source
        role = f"{g.role_kind}/{g.role_name}"
        if g.role_kind == "Role":
            role = f"Role/{g.role_namespace}/{g.role_name}"
        out = [f"{g.binding.describe()} -> {role}"]
        holder = f"{src.source_kind}/{src.source_name}"
        if src.source_kind == "Role":
            holder = f"Role/{src.source_namespace}/{src.source_name}"
        agg = f" (aggregated into {role})" if g.via_aggregation else ""
        out.append(f"    rule #{src.index} of {holder}{agg}: {src.rule.describe()}")
        if self.origin is None or self.origin.cause is None:
            out.append("    binding present in the initial snapshot")
        else:
            c = self.origin.cause
            past = {"create": "created", "update": "updated", "patch": "patched"}[c.verb]
            out.append(
                f"    binding {past} by {c.user} at {format_time(c.time)} (audit {c.audit_id})"
            )
        return out


@dataclass(frozen=True)
class Explanation:
    request: Request
    at: datetime
    allowed: bool
    version: int
    grants: tuple[GrantExplanation, ...]
    event: AuditEvent | None = None

    def lines(self) -> list[str]:
        out = []
        if self.event is not None:
            logged = self.event.decision or "none"
            out.append(f"audit event {self.event.audit_id} at {format_time(self.at)}")
            out.append(f"request:  {self.request.describe()}")
            out.append(f"logged:   {logged}")
        else:
            out.append(f"request:  {self.request.describe()}")
            out.append(f"at:       {format_time(self.at)}")
        out.append(
            f"replayed: {'allow' if self.allowed else 'forbid'} (RBAC state version {self.version})"
        )
        if not self.grants:
            out.append("no binding grants this request (deny by default)")
        else:
            out.append("allowed by:")
            for g in self.grants:
                out += [f"  {line}" for line in g.lines()]
        return out


def _build(result: ReplayResult, request: Request, version: int) -> tuple[GrantExplanation, ...]:
    state = result.timeline.versions[version].state
    out = []
    for grant in grants(state, request):
        b = grant.binding
        origin = result.timeline.origin(b.kind, b.namespace, b.name, version)
        out.append(GrantExplanation(grant, origin))
    return tuple(out)


def explain_event(result: ReplayResult, audit_id: str) -> Explanation:
    for outcome in result.outcomes:
        if outcome.event.audit_id == audit_id:
            return Explanation(
                outcome.request,
                outcome.event.time,
                outcome.allowed,
                outcome.version,
                _build(result, outcome.request, outcome.version),
                outcome.event,
            )
    raise KeyError(f"no audit event with id {audit_id!r}")


def explain_request(result: ReplayResult, request: Request, at: datetime) -> Explanation:
    version = result.timeline.index_at(at)
    built = _build(result, request, version)
    return Explanation(request, at, bool(built), version, built)
