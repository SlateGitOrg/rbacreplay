"""Plain-text rendering for the CLI. No colour, so output is identical in a terminal and in CI."""

from __future__ import annotations

from rbacreplay.check import CheckSummary
from rbacreplay.detect import Alert
from rbacreplay.replay import format_time


def alert_table(alerts: list[Alert]) -> str:
    if not alerts:
        return "no alerts"
    rows = [(a.time.strftime("%Y-%m-%d %H:%M:%S"), a.type, a.subject) for a in alerts]
    headers = ("TIME (UTC)", "TYPE", "SUBJECT")
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    lines = ["  ".join(h.ljust(w) for h, w in zip(headers, widths, strict=True)).rstrip()]
    for row, alert in zip(rows, alerts, strict=True):
        lines.append("  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)).rstrip())
        lines.append(f"    {alert.summary}")
    return "\n".join(lines)


def check_report(summary: CheckSummary, show: int = 10) -> str:
    lines = [
        f"events replayed:     {summary.events}",
        f"decisions compared:  {summary.compared}",
        f"decisions agreed:    {summary.agreed}",
        f"mismatches:          {len(summary.mismatches)}",
        f"RBAC writes:         {summary.rbac_writes_applied} applied, "
        f"{summary.rbac_writes_failed} failed (state unchanged), "
        f"{summary.rbac_writes_unapplied} not applicable",
    ]
    if summary.unlogged:
        lines.append(f"no logged decision:  {summary.unlogged}")
    for m in summary.mismatches[:show]:
        o = m.outcome
        lines.append("")
        lines.append(
            f"MISMATCH {o.event.audit_id} at {format_time(o.event.time)}: {o.request.describe()}"
        )
        lines.append(
            f"  API server: {'allow' if o.logged else 'forbid'}, "
            f"replay: {'allow' if o.allowed else 'forbid'}"
        )
        if m.bindings:
            lines.append("  bindings the replay saw for this requester in scope:")
            lines += [f"    {b}" for b in m.bindings]
        else:
            lines.append("  the replay saw no binding naming this requester in scope")
    if len(summary.mismatches) > show:
        lines.append(f"... and {len(summary.mismatches) - show} more")
    return "\n".join(lines)
