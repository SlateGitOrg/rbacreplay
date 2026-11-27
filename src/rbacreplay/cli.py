"""Command line interface."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer

from rbacreplay import __version__
from rbacreplay.authorizer import Request
from rbacreplay.check import check as run_check
from rbacreplay.detect import detect as run_detect
from rbacreplay.explain import explain_event, explain_request
from rbacreplay.gen import DEFAULT_EVENTS, DEFAULT_SEED, generate
from rbacreplay.model import ModelError
from rbacreplay.render import alert_table, check_report
from rbacreplay.replay import ReplayResult, load_events, load_snapshot, parse_time, replay

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Replay Kubernetes RBAC through audit logs: consistency check, detections, explanations.",
)

Snapshot = Annotated[
    Path,
    typer.Option("--snapshot", "-s", exists=True, dir_okay=False, help="RBAC snapshot (YAML)."),
]
Audit = Annotated[
    Path, typer.Option("--audit", "-a", exists=True, dir_okay=False, help="Audit log (JSON lines).")
]


def _load(snapshot: Path, audit: Path) -> ReplayResult:
    try:
        return replay(load_snapshot(snapshot), load_events(audit))
    except (ModelError, ValueError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc


def _version(value: bool) -> None:
    if value:
        typer.echo(f"rbacreplay {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True)] = False,
) -> None:
    """rbacreplay."""


@app.command("gen")
def gen_cmd(
    out: Annotated[Path, typer.Option("--out", "-o", help="Output directory.")] = Path("data"),
    seed: Annotated[int, typer.Option(help="Generator seed.")] = DEFAULT_SEED,
    events: Annotated[int, typer.Option(min=60, help="Number of audit events.")] = DEFAULT_EVENTS,
) -> None:
    """Write a synthetic cluster snapshot and audit log."""
    dataset = generate(seed, events)
    snap, audit = dataset.write(out)
    typer.echo(f"snapshot: {snap} ({len(dataset.snapshot)} objects)")
    typer.echo(f"audit:    {audit} ({len(dataset.events)} events, seed {seed})")


@app.command("check")
def check_cmd(
    snapshot: Snapshot,
    audit: Audit,
    show: Annotated[int, typer.Option(help="Mismatches to print.")] = 10,
) -> None:
    """Compare every replayed decision with the API server's logged decision."""
    summary = run_check(_load(snapshot, audit))
    typer.echo(check_report(summary, show))
    if not summary.ok:
        raise typer.Exit(1)


@app.command("detect")
def detect_cmd(
    snapshot: Snapshot,
    audit: Audit,
    fmt: Annotated[str, typer.Option("--format", help="table or json.")] = "table",
) -> None:
    """Run the five escalation detections over the replayed state."""
    if fmt not in ("table", "json"):
        raise typer.BadParameter("format must be table or json", param_hint="--format")
    alerts = run_detect(_load(snapshot, audit))
    if fmt == "json":
        typer.echo(json.dumps([a.to_dict() for a in alerts], indent=2, sort_keys=True))
    else:
        typer.echo(alert_table(alerts))


def _query(
    result: ReplayResult,
    user: str,
    group: list[str],
    verb: str,
    resource: str,
    api_group: str | None,
    namespace: str,
    name: str,
    path: str,
) -> Request:
    return result.request_for(
        user,
        verb,
        resource,
        groups=group,
        api_group=api_group,
        namespace=namespace,
        name=name,
        path=path,
    )


def _at(result: ReplayResult, at: str | None) -> datetime:
    if at:
        try:
            return parse_time(at)
        except ValueError as exc:
            raise typer.BadParameter(f"not an ISO timestamp: {at}", param_hint="--at") from exc
    return result.events[-1].time if result.events else parse_time("1970-01-01T00:00:00Z")


User = Annotated[
    str, typer.Option("--user", "-u", help="User name, e.g. system:serviceaccount:ci:deployer.")
]
Groups = Annotated[
    list[str] | None, typer.Option("--group", "-g", help="Extra group (repeatable).")
]
Verb = Annotated[str, typer.Option("--verb", "-v")]
Resource = Annotated[
    str, typer.Option("--resource", "-r", help="resource or resource/subresource; empty for a URL.")
]
ApiGroup = Annotated[str | None, typer.Option(help="API group; inferred for well-known resources.")]
Ns = Annotated[str, typer.Option("--namespace", "-n")]
Name = Annotated[str, typer.Option("--name")]
Path_ = Annotated[str, typer.Option("--path", help="Non-resource URL, with an empty --resource.")]
At = Annotated[str | None, typer.Option("--at", help="ISO timestamp; default: end of the log.")]


@app.command("can")
def can_cmd(
    snapshot: Snapshot,
    audit: Audit,
    user: User,
    verb: Verb,
    resource: Resource = "",
    group: Groups = None,
    api_group: ApiGroup = None,
    namespace: Ns = "",
    name: Name = "",
    path: Path_ = "",
    at: At = None,
) -> None:
    """Answer whether a subject could do something at an instant (exit 1 if not)."""
    result = _load(snapshot, audit)
    when = _at(result, at)
    request = _query(result, user, group or [], verb, resource, api_group, namespace, name, path)
    allowed = result.can(request, when)
    typer.echo("yes" if allowed else "no")
    if not allowed:
        raise typer.Exit(1)


@app.command("explain")
def explain_cmd(
    snapshot: Snapshot,
    audit: Audit,
    audit_id: Annotated[
        str | None, typer.Option("--audit-id", help="Explain this logged request.")
    ] = None,
    user: Annotated[str | None, typer.Option("--user", "-u")] = None,
    verb: Annotated[str, typer.Option("--verb", "-v")] = "",
    resource: Resource = "",
    group: Groups = None,
    api_group: ApiGroup = None,
    namespace: Ns = "",
    name: Name = "",
    path: Path_ = "",
    at: At = None,
) -> None:
    """Show the binding, role and rule index that allowed a request at that time."""
    result = _load(snapshot, audit)
    if audit_id:
        try:
            explanation = explain_event(result, audit_id)
        except KeyError as exc:
            typer.echo(f"error: {exc.args[0]}", err=True)
            raise typer.Exit(2) from exc
    else:
        if not user or not verb:
            raise typer.BadParameter("give --audit-id, or --user and --verb")
        request = _query(
            result, user, group or [], verb, resource, api_group, namespace, name, path
        )
        explanation = explain_request(result, request, _at(result, at))
    typer.echo("\n".join(explanation.lines()))
    if not explanation.allowed:
        raise typer.Exit(1)
