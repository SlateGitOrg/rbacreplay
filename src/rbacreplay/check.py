"""Consistency check: the replayed decision must equal the API server's logged decision."""

from __future__ import annotations

from dataclasses import dataclass

from rbacreplay.replay import Outcome, ReplayResult


@dataclass(frozen=True)
class Mismatch:
    outcome: Outcome
    bindings: tuple[str, ...]  # bindings the replay saw naming the requester, in scope


@dataclass(frozen=True)
class CheckSummary:
    events: int
    compared: int
    agreed: int
    unlogged: int
    mismatches: tuple[Mismatch, ...]
    rbac_writes_applied: int
    rbac_writes_failed: int
    rbac_writes_unapplied: int

    @property
    def ok(self) -> bool:
        return not self.mismatches and self.rbac_writes_unapplied == 0


def describe_bindings(result: ReplayResult, outcome: Outcome) -> tuple[str, ...]:
    state = result.timeline.versions[outcome.version].state
    lines = []
    for binding in state.bindings_for(outcome.request):
        ref = binding.role_ref
        lines.append(f"{binding.describe()} -> {ref.kind}/{ref.name}")
    return tuple(sorted(lines))


def check(result: ReplayResult) -> CheckSummary:
    compared = 0
    mismatches: list[Mismatch] = []
    for outcome in result.outcomes:
        if outcome.logged is None:
            continue
        compared += 1
        if outcome.allowed != outcome.logged:
            mismatches.append(Mismatch(outcome, describe_bindings(result, outcome)))
    return CheckSummary(
        events=len(result.outcomes),
        compared=compared,
        agreed=compared - len(mismatches),
        unlogged=len(result.outcomes) - compared,
        mismatches=tuple(mismatches),
        rbac_writes_applied=result.applied_writes,
        rbac_writes_failed=result.failed_writes,
        rbac_writes_unapplied=len(result.unapplied),
    )
