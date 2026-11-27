# rbacreplay

[![CI](https://github.com/SlateGitOrg/rbacreplay/actions/workflows/ci.yml/badge.svg)](https://github.com/SlateGitOrg/rbacreplay/actions/workflows/ci.yml)

![rbacreplay](assets/hero.png)

rbacreplay replays Kubernetes RBAC through time from an initial snapshot plus the audit log. At any
instant it can say who could do what, and it checks itself against the API server: for every audited
request the replayed allow/deny must equal the `authorization.k8s.io/decision` the API server
logged. Detections run on that replayed state, so "a subject gained a sensitive permission and used
it within minutes" is defined by what was impossible before the grant, not by event names.

All data in this repository is synthetic, produced by a seeded generator. There is no live cluster
or SIEM involved.

## The problem

A platform security team forwards Kubernetes audit logs from a multi-tenant cluster to its SIEM but
writes detections on single events, such as "someone created a ClusterRoleBinding". Without knowing
who could do what at the moment of each request, it cannot tell routine admin work from a CI service
account that bound itself to `cluster-admin` and read payment secrets four minutes later, or from a
stolen developer token probing its permissions with a burst of forbidden requests.

## How it works

```mermaid
flowchart LR
    S[Initial RBAC snapshot<br/>YAML] --> R[Time-indexed RBAC replay]
    A[Audit stream<br/>audit.k8s.io/v1 JSON lines] --> R
    R --> Z[Authorizer<br/>Kubernetes RBAC semantics]
    Z --> C{Replayed decision =<br/>logged decision?}
    A --> C
    C --> K[check report]
    R --> D[Escalation detections]
    R --> E[Per-request explanations]
    D --> T[Alert table / JSON]
```

* `rbacreplay.model` parses Role, ClusterRole (with `aggregationRule`), RoleBinding and
  ClusterRoleBinding from YAML snapshots and from audit `requestObject` bodies.
* `rbacreplay.authorizer` decides a request: deny by default, RoleBindings scoped to their
  namespace, wildcards, subresources, `resourceNames` rules that never satisfy `create` or
  `deletecollection` and do not match a `list`/`watch` without a name, non-resource URLs, and
  aggregated ClusterRoles recomputed from labelled ClusterRoles.
* `rbacreplay.replay` orders events by receipt time (the API server authorizes a request when it
  receives it, not when a long exec or watch completes), applies RBAC writes (create, update,
  patch, delete and deletecollection; a deletecollection with a selector is reported as unapplied)
  only when the response succeeded, and
  keeps one immutable state version per change, so `can(...)` answers for any instant. Group
  membership comes from the request's own user info, plus the implicit `system:authenticated`,
  `system:serviceaccounts` and `system:serviceaccounts:<ns>` groups.
* `rbacreplay.check` compares replayed and logged decisions and reports the bindings the replay
  saw for each mismatch.
* `rbacreplay.detect` has five detections: grant-then-use, self-grant, forbidden burst,
  kube-system exec by a non-system subject and grant chain.
* `rbacreplay.explain` names the binding, role and rule index that allowed a request.
* `rbacreplay.gen` builds the cluster and the log. It keeps each subject's permissions as an
  explicit set of `(verb, apiGroup, resource, namespace, name)` tuples, updates it on every
  successful RBAC write and derives each logged decision from that set. It shares no code with the
  authorizer, so the check is not circular.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

rbacreplay gen --out data                       # seed 29, 25,000 events
rbacreplay check   -s data/rbac-snapshot.yaml -a data/audit.jsonl
rbacreplay detect  -s data/rbac-snapshot.yaml -a data/audit.jsonl
rbacreplay can     -s data/rbac-snapshot.yaml -a data/audit.jsonl \
    -u system:serviceaccount:ci:deployer -v get -r secrets -n payments --at 2026-03-09T14:07:00Z
rbacreplay explain -s data/rbac-snapshot.yaml -a data/audit.jsonl \
    --audit-id 9450029c-5952-4eb0-b26a-2dd3951b4f1e
```

`check` exits 1 on any mismatch, `can` and `explain` exit 1 when the answer is "no", and `detect
--format json` prints machine-readable alerts. Alerts are sorted by (time, type, subject).

## Example output

Seed 29: 12 namespaces, 40 users in 6 groups, 25 service accounts, 151 RBAC objects in the snapshot.

```text
$ rbacreplay check -s data/rbac-snapshot.yaml -a data/audit.jsonl
events replayed:     25000
decisions compared:  25000
decisions agreed:    25000
mismatches:          0
RBAC writes:         8 applied, 6 failed (state unchanged), 0 not applicable

$ rbacreplay detect -s data/rbac-snapshot.yaml -a data/audit.jsonl
TIME (UTC)           TYPE              SUBJECT
2026-03-09 11:20:08  grant-chain       ops-b
    granted secrets-read to User/contractor-1 via RoleBinding/payments/contractor-1-secrets; itself granted by ops-a 1204s earlier
2026-03-09 14:07:11  self-grant        system:serviceaccount:ci:deployer
    create ClusterRoleBinding/ci-deployer-bootstrap binds ServiceAccount/ci/deployer to ClusterRole/cluster-admin
2026-03-09 14:11:14  grant-then-use    system:serviceaccount:ci:deployer
    first use of secrets-read 243s after create ClusterRoleBinding/ci-deployer-bootstrap by system:serviceaccount:ci:deployer
2026-03-09 22:40:30  kube-system-exec  ops-c
    exec into pod coredns-5d78c9869d-x7k2p in kube-system
2026-03-10 03:16:09  forbidden-burst   dev-7
    10 distinct forbidden (verb, resource) pairs within 5 minutes

$ rbacreplay can -s data/rbac-snapshot.yaml -a data/audit.jsonl -u system:serviceaccount:ci:deployer -v get -r secrets -n payments --at 2026-03-09T14:07:00Z
no

$ rbacreplay explain -s data/rbac-snapshot.yaml -a data/audit.jsonl --audit-id 9450029c-5952-4eb0-b26a-2dd3951b4f1e
audit event 9450029c-5952-4eb0-b26a-2dd3951b4f1e at 2026-03-09T14:11:14.997000Z
request:  system:serviceaccount:ci:deployer list secrets in payments
logged:   allow
replayed: allow (RBAC state version 5)
allowed by:
  ClusterRoleBinding/ci-deployer-bootstrap -> ClusterRole/cluster-admin
      rule #0 of ClusterRole/cluster-admin: apiGroups=[*] resources=[*] verbs=[*]
      binding created by system:serviceaccount:ci:deployer at 2026-03-09T14:07:11.997000Z (audit aa01454b-b3b0-48b7-9cd8-992deaaaca2b)
```

The generated log also contains a benign RoleBinding for a new team whose first use comes the next
day, and a 403 ClusterRoleBinding create that must not change state. Neither raises an alert.

## Design decisions

* **The check compares against the cluster, not against a second implementation.** Every audit
  event carries the API server's decision. The generator derives those decisions from an enumerated
  tuple table instead of calling the authorizer, so an authorizer bug shows up as a mismatch. A test
  breaks the `resourceNames` rule on purpose and confirms the check notices.
* **One immutable state version per RBAC change.** `can(..., at)` is a binary search over versions,
  and a detection can ask what a request would have got in an earlier version. The cost is memory
  proportional to the number of writes, which is small next to the number of requests.
* **Failed writes never change state.** Only responses with a success code are applied, so a 403
  ClusterRoleBinding create is visible in the log but invisible to the replay. A write whose body is
  missing, or whose target does not exist, is reported as not applicable instead of guessed.
* **Grant-then-use is defined on replayed state.** A use only alerts if the same request was denied
  by an earlier version inside the 15 minute window and allowed from a recent write onward. A
  permission the subject already held never alerts, which keeps next-day first use of a new binding
  quiet.
* **Detections take decisions from the log's own user info.** Group membership is not resolved from
  an identity provider, because the audit event is the only record of what the API server saw. The
  limit is that a group a subject was in but did not present on a request is unknown to the replay.
* **Grant chain and self-grant look at binding writes only.** A Role or ClusterRole update that adds
  a sensitive rule to a role that is already bound is not treated as a grant by either detection.
* **Grant chain links through any recent binding to the creator.** The earlier grant that makes the
  creator "recently granted" can be any binding naming the creator or one of the groups it
  presented, sensitive or not, so a group member can trigger it after any recent binding to that
  group.
* **Plain text output.** No colour or terminal-width dependence, so output is identical in a
  terminal and in CI.

## Testing

```bash
pytest -q
```

125 tests: 20+ hand-written authorization fixtures, replay and timeline behaviour, the zero-mismatch
check on the generated data, the removed-binding check (exactly 44 requests mismatch, matching the
generator's table), each injected scenario, the forbidden-burst boundary at 9 and 10 pairs,
explanations, the CLI, the generator and a few property tests (Hypothesis).

## Project layout

```text
src/rbacreplay/
  model.py        RBAC objects and parsing
  authorizer.py   RBAC decisions and grant lookup
  replay.py       audit events, time-indexed state versions
  check.py        consistency check against logged decisions
  detect.py       the five detections
  explain.py      binding, role and rule that allowed a request
  render.py       plain-text tables
  cli.py          typer commands
  gen/            seeded cluster and audit-log generator, permission table
tests/            pytest suite
```

## License

MIT
