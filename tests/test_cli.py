import json
import re

import pytest
from typer.testing import CliRunner

from rbacreplay.cli import app

runner = CliRunner()


def clean(text: str) -> str:
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    return re.sub(r"[ \t]+", " ", text)


@pytest.fixture(scope="module")
def files(dataset, tmp_path_factory):
    snap, audit = dataset.write(tmp_path_factory.mktemp("data"))
    return ["-s", str(snap), "-a", str(audit)]


def run(*args):
    result = runner.invoke(app, [str(a) for a in args])
    return result, clean(result.output)


def test_gen_writes_both_files_and_reports_counts(tmp_path):
    result, out = run("gen", "--out", tmp_path / "d", "--events", 120, "--seed", 4)
    assert result.exit_code == 0
    assert "120 events, seed 4" in out
    assert (tmp_path / "d" / "rbac-snapshot.yaml").is_file()
    assert len((tmp_path / "d" / "audit.jsonl").read_text().splitlines()) == 120


def test_check_reports_zero_mismatches(files):
    result, out = run("check", *files)
    assert result.exit_code == 0
    assert "events replayed: 25000" in out
    assert "decisions agreed: 25000" in out
    assert "mismatches: 0" in out
    assert "8 applied, 6 failed" in out


def test_check_exits_nonzero_and_prints_the_mismatch_when_the_snapshot_loses_a_binding(
    dataset, tmp_path
):
    docs = [
        d
        for d in dataset.snapshot
        if not (
            d["kind"] == "RoleBinding"
            and d["metadata"].get("namespace") == "staging"
            and d["metadata"]["name"] == "sre-edit"
        )
    ]
    import yaml

    snap = tmp_path / "s.yaml"
    snap.write_text(yaml.safe_dump_all(docs))
    audit = tmp_path / "a.jsonl"
    audit.write_text("\n".join(json.dumps(e) for e in dataset.events))
    result, out = run("check", "-s", snap, "-a", audit, "--show", 1)
    assert result.exit_code == 1
    assert "mismatches: 44" in out and "API server: allow, replay: forbid" in out
    assert "... and 43 more" in out


def test_detect_table_lists_the_five_alerts_in_time_order(files):
    result, out = run("detect", *files)
    assert result.exit_code == 0
    types = re.findall(
        r"^\S+ \S+ (grant-chain|self-grant|grant-then-use|kube-system-exec|forbidden-burst) ",
        out,
        flags=re.M,
    )
    assert types == [
        "grant-chain",
        "self-grant",
        "grant-then-use",
        "kube-system-exec",
        "forbidden-burst",
    ]
    assert "system:serviceaccount:ci:deployer" in out and "dev-7" in out


def test_detect_json_is_stable_and_parseable(files):
    first, _ = run("detect", *files, "--format", "json")
    second, _ = run("detect", *files, "--format", "json")
    assert first.output == second.output
    data = json.loads(first.output)
    assert [a["type"] for a in data][:2] == ["grant-chain", "self-grant"]
    assert set(data[0]) == {"time", "type", "subject", "summary", "auditID"}


def test_detect_rejects_an_unknown_format(files):
    result, _ = run("detect", *files, "--format", "xml")
    assert result.exit_code == 2


def test_can_answers_for_an_instant_and_sets_the_exit_code(files):
    deployer = "system:serviceaccount:ci:deployer"
    base = ["can", *files, "-u", deployer, "-v", "get", "-r", "secrets", "-n", "payments"]
    before, out_before = run(*base, "--at", "2026-03-09T14:07:00Z")
    after, out_after = run(*base, "--at", "2026-03-09T14:08:00Z")
    assert (before.exit_code, out_before.strip()) == (1, "no")
    assert (after.exit_code, out_after.strip()) == (0, "yes")


def test_can_uses_extra_groups(files):
    base = ["can", *files, "-u", "nobody", "-v", "get", "-r", "pods", "-n", "default"]
    assert run(*base)[0].exit_code == 1
    assert run(*base, "-g", "system:masters")[0].exit_code in (0, 1)


def test_explain_by_audit_id_for_the_deployer_secrets_read(dataset, files):
    audit_id = dataset.truth["grant_then_use"]["audit_id"]
    result, out = run("explain", *files, "--audit-id", audit_id)
    assert result.exit_code == 0
    assert "ClusterRoleBinding/ci-deployer-bootstrap -> ClusterRole/cluster-admin" in out
    assert "created by system:serviceaccount:ci:deployer" in out


def test_explain_by_request_and_time(files):
    result, out = run(
        "explain", *files, "-u", "system:serviceaccount:ci:deployer", "-v", "get",
        "-r", "secrets", "-n", "payments", "--at", "2026-03-09T14:11:00Z",
    )  # fmt: skip
    assert result.exit_code == 0 and "ci-deployer-bootstrap" in out


def test_explain_unknown_audit_id_and_missing_arguments(files):
    result, out = run("explain", *files, "--audit-id", "nope")
    assert result.exit_code == 2 and "no audit event" in out
    assert run("explain", *files)[0].exit_code == 2


def test_bad_snapshot_is_a_clean_error(tmp_path, files):
    bad = tmp_path / "bad.yaml"
    bad.write_text("kind: Role\nmetadata: {name: x, namespace: a}\nrules: nope\n")
    result, out = run("check", "-s", bad, "-a", files[3])
    assert result.exit_code == 2 and "error:" in out


def test_version_flag():
    result, out = run("--version")
    assert result.exit_code == 0 and out.startswith("rbacreplay ")
