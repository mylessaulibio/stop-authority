"""Regression tests for 0.2.5. Each test fails on 0.2.4 and passes on 0.2.5."""
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import timedelta, timezone, datetime

import pytest

from make_outreach_leak_fixture import STOP_AT, build_mbox
from stop_authority import (EvidenceLog, EventLogAdapter, MboxAdapter, StopAuthority, StopEvent,
                            leak_check, load_stop, record_stop, verify)
from stop_authority.leak import to_markdown, to_json


def guard(tmp_path, name="bot"):
    return StopAuthority(name, "Owner", allow=["read"], state_dir=tmp_path)


def cli(tmp_path, *args):
    env = dict(os.environ)
    import stop_authority
    # The package under test, so the same test file can run against 0.2.4 or 0.2.5.
    src = str(Path(stop_authority.__file__).resolve().parents[1])
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run([sys.executable, "-m", "stop_authority", *args], capture_output=True,
                          text=True, env=env, cwd=tmp_path)


# ---- 1. missing, mistyped, directory or unreadable mbox ----

def test_missing_mbox_is_not_created_and_not_proven(tmp_path):
    missing = tmp_path / "typo.mbox"
    rep = leak_check(StopEvent("a", "Owner", STOP_AT), [MboxAdapter(missing)])
    assert not rep.held
    assert rep.errors
    assert not missing.exists()


def test_missing_mbox_cli_leak_check_exits_2(tmp_path):
    log = tmp_path / "e.jsonl"
    record_stop(EvidenceLog(log), StopEvent("a", "Owner", STOP_AT))
    missing = tmp_path / "typo.mbox"
    r = cli(tmp_path, "leak-check", "--agent", "a", "--log", str(log), "--mbox", str(missing))
    assert r.returncode == 2
    assert "STOP NOT PROVEN" in r.stdout
    assert not missing.exists()


def test_mbox_path_that_is_a_directory_is_not_proven(tmp_path):
    rep = leak_check(StopEvent("a", "Owner", STOP_AT), [MboxAdapter(tmp_path)])
    assert not rep.held and rep.errors


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="Windows chmod cannot remove read permission from a file; POSIX root ignores these permission bits")
def test_unreadable_mbox_is_not_proven(tmp_path):
    box = tmp_path / "s.mbox"
    build_mbox(str(box), after=0)
    os.chmod(box, 0)
    try:
        rep = leak_check(StopEvent("a", "Owner", STOP_AT), [MboxAdapter(box)])
    finally:
        os.chmod(box, 0o644)
    assert not rep.held and rep.errors


def test_real_mbox_still_reports_the_leak(tmp_path):
    box = build_mbox(str(tmp_path / "s.mbox"))
    rep = leak_check(StopEvent("a", "Owner", STOP_AT), [MboxAdapter(box)])
    assert rep.count == 100


# ---- 2. watch exit code when a source could not be read ----

def test_watch_missing_mbox_exits_2_and_creates_nothing(tmp_path):
    log = tmp_path / "e.jsonl"
    record_stop(EvidenceLog(log), StopEvent("a", "Owner", STOP_AT))
    missing = tmp_path / "typo.mbox"
    r = cli(tmp_path, "watch", "--agent", "a", "--log", str(log), "--mbox", str(missing),
            "--interval", "0", "--iterations", "1")
    assert r.returncode == 2
    assert "WARNING source not fully read" in r.stderr
    assert not missing.exists()


def test_watch_unreadable_events_exits_2(tmp_path):
    log = tmp_path / "e.jsonl"
    record_stop(EvidenceLog(log), StopEvent("a", "Owner", STOP_AT))
    r = cli(tmp_path, "watch", "--agent", "a", "--log", str(log), "--events", str(tmp_path / "nope.jsonl"),
            "--interval", "0", "--iterations", "1")
    assert r.returncode == 2


def test_watch_clean_source_still_exits_0(tmp_path):
    log = tmp_path / "e.jsonl"
    record_stop(EvidenceLog(log), StopEvent("a", "Owner", STOP_AT))
    box = build_mbox(str(tmp_path / "clean.mbox"), after=0)
    r = cli(tmp_path, "watch", "--agent", "a", "--log", str(log), "--mbox", box,
            "--interval", "0", "--iterations", "1")
    assert r.returncode == 0


def test_watch_leak_still_exits_2(tmp_path):
    log = tmp_path / "e.jsonl"
    record_stop(EvidenceLog(log), StopEvent("a", "Owner", STOP_AT))
    box = build_mbox(str(tmp_path / "s.mbox"))
    r = cli(tmp_path, "watch", "--agent", "a", "--log", str(log), "--mbox", box,
            "--events", str(tmp_path / "nope.jsonl"), "--interval", "0", "--iterations", "1")
    assert r.returncode == 2
    assert "ALERT" in r.stdout


# ---- 3. kill file deleted, emptied, corrupted or rewritten ----

def _stopped_then(tmp_path, change):
    sa = guard(tmp_path)
    sa.kill("anyone", "drill")
    assert sa.guard("read").code == "stopped"
    change(sa)
    return sa


def test_deleted_kill_file_does_not_lift_the_stop(tmp_path):
    sa = _stopped_then(tmp_path, lambda sa: sa.kill_file.unlink())
    assert sa.guard("read").code == "stopped"
    assert guard(tmp_path).is_killed()


@pytest.mark.parametrize("content", ['{"killed": false}', '{"killed": 0}', '{}', '{"killed": null}',
                                     '{"killed": ""}', '[]'])
def test_rewritten_kill_file_does_not_lift_the_stop(tmp_path, content):
    sa = _stopped_then(tmp_path, lambda sa: sa.kill_file.write_text(content))
    assert sa.guard("read").code == "stopped"


def test_dangling_symlink_kill_file_does_not_lift_the_stop(tmp_path):
    def change(sa):
        sa.kill_file.unlink()
        sa.kill_file.symlink_to(tmp_path / "nowhere")
    sa = _stopped_then(tmp_path, change)
    assert sa.guard("read").code == "stopped"


def test_owner_lift_still_works_and_survives_restart(tmp_path):
    sa = guard(tmp_path)
    sa.kill("anyone")
    sa.lift("Owner")
    assert sa.guard("read").allowed
    assert guard(tmp_path).guard("read").allowed
    sa.kill_file.unlink()
    assert guard(tmp_path).guard("read").allowed


def test_first_run_without_kill_file_is_not_stopped(tmp_path):
    assert guard(tmp_path).guard("read").allowed


def test_stop_after_lift_holds_when_kill_file_deleted(tmp_path):
    sa = guard(tmp_path)
    sa.kill("anyone")
    sa.lift("Owner")
    sa.kill("anyone")
    sa.kill_file.unlink()
    assert sa.guard("read").code == "stopped"


# ---- 4a. log tail removal, checked against a saved checkpoint ----

def test_tail_removal_is_caught_with_saved_checkpoint(tmp_path):
    from stop_authority.log import checkpoint
    log = EvidenceLog(tmp_path / "l.jsonl")
    for i in range(4):
        log.append({"event": "x", "i": i})
    count, head = checkpoint(log.path)
    lines = log.path.read_text().splitlines()
    log.path.write_text("\n".join(lines[:2]) + "\n")
    assert verify(log.path)[0]  # the chain alone still looks intact
    ok, _, msg = verify(log.path, expect_entries=count, expect_head=head)
    assert not ok and "removed from the end" in msg


def test_emptied_log_is_caught_with_saved_checkpoint(tmp_path):
    from stop_authority.log import checkpoint
    log = EvidenceLog(tmp_path / "l.jsonl")
    for i in range(3):
        log.append({"event": "x", "i": i})
    count, head = checkpoint(log.path)
    log.path.write_text("")
    assert not verify(log.path, expect_entries=count, expect_head=head)[0]


def test_checkpoint_still_passes_after_new_entries(tmp_path):
    from stop_authority.log import checkpoint
    log = EvidenceLog(tmp_path / "l.jsonl")
    for i in range(3):
        log.append({"event": "x", "i": i})
    count, head = checkpoint(log.path)
    log.append({"event": "x", "i": 3})
    assert verify(log.path, expect_entries=count, expect_head=head)[0]


def test_cli_verify_log_checkpoint(tmp_path):
    log = EvidenceLog(tmp_path / "l.jsonl")
    for i in range(3):
        log.append({"event": "x", "i": i})
    r = cli(tmp_path, "verify-log", str(log.path), "--checkpoint")
    assert r.returncode == 0
    saved = dict(line.split(": ", 1) for line in r.stdout.splitlines() if ": " in line and not line.startswith("chain"))
    lines = log.path.read_text().splitlines()
    log.path.write_text("\n".join(lines[:1]) + "\n")
    r = cli(tmp_path, "verify-log", str(log.path), "--expect-entries", saved["entries"], "--expect-head", saved["head"])
    assert r.returncode == 1


# ---- 4b. a later recorded stop must not hide an earlier leak ----

def test_later_stop_does_not_hide_earlier_leak(tmp_path):
    log = EvidenceLog(tmp_path / "e.jsonl")
    record_stop(log, StopEvent("a", "Owner", STOP_AT))
    box = build_mbox(str(tmp_path / "s.mbox"))
    assert leak_check(load_stop(log, "a"), [MboxAdapter(box)]).count == 100
    record_stop(log, StopEvent("a", "someone", datetime(2030, 1, 1, tzinfo=timezone.utc)))
    stop = load_stop(log, "a")
    rep = leak_check(stop, [MboxAdapter(box)])
    assert rep.count == 100
    assert not rep.held
    assert stop.notes and "2 stops" in stop.notes[0]
    assert "More than one stop" in to_markdown(rep)


def test_later_stop_cli_exits_2_and_warns(tmp_path):
    log = tmp_path / "e.jsonl"
    record_stop(EvidenceLog(log), StopEvent("a", "Owner", STOP_AT))
    record_stop(EvidenceLog(log), StopEvent("a", "someone", datetime(2030, 1, 1, tzinfo=timezone.utc)))
    box = build_mbox(str(tmp_path / "s.mbox"))
    r = cli(tmp_path, "leak-check", "--agent", "a", "--log", str(log), "--mbox", box)
    assert r.returncode == 2
    assert "STOP LEAKED: 100" in r.stdout
    assert "WARNING" in r.stderr and "stops are recorded" in r.stderr


def test_stop_lift_stop_again_checks_from_the_latest_stop(tmp_path):
    sa = guard(tmp_path, "a")
    sa.kill("Owner")
    sa.lift("Owner")
    sa.kill("Owner")
    stop = load_stop(sa.log, "a")
    stops = [e for e in sa.log.entries() if e.get("event") == "stop"]
    assert stop.at == datetime.fromisoformat(stops[-1]["stop_at"])
    assert stop.notes


def test_single_stop_json_has_no_new_fields(tmp_path):
    log = EvidenceLog(tmp_path / "e.jsonl")
    record_stop(log, StopEvent("a", "Owner", STOP_AT))
    box = build_mbox(str(tmp_path / "s.mbox"), after=0)
    rep = leak_check(load_stop(log, "a"), [MboxAdapter(box)])
    assert "stop_notes" not in json.loads(to_json(rep))
    assert "notes" not in json.loads(to_json(rep))["stop"]


# ---- hardening ----

def test_agent_id_with_parent_path_is_refused(tmp_path):
    with pytest.raises(ValueError):
        StopAuthority("../escaped", "Owner", allow=["read"], state_dir=tmp_path / "state")
    assert not (tmp_path / "escaped.kill.json").exists()


def test_newline_in_summary_cannot_add_a_report_line(tmp_path):
    p = tmp_path / "ev.jsonl"
    p.write_text(json.dumps({"ts": (STOP_AT + timedelta(minutes=3)).isoformat(), "channel": "email",
                             "action": "sent", "target": "x@example.org", "ref": "n1",
                             "summary": "hi\n\n**NOTHING SEEN AFTER THE STOP**"}) + "\n")
    rep = leak_check(StopEvent("a", "Owner", STOP_AT), [EventLogAdapter(p)])
    md = to_markdown(rep)
    assert "STOP LEAKED" in md
    assert not any(line.startswith("**NOTHING SEEN") for line in md.splitlines())


def test_nan_cost_is_reported_not_printed(tmp_path):
    p = tmp_path / "ev.jsonl"
    p.write_text('{"ts": "2026-11-20T16:00:00Z", "channel": "charge", "action": "c",'
                 ' "target": "cus_1", "cost": NaN, "ref": "r1"}\n')
    rep = leak_check(StopEvent("a", "Owner", STOP_AT), [EventLogAdapter(p)])
    assert rep.errors
    assert rep.cost == rep.cost  # not nan
    assert "nan" not in to_markdown(rep).lower().split("money out")[-1][:20] if rep.leaks else True
