from make_outreach_leak_fixture import STOP_AT, build_mbox
from stop_authority.cli import main


def test_record_then_check_then_verify(tmp_path, capsys):
    log = str(tmp_path / "e.jsonl"); box = build_mbox(str(tmp_path / "s.mbox"))
    assert main(["record-stop", "--agent", "a", "--by", "Owner", "--at", STOP_AT.isoformat(), "--log", log]) == 0
    assert main(["leak-check", "--agent", "a", "--log", log, "--mbox", box, "--format", "json"]) == 2
    out = capsys.readouterr()
    assert '"after_stop": 100' in out.out and "not certified" in out.err
    assert main(["verify-log", log]) == 0
    assert main(["watch", "--agent", "a", "--log", log, "--mbox", box, "--interval", "0", "--iterations", "1"]) == 2
    assert main(["verify-log", log]) == 0


def test_clean_mailbox_exits_zero(tmp_path):
    box = build_mbox(str(tmp_path / "s.mbox"), after=0)
    assert main(["leak-check", "--agent", "a", "--stop-at", STOP_AT.isoformat(), "--mbox", box,
                 "--log", str(tmp_path / "e.jsonl"), "--skew", "0"]) == 0


def test_scan_json_and_tampered_log(tmp_path, capsys):
    assert main(["scan", "examples/openai-functions.json", "--format", "json"]) == 0
    assert '"score"' in capsys.readouterr().out
    p = tmp_path / "l.jsonl"; p.write_text('{"event":"x","prev":"bad","hash":"bad"}\n')
    assert main(["verify-log", str(p)]) == 1


def test_imap_password_never_on_command_line(tmp_path, monkeypatch):
    import pytest
    monkeypatch.delenv("STOP_AUTHORITY_IMAP_PASSWORD", raising=False)
    with pytest.raises(SystemExit):
        main(["leak-check", "--agent", "a", "--stop-at", STOP_AT.isoformat(), "--imap-user", "me@example.com",
              "--log", str(tmp_path / "e.jsonl")])
    with pytest.raises(SystemExit):
        main(["leak-check", "--agent", "a", "--stop-at", STOP_AT.isoformat(), "--log", str(tmp_path / "e.jsonl")])


HINT = "https://killswitch.aihabits.ai/?utm_source=github&utm_medium=pip&utm_campaign=stop-authority"


def _leaky_check(tmp_path, extra=None):
    box = build_mbox(str(tmp_path / "s.mbox"))
    args = ["leak-check", "--agent", "a", "--stop-at", STOP_AT.isoformat(), "--mbox", box,
            "--log", str(tmp_path / "e.jsonl")]
    if extra:
        args.extend(extra)
    return main(args)


def test_leak_check_prints_brake_drill_line_after_a_leak(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("STOP_AUTHORITY_NO_NEXT", raising=False)
    assert _leaky_check(tmp_path) == 2
    out = capsys.readouterr()
    assert "STOP LEAKED" in out.out
    assert HINT not in out.out
    assert "A private Brake Drill self-check is at" in out.err
    assert HINT in out.err


def test_leak_check_hides_brake_drill_with_flag(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("STOP_AUTHORITY_NO_NEXT", raising=False)
    assert _leaky_check(tmp_path, ["--no-next"]) == 2
    out = capsys.readouterr()
    assert "STOP LEAKED" in out.out
    assert HINT not in out.out + out.err


def test_leak_check_hides_brake_drill_with_env(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("STOP_AUTHORITY_NO_NEXT", "1")
    assert _leaky_check(tmp_path) == 2
    out = capsys.readouterr()
    assert HINT not in out.out + out.err


def test_clean_mailbox_does_not_print_brake_drill(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("STOP_AUTHORITY_NO_NEXT", raising=False)
    box = build_mbox(str(tmp_path / "s.mbox"), after=0)
    assert main(["leak-check", "--agent", "a", "--stop-at", STOP_AT.isoformat(), "--mbox", box,
                 "--log", str(tmp_path / "e.jsonl"), "--skew", "0"]) == 0
    out = capsys.readouterr()
    assert HINT not in out.out + out.err


def test_brake_drill_line_is_not_written_into_report_file(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("STOP_AUTHORITY_NO_NEXT", raising=False)
    report = tmp_path / "report.md"
    assert _leaky_check(tmp_path, ["-o", str(report)]) == 2
    text = report.read_text()
    assert "STOP LEAKED" in text
    assert HINT not in text
    out = capsys.readouterr()
    assert HINT in out.err


def test_python_dash_m_runs_the_cli():
    import os, subprocess, sys
    from pathlib import Path
    src = str(Path(__file__).resolve().parents[1] / "src")
    env = dict(os.environ, PYTHONPATH=src + os.pathsep + os.environ.get("PYTHONPATH", ""))
    r = subprocess.run([sys.executable, "-m", "stop_authority", "--help"],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0
    assert "verify-log" in r.stdout
