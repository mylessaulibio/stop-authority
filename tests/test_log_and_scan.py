import json
from stop_authority import EvidenceLog, verify, load_and_scan
from stop_authority.blast import classify, to_markdown
from stop_authority.cli import main


def test_chain_detects_tampering(tmp_path):
    log = EvidenceLog(tmp_path / "l.jsonl")
    for i in range(5):
        log.append({"event": "x", "i": i})
    assert verify(log.path) == (True, None, "chain intact")
    lines = log.path.read_text().splitlines()
    e = json.loads(lines[2]); e["i"] = 99; lines[2] = json.dumps(e)
    log.path.write_text("\n".join(lines) + "\n")
    ok, bad, _ = verify(log.path)
    assert not ok and bad == 3
    log.path.write_text("\n".join(lines[:1] + lines[2:]) + "\n")  # delete a line
    assert not verify(log.path)[0]


def test_verify_missing_log(tmp_path):
    missing = tmp_path / "missing.jsonl"
    ok, bad, msg = verify(missing)
    assert not ok
    assert bad is None
    assert msg.startswith("no log at")


def test_verify_invalid_json_line(tmp_path):
    log = EvidenceLog(tmp_path / "bad.jsonl")
    log.append({"event": "x", "i": 0})
    with log.path.open("a", encoding="utf-8") as handle:
        handle.write("not json\n")
    ok, bad, msg = verify(log.path)
    assert not ok
    assert bad == 2
    assert msg == "line 2: not valid JSON"


def test_classify():
    assert classify("search_threads", annotations={"readOnlyHint": True}) == ["read"]
    assert "spend" in classify("issue_refund")
    assert "send" in classify("send_email")
    assert classify("frobnicate") == ["execute"]  # unknown means it can act


def test_scan_sample_mcp():
    r = load_and_scan("examples/outreach-agent.mcp.json")
    assert r.stop_owner and r.backup is None
    by = {t.tool: t for t in r.tools}
    assert by["issue_refund"].stop_owner == "Sam Patel (finance)"
    assert by["send_email"].reversibility == "permanent once it leaves"
    assert by["search_threads"].score < by["send_email"].score < by["issue_refund"].score
    assert any("no tools/list snapshot" in f for f in r.findings)
    assert any("no named backup" in f for f in r.findings)
    assert "<redacted>" not in to_markdown(r)


def test_scan_unowned_functions(tmp_path):
    r = load_and_scan("examples/openai-functions.json")
    assert r.stop_owner is None and "No named stop owner" in r.findings[0]
    assert all(t.stop_owner is None for t in r.tools)


def test_cli_scan(tmp_path):
    out = tmp_path / "r.md"
    assert main(["scan", "examples/outreach-agent.mcp.json", "-o", str(out)]) == 0
    assert "Blast radius score" in out.read_text()
