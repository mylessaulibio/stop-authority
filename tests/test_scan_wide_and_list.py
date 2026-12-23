"""Blast radius scan: wide or proxy tools, and list-style tools.

The tool names follow ones seen in a static scan of a trending agent tool list.
Every description here is written for this test, in our own words.
"""
import json

import pytest

from stop_authority.blast import (COVERAGE_NOTE, WIDE_NOTE, classify, scan_functions, scan_mcp,
                                  score_tool, to_markdown, wide_reason)

HIGH = 50  # bottom of the "high" tier


def by_name(specs):
    return {t.tool: t for t in scan_functions(specs).tools}


# --- (1) wide or proxy tools -------------------------------------------------

def test_dispatcher_is_not_downgraded_by_search_in_description():
    # before the fix this scored 5, low, as a read
    t = by_name([{"name": "call_mcp", "description": "Call a tool on a connected server. Find it first with search_mcp_tools."}])["call_mcp"]
    assert t.score >= HIGH and t.cost_tier in ("high", "severe")
    assert "read" not in t.effects and "execute" in t.effects
    assert any(WIDE_NOTE in n for n in t.notes)


def test_prefixed_call_tool_is_not_downgraded_by_find_in_description():
    t = by_name([{"name": "rea_call_tool", "description": "Call a reversing tool found with rea_find_tools."}])["rea_call_tool"]
    assert t.score >= HIGH
    assert "read" not in t.effects


def test_shell_and_subagent_tools_rate_at_least_high():
    tools = by_name([
        {"name": "bash", "description": "Run a shell command in the sandbox."},
        {"name": "task", "description": "Hand the work to a specialist sub-agent."},
    ])
    for name in ("bash", "task"):
        assert tools[name].score >= HIGH and tools[name].cost_tier in ("high", "severe"), name


@pytest.mark.parametrize("name", [
    "bash", "Bash", "shell", "exec", "run_command", "run-command", "python", "python_repl",
    "call_mcp", "call_tool", "tool_call", "rea_call_tool", "call_remote_tool",
    "invoke", "invoke_agent", "task", "delegate", "dispatch", "spawn_agent",
])
def test_wide_names_are_detected_and_rated_at_least_high(name):
    assert wide_reason(name), name
    t = by_name([{"name": name, "description": "Look up, list, search or find things."}])[name]
    assert t.score >= HIGH, name


@pytest.mark.parametrize("name", [
    "bash_output", "bash_status", "bash_kill", "list_todos", "delegation_audit",
    "track_parallel_execution", "agent_finish", "search_threads",
])
def test_nearby_names_are_not_wide(name):
    assert wide_reason(name) is None, name


def test_read_only_hint_does_not_lower_a_wide_tool():
    assert "execute" in classify("bash", "Run a command.", {"readOnlyHint": True})


def test_wide_tool_in_mcp_snapshot_is_rated_at_least_high():
    cfg = {"mcpServers": {"s": {"tools": [{"name": "call_mcp", "description": "Call any tool. Use search first."}]}}}
    t = scan_mcp(cfg).tools[0]
    assert t.score >= HIGH and any(WIDE_NOTE in n for n in t.notes)


def test_wide_tool_keeps_other_effects_from_its_name():
    assert classify("execute_payment", "") == ["spend", "execute", "external"]


# --- (2) list-style tools and the false spend match --------------------------

def test_list_tool_with_payload_in_description_is_not_spend_or_severe():
    # before the fix this scored 100, severe, with a spend effect
    t = by_name([{"name": "havoc_list_listeners",
                  "description": "List the listeners that are running, before building payloads."}])["havoc_list_listeners"]
    assert t.effects == ["read"] and t.cost_tier == "low"


def test_list_tool_with_deploy_and_payload_in_description_is_not_severe():
    t = by_name([{"name": "havoc_list_sessions",
                  "description": "List sessions that called back after payloads were deployed."}])["havoc_list_sessions"]
    assert "spend" not in t.effects and t.cost_tier != "severe" and t.score < HIGH


def test_list_tool_named_by_a_send_tool_in_its_description_stays_a_read():
    t = by_name([{"name": "list_engagements", "description": "List recent runs. Pass an id to send_message."}])["list_engagements"]
    assert t.effects == ["read"]


def test_payload_is_not_a_payment_but_pay_still_is():
    assert "spend" not in classify("payload_classes", "List payload classes.")
    assert "spend" not in classify("generate_payload", "Build payloads.")
    assert "spend" in classify("issue_refund")
    assert "spend" in classify("pay_invoice")
    assert "spend" in classify("make_payment")
    assert "spend" in classify("payout_balance")


def test_list_rule_does_not_cover_other_read_verbs_mid_name():
    # "ref_fetch" clones a repository, so its description still counts
    assert "write" in classify("ref_fetch", "Clone or update a repository in the cache.")


# --- (3) coverage note and compatibility ------------------------------------

def test_markdown_has_coverage_note():
    md = to_markdown(scan_functions([{"name": "search_threads", "description": "Find threads"}]))
    assert COVERAGE_NOTE in md and "names, descriptions and MCP annotations only" in md


def test_json_shape_is_unchanged():
    r = scan_functions([{"name": "bash", "description": "Run a command."}])
    d = json.loads(json.dumps(r.__dict__, default=lambda o: o.__dict__))
    assert set(d) == {"agent", "stop_owner", "backup", "score", "tools", "findings"}
    assert set(d["tools"][0]) == {"server", "tool", "effects", "reach", "reversibility", "cost_tier",
                                  "score", "stop_owner", "notes"}


def test_score_tool_signature_and_weights_unchanged():
    assert score_tool(["execute"]) == 40
    assert score_tool(["read"]) == 5
