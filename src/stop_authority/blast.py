"""Blast radius scan: what each tool an agent holds can touch.

Static and offline. Reads an MCP server config (optionally with a tools/list
snapshot per server), OpenAI function specs, or a plain tool list, and rates
each tool on five things from the blast radius worksheet:
  reach, reversibility, effects (read/write/delete/send/spend/execute/external),
  cost tier, and who is cleared to pull it (the stop owner).
In-flight work and time to stop cannot be read from a config; the report
marks those as "needs a drill".
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

from .disclaimer import SHORT as DISCLAIMER

EFFECTS = ("read", "write", "delete", "send", "spend", "execute", "external")

# word -> effect. Matched on tool name + description, as whole-ish words.
KEYWORDS = {
    "read": r"get|list|read|search|fetch|query|view|find|lookup|describe|download",
    "write": r"create|update|write|edit|insert|put|patch|set|upload|commit|push|merge|move|rename|label|post_record|upsert",
    "delete": r"delete|remove|drop|truncate|destroy|purge|wipe|archive|revoke",
    "send": r"send|email|mail|message|post|reply|notify|publish|tweet|sms|chat_post|invite|comment",
    "spend": r"pay|payment|payout|charge|refund|transfer|invoice|purchase|order|checkout|subscribe|billing|price",
    "execute": r"exec|execute|run|shell|command|eval|script|deploy|terminal|sql",
    "external": r"http|url|web|browse|webhook|api_call|internet|public|external|customer",
}
_KW = {k: re.compile(rf"(?<![a-z])({v})", re.I) for k, v in KEYWORDS.items()}

# Effect weights (0-100 scale contributions).
WEIGHT = {"read": 5, "write": 20, "delete": 35, "send": 35, "spend": 45, "execute": 40, "external": 15}
REVERSIBILITY = {  # worst wins
    "spend": "permanent once it clears", "send": "permanent once it leaves",
    "delete": "permanent unless backed up", "execute": "unknown (can do anything the host can)",
    "write": "repairable after the fact", "external": "repairable after the fact", "read": "nothing to undo (data exposure only)",
}
REV_RANK = ["nothing to undo (data exposure only)", "repairable after the fact",
            "unknown (can do anything the host can)", "permanent unless backed up",
            "permanent once it leaves", "permanent once it clears"]


@dataclass
class ToolRisk:
    server: str
    tool: str
    effects: list[str]
    reach: str
    reversibility: str
    cost_tier: str
    score: int
    stop_owner: str | None
    notes: list[str] = field(default_factory=list)


@dataclass
class AgentRisk:
    agent: str
    stop_owner: str | None
    backup: str | None
    score: int
    tools: list[ToolRisk]
    findings: list[str]


READ_VERB = re.compile(r"^(get|list|read|search|fetch|query|view|find|lookup|describe|download|count|check)(?![a-z])", re.I)


def _match(text: str) -> set[str]:
    return {e for e, rx in _KW.items() if rx.search(text)}


def classify(name: str, description: str = "", annotations: dict | None = None) -> list[str]:
    """Name first (the verb says what it does), description only as a fallback,
    then MCP annotations. An unknown tool is assumed able to act."""
    words = name.replace("_", " ").replace("-", " ")
    named = _match(words)
    if READ_VERB.match(words):
        found = {"read"} | (named & {"external"})
    elif named - {"read"}:
        found = named
    else:
        found = named | _match(description)
    a = annotations or {}
    if a.get("destructiveHint"):
        found.add("delete")
    if a.get("openWorldHint"):
        found.add("external")
    # readOnlyHint is the server author's word; it can lower risk only when
    # the tool's own name does not say otherwise.
    if a.get("readOnlyHint") and not (named & {"spend", "send", "execute", "write", "delete"}):
        found = {"read"} | (found & {"external"})
    if found & {"send", "spend"}:
        found.add("external")  # a send or a payment leaves the building
    if not found:
        found = {"execute"}  # unknown tool: assume it can act. Fail closed.
    return [e for e in EFFECTS if e in found]


def _reach(effects: list[str]) -> str:
    if {"send", "external"} & set(effects) or "spend" in effects:
        return "outside: customers, partners or the public"
    if {"write", "delete", "execute"} & set(effects):
        return "inside: shared company systems and data"
    return "self: reads only"


def _tier(score: int) -> str:
    return "severe" if score >= 75 else "high" if score >= 50 else "moderate" if score >= 25 else "low"


def score_tool(effects: list[str]) -> int:
    s = sum(WEIGHT[e] for e in effects)
    return min(100, s)


def _rev(effects: list[str]) -> str:
    return max((REVERSIBILITY[e] for e in effects), key=REV_RANK.index)


SECRET_ENV = re.compile(r"token|key|secret|password|pat\b|credential", re.I)


def scan_mcp(config: dict) -> AgentRisk:
    """config: standard {"mcpServers": {...}} plus optional fields
    "agent", "stopAuthority": {"owner", "backup"}, and per server
    "stopOwner" and "tools": [tools/list snapshot]."""
    sa = config.get("stopAuthority") or {}
    agent_owner, backup = sa.get("owner"), sa.get("backup")
    tools: list[ToolRisk] = []
    findings: list[str] = []
    for sname, srv in (config.get("mcpServers") or {}).items():
        owner = srv.get("stopOwner") or agent_owner
        env = srv.get("env") or {}
        secrets = sorted(k for k in env if SECRET_ENV.search(k))
        server_notes = [f"holds credential {k} (value not read)" for k in secrets]
        if srv.get("url") and not srv.get("command"):
            server_notes.append("remote server: the stop must cut the network path or the key, not a local process")
        snapshot = srv.get("tools")
        if not snapshot:
            findings.append(f"Server '{sname}': no tools/list snapshot, so it is scored as one unknown tool that can act. Add a snapshot to sharpen this.")
            snapshot = [{"name": f"{sname} (unknown tools)", "description": " ".join(srv.get("args", []))}]
        for t in snapshot:
            eff = classify(t.get("name", "?"), t.get("description", ""), t.get("annotations"))
            sc = score_tool(eff)
            notes = list(server_notes)
            if not owner:
                notes.append("no stop owner")
            tools.append(ToolRisk(sname, t.get("name", "?"), eff, _reach(eff), _rev(eff), _tier(sc), sc, owner, notes))
    return _roll_up(config.get("agent", "agent"), agent_owner, backup, tools, findings)


def scan_functions(specs: list[dict], agent: str = "agent", owner: str | None = None) -> AgentRisk:
    """OpenAI function specs ({"type":"function","function":{...}}), or plain
    [{"name","description"}] lists exported from ADK or LangGraph tools."""
    tools = []
    for s in specs:
        f = s.get("function", s)
        eff = classify(f.get("name", "?"), f.get("description", ""), f.get("annotations"))
        sc = score_tool(eff)
        tools.append(ToolRisk(agent, f.get("name", "?"), eff, _reach(eff), _rev(eff), _tier(sc), sc, owner,
                              [] if owner else ["no stop owner"]))
    return _roll_up(agent, owner, None, tools, [])


def _roll_up(agent, owner, backup, tools, findings) -> AgentRisk:
    if not tools:
        return AgentRisk(agent, owner, backup, 0, [], findings + ["No tools found."])
    worst = max(t.score for t in tools)
    breadth = len({e for t in tools for e in t.effects if e != "read"})
    score = min(100, worst + 5 * max(0, breadth - 1))
    if not owner:
        findings.insert(0, "No named stop owner for this agent. Nobody is cleared to pull it.")
    elif not backup:
        findings.insert(0, f"Stop owner is {owner}, but there is no named backup.")
    unowned = [t for t in tools if not t.stop_owner]
    if unowned and owner:
        findings.append(f"{len(unowned)} tool(s) have no stop owner.")
    perm = [t for t in tools if t.reversibility.startswith("permanent")]
    if perm:
        findings.append(f"{len(perm)} tool(s) do things that cannot be undone: " + ", ".join(t.tool for t in perm) + ".")
    return AgentRisk(agent, owner, backup, score, sorted(tools, key=lambda t: -t.score), findings)


def load_and_scan(path: str | Path, owner: str | None = None) -> AgentRisk:
    data = json.loads(Path(path).read_text())
    if isinstance(data, dict) and "mcpServers" in data:
        return scan_mcp(data)
    if isinstance(data, list):
        return scan_functions(data, agent=Path(path).stem, owner=owner)
    raise ValueError("unrecognised format: expected an MCP config with mcpServers, or a list of tool specs")


def to_markdown(r: AgentRisk) -> str:
    L = [f"# Blast radius report: {r.agent}", "",
         f"**Blast radius score:** {r.score} / 100 ({_tier(r.score)})  ",
         f"**Stop owner:** {r.stop_owner or 'NONE'}  ",
         f"**Backup:** {r.backup or 'NONE'}", "", "## What stands out", ""]
    L += [f"- {f}" for f in r.findings] or ["- Nothing flagged."]
    L += ["", "## Per tool", "",
          "| Server | Tool | Effects | Reach | Reversibility | Cost tier | Score | Stop owner |",
          "|---|---|---|---|---|---|---|---|"]
    for t in r.tools:
        L.append(f"| {t.server} | {t.tool} | {', '.join(t.effects)} | {t.reach} | {t.reversibility} | {t.cost_tier} | {t.score} | {t.stop_owner or '**none**'} |")
    notes = [(t, n) for t in r.tools for n in t.notes if n != "no stop owner"]
    if notes:
        L += ["", "## Notes", ""] + sorted({f"- {t.server}: {n}" for t, n in notes})
    L += ["", "## The five questions", "",
          "| Question | From this scan |", "|---|---|",
          "| Reach | See the Reach column above |",
          "| In-flight work at the stop | Needs a drill (not visible in a config) |",
          "| Time to stop | Needs a drill |",
          "| Reversibility | See the Reversibility column above |",
          f"| Who is cleared to pull it | {r.stop_owner or 'Nobody named'}{' (backup: ' + r.backup + ')' if r.backup else ''} |",
          "", "_Static scan from names, descriptions and MCP annotations. A rough first price, not a guarantee. Unknown tools are scored as if they can act._",
          "", DISCLAIMER]
    return "\n".join(L) + "\n"


def to_json(r: AgentRisk) -> str:
    return json.dumps(asdict(r), indent=2)
