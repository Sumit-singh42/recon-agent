from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional
import json
import time

from mmclient import MythomaxClient
from utilities import log_event, save_results, sha256_str, in_allowlist_cidr, ip_in_cidr
from arp import arp_scan, ToolError as ArpError
from nmaptools import nmap_scan, ToolError as NmapError

SYSTEM_PROMPT = (
    "You are ReconAgent, a cautious network reconnaissance planner.\n"
    "Rules:\n"
    "- Stay within authorized scope only.\n"
    "- Prefer minimal-touch steps (ARP, ping) before active scans.\n"
    "- When proposing actions, respond ONLY in JSON with fields: \n"
    "  {\"plan\":\"<1-3 concise steps>\", \"tool\":\"<arp_scan|nmap_scan|null>\", \"args\":{...}, \"reason\":\"...\", \"requires_approval\":true/false}\n"
    "- If information is sufficient, set tool=null and summarize next recommendations.\n"
    "- Never propose exploitation or intrusive actions.\n"
)

@dataclass
class AgentConfig:
    scope_cidr: str
    auto_approve: bool = False
    read_only: bool = False 

@dataclass
class AgentState:
    transcript: List[Dict[str, str]] = field(default_factory=list)
    results: Dict[str, Any] = field(default_factory=dict)
    last_proposal: Optional[Dict[str, Any]] = None


class ReconAgent:
    def __init__(self, cfg: AgentConfig, llm: MythomaxClient):
        if not in_allowlist_cidr(cfg.scope_cidr):
            raise ValueError(f"Scope {cfg.scope_cidr} is not in allowlist.")
        self.cfg = cfg
        self.llm = llm
        self.state = AgentState(
            transcript=[{"role": "user", "content": f"Authorized scope: {cfg.scope_cidr}. Start with least intrusive step."}]
        )

    def _propose(self) -> Dict[str, Any]:
        """Ask LLM for next step; return parsed JSON proposal. Fallback to ARP if parse fails."""
        raw = self.llm.chat(SYSTEM_PROMPT, self.state.state_transcript)
        log_event({"type": "llm_raw", "content": raw})
        try:
            proposal = json.loads(raw)
        except Exception:           
            proposal = {
                "plan": "Discover live hosts via ARP in-scope.",
                "tool": "arp_scan",
                "args": {"subnet": self.cfg.scope_cidr},
                "reason": "Least intrusive LAN discovery.",
                "requires_approval": False,
            }
        self.state.last_proposal = proposal
        log_event({"type": "proposal", "proposal": proposal})
        return proposal

    @property
    def state_transcript(self):
        return self.state.transcript

    def propose_next_step(self) -> Dict[str, Any]:
        """Public method used by UI to get a proposal without executing it."""
        return self._propose()

    def execute_proposal(self, proposal: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute the given or last proposal, respecting read_only/approval/scope rules."""
        if proposal is None:
            proposal = self.state.last_proposal or self._propose()

        tool = proposal.get("tool")
        args = proposal.get("args", {})
        requires_approval = bool(proposal.get("requires_approval", True))

        if self.cfg.read_only and tool == "nmap_scan":
            msg = {"error": "READ_ONLY is enabled; active scans are disabled."}
            self.state.transcript.append({"role": "user", "content": json.dumps(msg)})
            log_event({"type": "blocked", "reason": msg})
            return msg

        if requires_approval and not self.cfg.auto_approve and tool == "nmap_scan":
            return {"info": "Approval required for active scan. Enable auto_approve or approve in UI."}

        try:
            if tool == "arp_scan":
                if args.get("subnet") != self.cfg.scope_cidr:
                    return {"error": f"Use authorized subnet exactly: {self.cfg.scope_cidr}"}
                result = arp_scan(args["subnet"]) 
                key = result.get("subnet", "arp_scan")
                self.state.results[key] = result

            elif tool == "nmap_scan":
                ip = args.get("ip")
                if not ip or not ip_in_cidr(ip, self.cfg.scope_cidr):
                    return {"error": f"IP {ip} is outside scope {self.cfg.scope_cidr}"}
                flags = args.get("flags", "-sS -T4 -O")
                result = nmap_scan(ip, flags)
                key = result.get("ip", ip)
                self.state.results[key] = result

            elif tool is None:
                result = {"summary": proposal.get("plan", "No summary.")}

            else:
                return {"error": f"Unknown tool: {tool}"}

            save_results(self.state.results)
            digest = sha256_str(json.dumps(result, sort_keys=True))
            log_event({"type": "tool_result", "tool": tool, "sha256": digest})

            brief = json.dumps(result)[:1200]
            self.state.transcript.append({"role": "user", "content": f"Tool {tool} executed. Brief: {brief}"})
            time.sleep(0.1)
            return result

        except (ArpError, NmapError) as te:
            err = {"error": str(te)}
            self.state.transcript.append({"role": "user", "content": json.dumps(err)})
            log_event({"type": "tool_error", "tool": tool, "error": str(te)})
            return err
        except Exception as e:
            err = {"error": f"Unhandled: {e}"}
            self.state.transcript.append({"role": "user", "content": json.dumps(err)})
            log_event({"type": "tool_error", "tool": tool, "error": str(e)})
            return err

    def get_results(self) -> Dict[str, Any]:
        return self.state.results