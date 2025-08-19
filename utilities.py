from __future__ import annotations
from typing import Dict, Any, List
import json
import hashlib
import ipaddress
from datetime import datetime

AGENT_LOG = "agent_trace.jsonl"
RESULTS_JSON = "recon_results.json"

ALLOWLIST_CIDRS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
]


def log_event(event: Dict[str, Any]) -> None:
    event = dict(event)
    event["ts"] = datetime.utcnow().isoformat() + "Z"
    with open(AGENT_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


def sha256_str(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def save_results(data: Dict[str, Any], path: str = RESULTS_JSON) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def in_allowlist_cidr(cidr: str, allowlist: List[str] = None) -> bool:
    allow = allowlist or ALLOWLIST_CIDRS
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except Exception:
        return False
    for a in allow:
        if net.subnet_of(ipaddress.ip_network(a)):
            return True
    return False


def ip_in_cidr(ip: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except Exception:
        return False