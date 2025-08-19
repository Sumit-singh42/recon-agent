from typing import Dict, Any
import nmap

class ToolError(Exception):
    pass


def nmap_scan(ip: str, flags: str = "-sS -T4 -O") -> Dict[str, Any]:
    """Active TCP scan + OS guess. Returns details per host.
    Requires nmap installed and privileges for some flags.
    """
    scanner = nmap.PortScanner()
    scanner.scan(hosts=ip, arguments=flags)

    if ip not in scanner.all_hosts():
        return {"ip": ip, "status": "down", "open_ports": [], "os_guess": [], "hostnames": []}

    data = {
        "ip": ip,
        "status": scanner[ip].state(),
        "open_ports": [],
        "os_guess": [],
        "hostnames": scanner[ip].hostname(),
    }

    if 'tcp' in scanner[ip]:
        for port, info in scanner[ip]['tcp'].items():
            data["open_ports"].append({
                "port": port,
                "service": info.get("name"),
                "state": info.get("state"),
                "product": info.get("product", "unknown"),
                "version": info.get("version", "unknown")
            })

    if 'osmatch' in scanner[ip]:
        try:
            data["os_guess"] = [om['name'] for om in scanner[ip]['osmatch']]
        except Exception:
            data["os_guess"] = []

    return data