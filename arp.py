from typing import Dict, Any

try:
    from scapy.all import ARP, Ether, srp
except Exception as e:
    raise ImportError("Scapy is required for ARP scanning. Install scapy and run with sufficient privileges.") from e

class ToolError(Exception):
    pass


def arp_scan(subnet: str) -> Dict[str, Any]:
    """Layer-2 ARP sweep. Returns {subnet, count, hosts:[{ip,mac}]}.
    Requires root/admin privileges.
    """
    arp = ARP(pdst=subnet)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    pkt = ether / arp
    answered = srp(pkt, timeout=2, verbose=False)[0]

    hosts = []
    for _, rcv in answered:
        hosts.append({"ip": rcv.psrc, "mac": rcv.hwsrc})
    return {"subnet": subnet, "count": len(hosts), "hosts": hosts}