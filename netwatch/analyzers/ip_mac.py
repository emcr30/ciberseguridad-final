"""IP <-> MAC table (RF6), learned from ARP and IP packets."""
from __future__ import annotations

from scapy.all import conf

from netwatch.capture.packet import PacketInfo
from netwatch.scope import in_scope

LOCAL_MAC = "Administrada localmente"
UNKNOWN_VENDOR = "Desconocido"


def vendor(mac: str) -> str:
    """Manufacturer from the MAC's OUI (Scapy's database). Locally administered MACs have none."""
    try:
        if int(mac.split(":")[0], 16) & 0x02:  # locally administered bit: virtual or random MAC
            return LOCAL_MAC
    except ValueError:
        return UNKNOWN_VENDOR
    name = conf.manufdb._get_manuf(mac)  # returns the MAC itself when the OUI is unknown
    return UNKNOWN_VENDOR if name == mac else name


def ip_mac_pair(info: PacketInfo, networks: list[str]) -> tuple[str, str] | None:
    """Return (ip, mac) for the sender of the packet, or None.

    Only IPs inside the lab networks are learned: a packet from an external IP
    carries the router's MAC, which would be a false mapping.
    """
    if not info.src_ip or not info.src_mac or info.src_ip == "0.0.0.0":
        return None
    if not in_scope(info.src_ip, networks):
        return None
    return info.src_ip, info.src_mac.lower()
