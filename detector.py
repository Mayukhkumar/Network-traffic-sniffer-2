"""Scan / suspicious-traffic detection engine.

Every packet (a normalized dict, see ``capture.parse_line``) is fed to
``DetectionEngine.process``. The engine keeps sliding-window state per source
IP and raises alerts when traffic matches the patterns that Nmap-style scans
leave on the wire:

  -sS / -sT  TCP SYN / connect port scan  many distinct ports on one host
  -sN        NULL scan                    TCP packets with no flags set
  -sF        FIN scan                     TCP FIN only
  -sX        Xmas scan                    TCP FIN+PSH+URG
  -sA        ACK scan                     bare ACKs to many ports
  -sM        Maimon scan                  TCP FIN+ACK to many ports
  -sU        UDP scan                     many distinct UDP ports on one host
  -sn        host discovery / ping sweep  ICMP echo / timestamp / ARP to many hosts
  -O         OS fingerprinting            Nmap's odd TCP/ICMP/UDP probe set

plus the two heuristics from the original CLI sniffer (request burst and
shared-port probe). All of these are heuristics, not proof of malice.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field

# TCP flag bits
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80

SCAN_TYPES = {
    "syn_scan":      {"label": "TCP SYN/Connect port scan", "flag": "-sS/-sT", "severity": "high"},
    "null_scan":     {"label": "TCP NULL scan",             "flag": "-sN",     "severity": "high"},
    "fin_scan":      {"label": "TCP FIN scan",              "flag": "-sF",     "severity": "high"},
    "xmas_scan":     {"label": "TCP Xmas scan",             "flag": "-sX",     "severity": "high"},
    "maimon_scan":   {"label": "TCP Maimon scan",           "flag": "-sM",     "severity": "high"},
    "ack_scan":      {"label": "TCP ACK scan",              "flag": "-sA",     "severity": "medium"},
    "udp_scan":      {"label": "UDP port scan",             "flag": "-sU",     "severity": "medium"},
    "icmp_sweep":    {"label": "ICMP ping sweep",           "flag": "-sn",     "severity": "medium"},
    "arp_sweep":     {"label": "ARP host discovery",        "flag": "-sn/-PR", "severity": "medium"},
    "os_detect":     {"label": "OS fingerprinting probes",  "flag": "-O",      "severity": "critical"},
    "request_burst": {"label": "Request burst / flood",     "flag": "flood",   "severity": "medium"},
    "shared_port":   {"label": "Many sources on one port",  "flag": "dist.",   "severity": "low"},
}

SEVERITY_SCORE = {"low": 5, "medium": 15, "high": 30, "critical": 45}

# Nmap OS detection sends SYNs with these unusual window sizes (probes 1-6)
NMAP_OS_SYN_WINDOWS = {1, 4, 16, 63, 512}

DEFAULT_SETTINGS = {
    "window": 15.0,             # seconds of history used by every detector
    "port_threshold": 15,       # distinct ports on one host  -> port scan
    "stealth_threshold": 5,     # distinct ports for NULL/FIN/Xmas/Maimon (rare in normal traffic)
    "sweep_threshold": 10,      # distinct hosts pinged / ARPed -> sweep
    "os_signal_threshold": 2,   # distinct OS-probe signatures -> -O
    "request_threshold": 120,   # SYN/UDP packets src->dst:port per window -> burst
    "source_threshold": 8,      # distinct sources -> one dst:port per window
    "cooldown": 30.0,           # seconds between repeat alerts of the same kind
}


LOCAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8",
    "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128")]


def is_private(ip: str) -> bool:
    """True for LAN / link-local / loopback addresses (not documentation ranges)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in LOCAL_NETS if net.version == addr.version)


def is_multicast_or_broadcast(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_multicast or ip.endswith(".255") or ip == "255.255.255.255"


@dataclass
class Host:
    ip: str
    first_seen: float
    last_seen: float
    packets: int = 0
    bytes: int = 0
    targets: set = field(default_factory=set)
    tags: dict = field(default_factory=dict)  # scan_type -> count
    score: int = 0
    label: str = ""  # "", "trusted", "flagged"

    def to_dict(self) -> dict:
        tags = [
            {"type": t, "count": c, **SCAN_TYPES[t]}
            for t, c in sorted(self.tags.items(), key=lambda kv: -SEVERITY_SCORE[SCAN_TYPES[kv[0]]["severity"]])
        ]
        if self.label == "trusted":
            status = "trusted"
        elif self.label == "flagged" or self.score >= 60:
            status = "malicious"
        elif self.score > 0:
            status = "suspicious"
        else:
            status = "normal"
        return {
            "ip": self.ip,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "packets": self.packets,
            "bytes": self.bytes,
            "targets": len(self.targets),
            "tags": tags,
            "score": min(self.score, 100),
            "status": status,
            "label": self.label,
            "private": is_private(self.ip),
        }


class DetectionEngine:
    def __init__(self, settings: dict | None = None):
        self.lock = threading.RLock()
        self.settings = dict(DEFAULT_SETTINGS)
        if settings:
            self.settings.update(settings)
        self.labels: dict[str, str] = {}
        self.reset()

    # ------------------------------------------------------------------ state
    def reset(self) -> None:
        with self.lock:
            self.packet_seq = 0
            self.alert_seq = 0
            self.packets: deque[dict] = deque(maxlen=500)
            self.alerts: deque[dict] = deque(maxlen=1000)
            self.hosts: dict[str, Host] = {}
            self.protocols: dict[str, int] = defaultdict(int)
            self.total_bytes = 0
            self.started = time.time()
            self.pps: deque[tuple[int, int]] = deque(maxlen=120)  # (second, packets)
            # distinct-target windows: key -> {target: last_ts}
            self.distinct: dict[tuple, dict] = defaultdict(dict)
            # count windows: key -> deque[ts]
            self.counts: dict[tuple, deque] = defaultdict(deque)
            self.last_alert: dict[tuple, float] = {}
            self.icmp_unreach: dict[tuple, int] = defaultdict(int)  # (scanner, target) -> count

    def update_settings(self, new: dict) -> dict:
        with self.lock:
            for key, value in new.items():
                if key in DEFAULT_SETTINGS:
                    value = float(value) if isinstance(DEFAULT_SETTINGS[key], float) else int(value)
                    if value <= 0:
                        raise ValueError(f"{key} must be greater than 0")
                    self.settings[key] = value
            return dict(self.settings)

    def set_label(self, ip: str, label: str) -> None:
        with self.lock:
            if label:
                self.labels[ip] = label
            else:
                self.labels.pop(ip, None)
            if ip in self.hosts:
                self.hosts[ip].label = label

    # -------------------------------------------------------------- helpers
    def _host(self, ip: str, ts: float) -> Host:
        host = self.hosts.get(ip)
        if host is None:
            host = Host(ip=ip, first_seen=ts, last_seen=ts, label=self.labels.get(ip, ""))
            self.hosts[ip] = host
        return host

    def _distinct(self, key: tuple, target, ts: float, threshold: int) -> int:
        """Record ``target`` under ``key``; return the distinct count if it reached threshold, else 0."""
        bucket = self.distinct[key]
        bucket[target] = ts
        if len(bucket) < threshold:
            return 0
        cutoff = ts - self.settings["window"]
        for t, seen in list(bucket.items()):
            if seen < cutoff:
                del bucket[t]
        return len(bucket) if len(bucket) >= threshold else 0

    def _count(self, key: tuple, ts: float) -> int:
        window = self.counts[key]
        cutoff = ts - self.settings["window"]
        while window and window[0] < cutoff:
            window.popleft()
        window.append(ts)
        return len(window)

    def _alert(self, scan_type: str, src: str, dst: str, ts: float, detail: str, evidence: list | None = None) -> None:
        key = (scan_type, src, dst)
        if ts - self.last_alert.get(key, float("-inf")) < self.settings["cooldown"]:
            return
        self.last_alert[key] = ts
        meta = SCAN_TYPES[scan_type]
        host = self._host(src, ts)
        host.tags[scan_type] = host.tags.get(scan_type, 0) + 1
        host.score += SEVERITY_SCORE[meta["severity"]]
        self.alert_seq += 1
        self.alerts.append({
            "id": self.alert_seq,
            "ts": ts,
            "type": scan_type,
            "label": meta["label"],
            "flag": meta["flag"],
            "severity": meta["severity"],
            "src": src,
            "dst": dst,
            "detail": detail,
            "evidence": (evidence or [])[:12],
            "trusted": host.label == "trusted",
        })

    # ------------------------------------------------------------- pipeline
    def process(self, pkt: dict) -> None:
        with self.lock:
            self._record(pkt)
            self._detect(pkt)
            if self.packet_seq % 5000 == 0:
                self._gc(pkt["ts"])

    def _record(self, pkt: dict) -> None:
        ts, src, dst = pkt["ts"], pkt["src"], pkt["dst"]
        self.packet_seq += 1
        pkt["id"] = self.packet_seq
        self.packets.append(pkt)
        self.protocols[pkt["proto"]] += 1
        self.total_bytes += pkt["length"]

        second = int(time.time())
        if self.pps and self.pps[-1][0] == second:
            self.pps[-1] = (second, self.pps[-1][1] + 1)
        else:
            self.pps.append((second, 1))

        if src:
            host = self._host(src, ts)
            host.last_seen = ts
            host.packets += 1
            host.bytes += pkt["length"]
            if dst:
                host.targets.add(dst)
                if len(host.targets) > 5000:  # bound memory
                    host.targets.clear()

    def _detect(self, pkt: dict) -> None:
        s = self.settings
        ts, src, dst = pkt["ts"], pkt["src"], pkt["dst"]
        if not src or not dst:
            return
        flags, dport, sport = pkt["flags"], pkt["dport"], pkt.get("sport")
        # A server answering from a well-known port to a client's ephemeral port
        # (HTTPS/DNS/QUIC replies, connection teardown) is not a probe.
        reply = sport is not None and dport is not None and sport < 1024 and dport >= 1024

        # ---------------------------------------------------------- TCP
        if flags is not None and dport is not None:
            core = flags & (FIN | SYN | RST | PSH | ACK | URG)
            stealth = None
            if core == 0:
                stealth = "null_scan"
            elif core == FIN:
                stealth = "fin_scan"
            elif core == FIN | PSH | URG:
                stealth = "xmas_scan"
            elif core == FIN | ACK and not pkt.get("tcp_len") and not reply and dport < 10000:
                # normal connection close is also FIN+ACK, but to one port per session
                stealth = "maimon_scan"

            if stealth:
                n = self._distinct((stealth, src, dst), dport, ts, s["stealth_threshold"])
                if n:
                    ports = sorted(self.distinct[(stealth, src, dst)])
                    self._alert(stealth, src, dst, ts,
                                f"{n} ports probed with {SCAN_TYPES[stealth]['label']} packets in {s['window']:g}s",
                                ports)

            elif core == SYN:
                n = self._distinct(("syn_scan", src, dst), dport, ts, s["port_threshold"])
                if n:
                    ports = sorted(self.distinct[("syn_scan", src, dst)])
                    nmap_sig = pkt.get("win") == 1024
                    detail = f"SYN to {n} distinct ports in {s['window']:g}s"
                    if nmap_sig:
                        detail += " (Nmap SYN signature: window 1024)"
                    self._alert("syn_scan", src, dst, ts, detail, ports)
                c = self._count(("burst", src, dst, dport), ts)
                if c >= s["request_threshold"]:
                    self._alert("request_burst", src, f"{dst}:{dport}", ts,
                                f"{c} TCP SYN packets to {dst}:{dport} in {s['window']:g}s")
                self._shared_port(pkt)

            elif core == ACK and not pkt.get("tcp_len") and not reply and dport < 10000:
                # bare ACKs to many ports with no payload; normal sessions reuse one port
                n = self._distinct(("ack_scan", src, dst), dport, ts, s["port_threshold"])
                if n:
                    ports = sorted(self.distinct[("ack_scan", src, dst)])
                    self._alert("ack_scan", src, dst, ts, f"Bare ACK to {n} distinct ports in {s['window']:g}s", ports)

            # OS fingerprinting signatures (nmap -O)
            sig = None
            if core == SYN and flags & (ECE | CWR) == (ECE | CWR):
                sig = "ECN SYN probe (SYN+ECE+CWR)"
            elif core == SYN | FIN | URG | PSH:
                sig = "T3 probe (SYN+FIN+URG+PSH)"
            elif core == SYN and pkt.get("win") in NMAP_OS_SYN_WINDOWS:
                sig = f"SYN probe with window {pkt.get('win')}"
            elif core == 0 and pkt.get("df"):
                sig = "T2 probe (NULL flags, DF set)"
            if sig:
                self._os_signal(src, dst, ts, sig)

        # ---------------------------------------------------------- UDP
        elif pkt["proto_l4"] == "udp" and dport is not None:
            if is_multicast_or_broadcast(dst) or reply or (sport == 443 or dport == 443):
                return  # replies and QUIC streams
            n = self._distinct(("udp_scan", src, dst), dport, ts, s["port_threshold"])
            if n:
                ports = sorted(self.distinct[("udp_scan", src, dst)])
                unreach = self.icmp_unreach.get((src, dst), 0)
                detail = f"UDP to {n} distinct ports in {s['window']:g}s"
                if unreach:
                    detail += f"; target answered {unreach} ICMP port-unreachable"
                self._alert("udp_scan", src, dst, ts, detail, ports)
            c = self._count(("burst", src, dst, dport), ts)
            if c >= s["request_threshold"]:
                self._alert("request_burst", src, f"{dst}:{dport}", ts,
                            f"{c} UDP packets to {dst}:{dport} in {s['window']:g}s")
            # nmap -O U1 probe: UDP to closed port, 300 bytes of 'C'
            if pkt.get("udp_len") == 308 and str(pkt.get("data", "")).startswith("434343"):
                self._os_signal(src, dst, ts, "U1 probe (300 x 'C' UDP payload)")
            self._shared_port(pkt)

        # ---------------------------------------------------------- ICMP
        elif pkt["proto_l4"] == "icmp":
            itype, icode = pkt.get("icmp_type"), pkt.get("icmp_code")
            if itype in (8, 13, 17):  # echo, timestamp, address-mask request
                n = self._distinct(("icmp_sweep", src), dst, ts, s["sweep_threshold"])
                if n:
                    hosts = sorted(self.distinct[("icmp_sweep", src)])
                    kind = {8: "echo", 13: "timestamp", 17: "address-mask"}[itype]
                    self._alert("icmp_sweep", src, "network", ts,
                                f"ICMP {kind} requests to {n} hosts in {s['window']:g}s", hosts)
                if itype == 8 and icode == 9:
                    self._os_signal(src, dst, ts, "IE probe (ICMP echo, code 9)")
            elif itype == 3 and icode == 3:
                # port unreachable from dst back to the scanner
                self.icmp_unreach[(dst, src)] += 1

        # ---------------------------------------------------------- ARP
        elif pkt["proto_l4"] == "arp" and pkt.get("arp_op") == 1:
            if src == dst:  # gratuitous ARP
                return
            n = self._distinct(("arp_sweep", src), dst, ts, s["sweep_threshold"] * 2)
            if n:
                hosts = sorted(self.distinct[("arp_sweep", src)])
                self._alert("arp_sweep", src, "LAN", ts, f"ARP who-has for {n} hosts in {s['window']:g}s", hosts)

    def _os_signal(self, src: str, dst: str, ts: float, signature: str) -> None:
        n = self._distinct(("os_detect", src, dst), signature, ts, self.settings["os_signal_threshold"])
        if n:
            sigs = sorted(self.distinct[("os_detect", src, dst)])
            self._alert("os_detect", src, dst, ts, f"{n} distinct Nmap OS-detection probe signatures", sigs)

    def _shared_port(self, pkt: dict) -> None:
        dst, dport = pkt["dst"], pkt["dport"]
        if is_multicast_or_broadcast(dst):
            return
        n = self._distinct(("shared", dst, dport), pkt["src"], pkt["ts"], self.settings["source_threshold"])
        if n:
            sources = sorted(self.distinct[("shared", dst, dport)])
            # attribute to every source involved
            for source in sources[:20]:
                self._alert("shared_port", source, f"{dst}:{dport}", pkt["ts"],
                            f"{n} different sources hit {dst}:{dport} in {self.settings['window']:g}s", sources)

    def _gc(self, ts: float) -> None:
        cutoff = ts - self.settings["window"]
        for key, bucket in list(self.distinct.items()):
            for t, seen in list(bucket.items()):
                if seen < cutoff:
                    del bucket[t]
            if not bucket:
                del self.distinct[key]
        for key, window in list(self.counts.items()):
            while window and window[0] < cutoff:
                window.popleft()
            if not window:
                del self.counts[key]
        for key, when in list(self.last_alert.items()):
            if when < cutoff - self.settings["cooldown"]:
                del self.last_alert[key]

    # --------------------------------------------------------------- export
    def snapshot(self, packet_since: int = 0, alert_since: int = 0) -> dict:
        with self.lock:
            packets = [p for p in self.packets if p["id"] > packet_since][-200:]
            alerts = [a for a in self.alerts if a["id"] > alert_since]
            hosts = [h.to_dict() for h in self.hosts.values()]
            flagged = sorted((h for h in hosts if h["status"] in ("suspicious", "malicious") or h["label"]),
                             key=lambda h: (-h["score"], -h["last_seen"]))
            talkers = sorted(hosts, key=lambda h: -h["packets"])[:15]
            now = int(time.time())
            pps_map = dict(self.pps)
            pps = [pps_map.get(sec, 0) for sec in range(now - 59, now + 1)]
            sev_counts = defaultdict(int)
            for a in self.alerts:
                sev_counts[a["severity"]] += 1
            type_counts = defaultdict(int)
            for a in self.alerts:
                type_counts[a["flag"]] += 1
            return {
                "packet_seq": self.packet_seq,
                "alert_seq": self.alert_seq,
                "packets": packets,
                "alerts": alerts,
                "suspicious": flagged[:100],
                "talkers": talkers,
                "stats": {
                    "packets": self.packet_seq,
                    "bytes": self.total_bytes,
                    "hosts": len(self.hosts),
                    "alerts": len(self.alerts),
                    "suspicious_hosts": sum(1 for h in hosts if h["status"] in ("suspicious", "malicious")),
                    "malicious_hosts": sum(1 for h in hosts if h["status"] == "malicious"),
                    "protocols": dict(sorted(self.protocols.items(), key=lambda kv: -kv[1])[:8]),
                    "severity": dict(sev_counts),
                    "scan_types": dict(type_counts),
                    "pps": pps,
                },
                "settings": dict(self.settings),
            }

    def all_alerts(self) -> list[dict]:
        with self.lock:
            return list(self.alerts)
