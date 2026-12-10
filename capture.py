"""Packet sources: live tshark capture, offline pcap analysis and a demo generator.

All sources turn packets into the same normalized dict and hand them to
``DetectionEngine.process``.
"""

from __future__ import annotations

import os
import random
import re
import shutil
import subprocess
import threading
import time

FIELDS = (
    "frame.time_epoch",      # 0
    "frame.len",             # 1
    "ip.src",                # 2
    "ip.dst",                # 3
    "ipv6.src",              # 4
    "ipv6.dst",              # 5
    "ip.flags.df",           # 6
    "tcp.srcport",           # 7
    "tcp.dstport",           # 8
    "tcp.flags",             # 9
    "tcp.window_size_value", # 10
    "tcp.len",               # 11
    "udp.srcport",           # 12
    "udp.dstport",           # 13
    "udp.length",            # 14
    "icmp.type",             # 15
    "icmp.code",             # 16
    "arp.opcode",            # 17
    "arp.src.proto_ipv4",    # 18
    "arp.dst.proto_ipv4",    # 19
    "_ws.col.Protocol",      # 20
    "data.data",             # 21
    "icmpv6.type",           # 22
)


def find_tshark(preferred: str | None = None) -> str | None:
    candidates = [preferred, os.environ.get("TSHARK"), "tshark",
                  r"C:\Program Files\Wireshark\tshark.exe",
                  r"C:\Program Files (x86)\Wireshark\tshark.exe",
                  "/usr/bin/tshark", "/usr/local/bin/tshark",
                  "/Applications/Wireshark.app/Contents/MacOS/tshark"]
    for c in candidates:
        if not c:
            continue
        path = shutil.which(c) or (c if os.path.isfile(c) else None)
        if path:
            return path
    return None


def tshark_command(tshark: str, *, interface: str | None = None, read_file: str | None = None,
                   capture_filter: str = "") -> list[str]:
    cmd = [tshark, "-l", "-n"]
    if read_file:
        cmd += ["-r", read_file]
    else:
        cmd += ["-i", interface]
        if capture_filter:
            cmd += ["-f", capture_filter]
    cmd += ["-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    return cmd


def _int(value: str, base: int = 10):
    if not value:
        return None
    try:
        return int(value, 0) if value.startswith("0x") else int(value, base)
    except ValueError:
        return None


def parse_line(line: str) -> dict | None:
    f = line.rstrip("\r\n").split("\t")
    if len(f) < len(FIELDS):
        f += [""] * (len(FIELDS) - len(f))
    try:
        ts = float(f[0])
    except ValueError:
        return None

    src = f[2] or f[4]
    dst = f[3] or f[5]
    proto_col = f[20] or "?"
    pkt = {
        "ts": ts,
        "length": _int(f[1]) or 0,
        "src": src,
        "dst": dst,
        "sport": None,
        "dport": None,
        "flags": None,
        "proto": proto_col,
        "proto_l4": "other",
        "df": f[6] in ("1", "True", "true"),
    }

    if f[8]:
        pkt.update(proto_l4="tcp", sport=_int(f[7]), dport=_int(f[8]), flags=_int(f[9], 16),
                   win=_int(f[10]), tcp_len=_int(f[11]) or 0)
    elif f[13]:
        pkt.update(proto_l4="udp", sport=_int(f[12]), dport=_int(f[13]), udp_len=_int(f[14]),
                   data=f[21].replace(":", "")[:12])
    elif f[15]:
        pkt.update(proto_l4="icmp", icmp_type=_int(f[15]), icmp_code=_int(f[16]))
    elif f[22]:
        pkt.update(proto_l4="icmpv6", icmp_type=_int(f[22]))
    elif f[17]:
        pkt.update(proto_l4="arp", arp_op=_int(f[17]), src=f[18], dst=f[19], proto="ARP")

    pkt["info"] = describe(pkt)
    return pkt


FLAG_NAMES = [(0x80, "CWR"), (0x40, "ECE"), (0x20, "URG"), (0x10, "ACK"),
              (0x08, "PSH"), (0x04, "RST"), (0x02, "SYN"), (0x01, "FIN")]


def flag_text(flags: int | None) -> str:
    if flags is None:
        return ""
    names = [n for bit, n in FLAG_NAMES if flags & bit]
    return ",".join(reversed(names)) or "NONE"


def describe(pkt: dict) -> str:
    l4 = pkt["proto_l4"]
    if l4 == "tcp":
        return f"{pkt['sport']} → {pkt['dport']} [{flag_text(pkt['flags'])}] win={pkt.get('win')}"
    if l4 == "udp":
        return f"{pkt['sport']} → {pkt['dport']} len={pkt.get('udp_len')}"
    if l4 in ("icmp", "icmpv6"):
        return f"type={pkt.get('icmp_type')} code={pkt.get('icmp_code', '')}"
    if l4 == "arp":
        return f"who-has {pkt['dst']} tell {pkt['src']}" if pkt.get("arp_op") == 1 else f"{pkt['src']} is-at"
    return ""


class CaptureManager:
    """Runs exactly one packet source at a time in a background thread."""

    def __init__(self, engine, tshark: str | None = None):
        self.engine = engine
        self.tshark_pref = tshark
        self.thread: threading.Thread | None = None
        self.process: subprocess.Popen | None = None
        self.stop_event = threading.Event()
        self.mode = "idle"
        self.source = ""
        self.error = ""
        self.started_at: float | None = None
        self.lock = threading.Lock()

    # ------------------------------------------------------------- status
    @property
    def tshark(self) -> str | None:
        return find_tshark(self.tshark_pref)

    def status(self) -> dict:
        running = bool(self.thread and self.thread.is_alive())
        return {
            "running": running,
            "mode": self.mode if running else "idle",
            "last_mode": self.mode,
            "source": self.source,
            "error": self.error,
            "started_at": self.started_at,
            "tshark": self.tshark,
        }

    def list_interfaces(self) -> list[dict]:
        tshark = self.tshark
        if not tshark:
            raise RuntimeError("tshark not found. Install Wireshark (with Npcap on Windows) and make sure tshark is on PATH.")
        out = subprocess.run([tshark, "-D"], capture_output=True, text=True, timeout=20)
        if out.returncode != 0:
            raise RuntimeError(out.stderr.strip() or "tshark -D failed")
        interfaces = []
        for line in out.stdout.splitlines():
            m = re.match(r"\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?", line)
            if m:
                interfaces.append({"index": m.group(1), "name": m.group(2), "description": m.group(3) or m.group(2)})
        return interfaces

    # ------------------------------------------------------------ control
    def _launch(self, mode: str, source: str, target, *args) -> None:
        with self.lock:
            self.stop()
            self.stop_event.clear()
            self.mode, self.source, self.error = mode, source, ""
            self.started_at = time.time()
            self.thread = threading.Thread(target=target, args=args, daemon=True)
            self.thread.start()

    def start_live(self, interface: str, capture_filter: str = "") -> None:
        tshark = self.tshark
        if not tshark:
            raise RuntimeError("tshark not found. Install Wireshark (with Npcap on Windows) and make sure tshark is on PATH.")
        cmd = tshark_command(tshark, interface=interface, capture_filter=capture_filter)
        self._launch("live", interface, self._run_tshark, cmd)

    def start_file(self, path: str, display_name: str, delete_after: bool = False) -> None:
        tshark = self.tshark
        if not tshark:
            raise RuntimeError("tshark not found. Install Wireshark to analyze pcap files.")
        cmd = tshark_command(tshark, read_file=path)
        self._launch("pcap", display_name, self._run_file, cmd, path if delete_after else None)

    def _run_file(self, cmd: list[str], delete_path: str | None) -> None:
        try:
            self._run_tshark(cmd)
        finally:
            if delete_path:  # uploaded captures hold private traffic: don't leave them in temp
                try:
                    os.remove(delete_path)
                except OSError:
                    pass

    def start_demo(self) -> None:
        self._launch("demo", "simulated traffic", self._run_demo)

    def stop(self) -> None:
        self.stop_event.set()
        proc = self.process
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        if self.thread and self.thread.is_alive() and self.thread is not threading.current_thread():
            self.thread.join(timeout=3)

    # ------------------------------------------------------------ workers
    def _run_tshark(self, cmd: list[str]) -> None:
        try:
            flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            self.process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                            encoding="utf-8", errors="replace", bufsize=1, creationflags=flags)
        except OSError as exc:
            self.error = f"Could not start tshark: {exc}"
            return
        stderr_lines: list[str] = []

        def drain_stderr():
            for line in self.process.stderr:
                line = line.strip()
                if line and not line.startswith("Capturing on") and "packets captured" not in line:
                    stderr_lines.append(line)

        threading.Thread(target=drain_stderr, daemon=True).start()
        for line in self.process.stdout:
            if self.stop_event.is_set():
                break
            pkt = parse_line(line)
            if pkt:
                self.engine.process(pkt)
        code = self.process.wait()
        if code not in (0, None) and not self.stop_event.is_set():
            self.error = " ".join(stderr_lines[-3:]) or f"tshark exited with code {code}"

    def _run_demo(self) -> None:
        DemoTraffic(self.engine, self.stop_event).run()


class DemoTraffic:
    """Synthetic traffic so the dashboard can be tried without capture rights.

    Produces background LAN traffic and, on a loop, the scan patterns the
    engine detects. All of it is clearly labelled as demo mode in the UI.
    """

    LAN = [f"192.168.1.{i}" for i in (1, 10, 12, 15, 20, 33, 41, 57)]
    WEB = ["142.250.183.14", "151.101.1.69", "104.16.132.229", "52.95.120.34", "20.42.65.92"]

    def __init__(self, engine, stop_event: threading.Event):
        self.engine = engine
        self.stop = stop_event

    def emit(self, **kw) -> None:
        pkt = {"ts": time.time(), "length": kw.pop("length", 60), "sport": None, "dport": None, "flags": None,
               "df": False, "proto_l4": "other", **kw}
        pkt.setdefault("proto", pkt["proto_l4"].upper())
        pkt["info"] = describe(pkt)
        self.engine.process(pkt)

    def tcp(self, src, dst, dport, flags, win=64240, sport=None, length=66, proto="TCP", tcp_len=0, df=True):
        self.emit(src=src, dst=dst, proto_l4="tcp", sport=sport or random.randint(40000, 65000), dport=dport,
                  flags=flags, win=win, tcp_len=tcp_len, length=length, proto=proto, df=df)

    def background(self, n: int) -> None:
        for _ in range(n):
            client, server = random.choice(self.LAN[1:]), random.choice(self.WEB)
            r = random.random()
            if r < 0.55:
                size = random.randint(54, 1514)
                self.tcp(client, server, 443, 0x18, length=size, proto="TLSv1.3", tcp_len=max(0, size - 54))
                self.tcp(server, client, random.randint(40000, 65000), 0x10, sport=443, length=60)
            elif r < 0.7:
                self.emit(src=client, dst="192.168.1.1", proto_l4="udp", sport=random.randint(40000, 65000),
                          dport=53, udp_len=40, proto="DNS", length=80)
            elif r < 0.8:
                self.tcp(client, server, 443, 0x02, proto="TCP")
            elif r < 0.9:
                self.emit(src=client, dst="224.0.0.251", proto_l4="udp", sport=5353, dport=5353, udp_len=90,
                          proto="MDNS", length=120)
            else:
                self.tcp(client, server, 80, 0x18, length=400, proto="HTTP", tcp_len=346)

    def sleep(self, seconds: float) -> bool:
        return self.stop.wait(seconds)

    def run(self) -> None:
        scenarios = [self.syn_scan, self.ping_sweep, self.xmas_scan, self.os_scan, self.udp_scan,
                     self.null_fin_scan, self.arp_sweep, self.ack_scan]
        i = 0
        while not self.stop.is_set():
            # a few seconds of normal traffic
            for _ in range(6):
                self.background(random.randint(15, 40))
                if self.sleep(0.5):
                    return
            scenarios[i % len(scenarios)]()
            i += 1

    def _paced(self, items, fn, per_tick=8, delay=0.15) -> None:
        for idx, item in enumerate(items):
            fn(item)
            if idx % per_tick == 0:
                self.background(3)
                if self.sleep(delay):
                    return

    PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443]

    def syn_scan(self):  # nmap -sS 192.168.1.10
        self._paced(self.PORTS, lambda p: self.tcp("192.168.1.66", "192.168.1.10", p, 0x02, win=1024, length=58, df=False))

    def xmas_scan(self):  # nmap -sX
        self._paced(self.PORTS[:10], lambda p: self.tcp("10.0.0.23", "192.168.1.20", p, 0x29, win=1024, length=54, df=False))

    def null_fin_scan(self):  # nmap -sN then -sF
        self._paced(self.PORTS[:8], lambda p: self.tcp("172.16.4.9", "192.168.1.12", p, 0x00, win=1024, length=54, df=False))
        self._paced(self.PORTS[8:16], lambda p: self.tcp("172.16.4.9", "192.168.1.12", p, 0x01, win=1024, length=54, df=False))

    def ack_scan(self):  # nmap -sA
        self._paced(self.PORTS, lambda p: self.tcp("198.51.100.7", "192.168.1.15", p, 0x10, win=1024, length=54, df=False))

    def udp_scan(self):  # nmap -sU
        ports = [7, 9, 17, 19, 49, 53, 67, 68, 69, 111, 123, 137, 138, 161, 162, 500, 514, 520, 1900, 4500]

        def probe(p):
            self.emit(src="192.168.1.77", dst="192.168.1.33", proto_l4="udp", sport=53211, dport=p, udp_len=8,
                      proto="UDP", length=42)
            self.emit(src="192.168.1.33", dst="192.168.1.77", proto_l4="icmp", icmp_type=3, icmp_code=3,
                      proto="ICMP", length=70)
        self._paced(ports, probe)

    def ping_sweep(self):  # nmap -sn 192.168.1.0/24 (from outside the LAN segment)
        self._paced(range(100, 130), lambda h: self.emit(src="198.51.100.12", dst=f"192.168.1.{h}", proto_l4="icmp",
                                                         icmp_type=8, icmp_code=0, proto="ICMP", length=42), per_tick=10)

    def arp_sweep(self):  # nmap -sn on the local segment uses ARP
        self._paced(range(150, 180), lambda h: self.emit(src="192.168.1.99", dst=f"192.168.1.{h}", proto_l4="arp",
                                                         arp_op=1, proto="ARP", length=42), per_tick=10)

    def os_scan(self):  # nmap -O
        src, dst = "203.0.113.50", "192.168.1.41"
        for w in (1, 63, 4, 4, 16, 512):
            self.tcp(src, dst, 22, 0x02, win=w, length=74, df=False)
        self.emit(src=src, dst=dst, proto_l4="icmp", icmp_type=8, icmp_code=9, proto="ICMP", length=162)
        self.tcp(src, dst, 22, 0xC2, win=3, length=66)          # ECN probe
        self.tcp(src, dst, 22, 0x00, win=128, length=74)        # T2
        self.tcp(src, dst, 22, 0x2B, win=256, length=74, df=False)  # T3
        self.emit(src=src, dst=dst, proto_l4="udp", sport=45123, dport=40125, udp_len=308, data="434343434343",
                  proto="UDP", length=342)
