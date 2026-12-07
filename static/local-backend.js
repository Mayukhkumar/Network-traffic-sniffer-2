/*
 * Browser-only backend for the hosted (GitHub Pages) version.
 *
 * It mirrors the Flask API (app.py) and the detection engine (detector.py)
 * in JavaScript, so the dashboard runs with no server. It supports
 * demo traffic and in-browser .pcap / .pcapng analysis. Live capture is
 * impossible from a website, so it needs the local Python app.
 *
 * Loaded only by the root index.html; app.js uses window.localApi when it exists.
 */
"use strict";

(() => {
  // --------------------------------------------------------------- detector
  const FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10, URG = 0x20, ECE = 0x40, CWR = 0x80;

  const SCAN_TYPES = {
    syn_scan:      { label: "TCP SYN/Connect port scan", flag: "-sS/-sT", severity: "high" },
    null_scan:     { label: "TCP NULL scan",             flag: "-sN",     severity: "high" },
    fin_scan:      { label: "TCP FIN scan",              flag: "-sF",     severity: "high" },
    xmas_scan:     { label: "TCP Xmas scan",             flag: "-sX",     severity: "high" },
    maimon_scan:   { label: "TCP Maimon scan",           flag: "-sM",     severity: "high" },
    ack_scan:      { label: "TCP ACK scan",              flag: "-sA",     severity: "medium" },
    udp_scan:      { label: "UDP port scan",             flag: "-sU",     severity: "medium" },
    icmp_sweep:    { label: "ICMP ping sweep",           flag: "-sn",     severity: "medium" },
    arp_sweep:     { label: "ARP host discovery",        flag: "-sn/-PR", severity: "medium" },
    os_detect:     { label: "OS fingerprinting probes",  flag: "-O",      severity: "critical" },
    request_burst: { label: "Request burst / flood",     flag: "flood",   severity: "medium" },
    shared_port:   { label: "Many sources on one port",  flag: "dist.",   severity: "low" },
  };
  const SEVERITY_SCORE = { low: 5, medium: 15, high: 30, critical: 45 };
  const NMAP_OS_SYN_WINDOWS = new Set([1, 4, 16, 63, 512]);
  const DEFAULT_SETTINGS = {
    window: 15.0, port_threshold: 15, stealth_threshold: 5, sweep_threshold: 10,
    os_signal_threshold: 2, request_threshold: 120, source_threshold: 8, cooldown: 30.0,
  };

  function ipv4ToInt(ip) {
    const p = ip.split(".").map(Number);
    if (p.length !== 4 || p.some((n) => !(n >= 0 && n <= 255))) return null;
    return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
  }
  const LOCAL_V4 = [["10.0.0.0", 8], ["172.16.0.0", 12], ["192.168.0.0", 16], ["169.254.0.0", 16], ["127.0.0.0", 8], ["100.64.0.0", 10]]
    .map(([net, bits]) => [ipv4ToInt(net), bits]);
  function isPrivate(ip) {
    if (ip.includes(":")) {
      const l = ip.toLowerCase();
      return l === "::1" || /^f[cd]/.test(l) || /^fe[89ab]/.test(l);
    }
    const n = ipv4ToInt(ip);
    if (n === null) return false;
    return LOCAL_V4.some(([net, bits]) => (n >>> (32 - bits)) === (net >>> (32 - bits)));
  }
  function isMulticastOrBroadcast(ip) {
    if (ip.includes(":")) return ip.toLowerCase().startsWith("ff");
    const first = Number(ip.split(".")[0]);
    return (first >= 224 && first <= 239) || ip.endsWith(".255");
  }
  const sortTargets = (arr) => arr.sort((a, b) => (typeof a === "number" && typeof b === "number" ? a - b : String(a).localeCompare(String(b), undefined, { numeric: true })));

  class Engine {
    constructor() { this.settings = { ...DEFAULT_SETTINGS }; this.labels = new Map(); this.reset(); }

    reset() {
      this.packetSeq = 0; this.alertSeq = 0;
      this.packets = []; this.alerts = [];
      this.hosts = new Map(); this.protocols = new Map(); this.totalBytes = 0;
      this.pps = []; this.distinct = new Map(); this.counts = new Map();
      this.lastAlert = new Map(); this.icmpUnreach = new Map();
    }

    updateSettings(body) {
      for (const [k, v] of Object.entries(body)) {
        if (!(k in DEFAULT_SETTINGS)) continue;
        const n = Number(v);
        if (!(n > 0)) throw new Error(`${k} must be greater than 0`);
        this.settings[k] = Number.isInteger(DEFAULT_SETTINGS[k]) && k !== "window" && k !== "cooldown" ? Math.trunc(n) : n;
      }
      return { ...this.settings };
    }

    setLabel(ip, label) {
      if (label) this.labels.set(ip, label); else this.labels.delete(ip);
      const h = this.hosts.get(ip);
      if (h) h.label = label;
    }

    host(ip, ts) {
      let h = this.hosts.get(ip);
      if (!h) {
        h = { ip, first_seen: ts, last_seen: ts, packets: 0, bytes: 0, targets: new Set(), tags: new Map(), score: 0, label: this.labels.get(ip) || "" };
        this.hosts.set(ip, h);
      }
      return h;
    }

    bucket(key) {
      let b = this.distinct.get(key);
      if (!b) { b = new Map(); this.distinct.set(key, b); }
      return b;
    }

    distinctCount(key, target, ts, threshold) {
      const b = this.bucket(key);
      b.set(target, ts);
      if (b.size < threshold) return 0;
      const cutoff = ts - this.settings.window;
      for (const [t, seen] of b) if (seen < cutoff) b.delete(t);
      return b.size >= threshold ? b.size : 0;
    }

    count(key, ts) {
      let w = this.counts.get(key);
      if (!w) { w = []; this.counts.set(key, w); }
      const cutoff = ts - this.settings.window;
      let i = 0;
      while (i < w.length && w[i] < cutoff) i++;
      if (i) w.splice(0, i);
      w.push(ts);
      return w.length;
    }

    alert(type, src, dst, ts, detail, evidence = []) {
      const key = `${type}|${src}|${dst}`;
      if (ts - (this.lastAlert.get(key) ?? -Infinity) < this.settings.cooldown) return;
      this.lastAlert.set(key, ts);
      const meta = SCAN_TYPES[type];
      const h = this.host(src, ts);
      h.tags.set(type, (h.tags.get(type) || 0) + 1);
      h.score += SEVERITY_SCORE[meta.severity];
      this.alertSeq++;
      this.alerts.push({ id: this.alertSeq, ts, type, ...meta, src, dst, detail, evidence: evidence.slice(0, 12), trusted: h.label === "trusted" });
      if (this.alerts.length > 1000) this.alerts.shift();
    }

    process(pkt) {
      this.record(pkt);
      this.detect(pkt);
      if (this.packetSeq % 5000 === 0) this.gc(pkt.ts);
    }

    record(pkt) {
      this.packetSeq++;
      pkt.id = this.packetSeq;
      this.packets.push(pkt);
      if (this.packets.length > 500) this.packets.shift();
      this.protocols.set(pkt.proto, (this.protocols.get(pkt.proto) || 0) + 1);
      this.totalBytes += pkt.length;
      const sec = Math.floor(Date.now() / 1000);
      const last = this.pps[this.pps.length - 1];
      if (last && last[0] === sec) last[1]++; else { this.pps.push([sec, 1]); if (this.pps.length > 120) this.pps.shift(); }
      if (pkt.src) {
        const h = this.host(pkt.src, pkt.ts);
        h.last_seen = pkt.ts; h.packets++; h.bytes += pkt.length;
        if (pkt.dst) { h.targets.add(pkt.dst); if (h.targets.size > 5000) h.targets.clear(); }
      }
    }

    detect(pkt) {
      const s = this.settings;
      const { ts, src, dst, flags, dport, sport } = pkt;
      if (!src || !dst) return;
      const reply = sport != null && dport != null && sport < 1024 && dport >= 1024;
      const W = s.window;

      if (flags != null && dport != null) {
        const core = flags & (FIN | SYN | RST | PSH | ACK | URG);
        let stealth = null;
        if (core === 0) stealth = "null_scan";
        else if (core === FIN) stealth = "fin_scan";
        else if (core === (FIN | PSH | URG)) stealth = "xmas_scan";
        else if (core === (FIN | ACK) && !pkt.tcp_len && !reply && dport < 10000) stealth = "maimon_scan";

        if (stealth) {
          const key = `${stealth}|${src}|${dst}`;
          const n = this.distinctCount(key, dport, ts, s.stealth_threshold);
          if (n) this.alert(stealth, src, dst, ts, `${n} ports probed with ${SCAN_TYPES[stealth].label} packets in ${W}s`, sortTargets([...this.bucket(key).keys()]));
        } else if (core === SYN) {
          const key = `syn_scan|${src}|${dst}`;
          const n = this.distinctCount(key, dport, ts, s.port_threshold);
          if (n) {
            let detail = `SYN to ${n} distinct ports in ${W}s`;
            if (pkt.win === 1024) detail += " (Nmap SYN signature: window 1024)";
            this.alert("syn_scan", src, dst, ts, detail, sortTargets([...this.bucket(key).keys()]));
          }
          const c = this.count(`burst|${src}|${dst}|${dport}`, ts);
          if (c >= s.request_threshold) this.alert("request_burst", src, `${dst}:${dport}`, ts, `${c} TCP SYN packets to ${dst}:${dport} in ${W}s`);
          this.sharedPort(pkt);
        } else if (core === ACK && !pkt.tcp_len && !reply && dport < 10000) {
          const key = `ack_scan|${src}|${dst}`;
          const n = this.distinctCount(key, dport, ts, s.port_threshold);
          if (n) this.alert("ack_scan", src, dst, ts, `Bare ACK to ${n} distinct ports in ${W}s`, sortTargets([...this.bucket(key).keys()]));
        }

        let sig = null;
        if (core === SYN && (flags & (ECE | CWR)) === (ECE | CWR)) sig = "ECN SYN probe (SYN+ECE+CWR)";
        else if (core === (SYN | FIN | URG | PSH)) sig = "T3 probe (SYN+FIN+URG+PSH)";
        else if (core === SYN && NMAP_OS_SYN_WINDOWS.has(pkt.win)) sig = `SYN probe with window ${pkt.win}`;
        else if (core === 0 && pkt.df) sig = "T2 probe (NULL flags, DF set)";
        if (sig) this.osSignal(src, dst, ts, sig);
      } else if (pkt.proto_l4 === "udp" && dport != null) {
        if (isMulticastOrBroadcast(dst) || reply || sport === 443 || dport === 443) return;
        const key = `udp_scan|${src}|${dst}`;
        const n = this.distinctCount(key, dport, ts, s.port_threshold);
        if (n) {
          const unreach = this.icmpUnreach.get(`${src}|${dst}`) || 0;
          let detail = `UDP to ${n} distinct ports in ${W}s`;
          if (unreach) detail += `; target answered ${unreach} ICMP port-unreachable`;
          this.alert("udp_scan", src, dst, ts, detail, sortTargets([...this.bucket(key).keys()]));
        }
        const c = this.count(`burst|${src}|${dst}|${dport}`, ts);
        if (c >= s.request_threshold) this.alert("request_burst", src, `${dst}:${dport}`, ts, `${c} UDP packets to ${dst}:${dport} in ${W}s`);
        if (pkt.udp_len === 308 && String(pkt.data || "").startsWith("434343")) this.osSignal(src, dst, ts, "U1 probe (300 x 'C' UDP payload)");
        this.sharedPort(pkt);
      } else if (pkt.proto_l4 === "icmp") {
        const t = pkt.icmp_type, c = pkt.icmp_code;
        if (t === 8 || t === 13 || t === 17) {
          const key = `icmp_sweep|${src}`;
          const n = this.distinctCount(key, dst, ts, s.sweep_threshold);
          if (n) {
            const kind = { 8: "echo", 13: "timestamp", 17: "address-mask" }[t];
            this.alert("icmp_sweep", src, "network", ts, `ICMP ${kind} requests to ${n} hosts in ${W}s`, sortTargets([...this.bucket(key).keys()]));
          }
          if (t === 8 && c === 9) this.osSignal(src, dst, ts, "IE probe (ICMP echo, code 9)");
        } else if (t === 3 && c === 3) {
          const k = `${dst}|${src}`;
          this.icmpUnreach.set(k, (this.icmpUnreach.get(k) || 0) + 1);
        }
      } else if (pkt.proto_l4 === "arp" && pkt.arp_op === 1) {
        if (src === dst) return;
        const key = `arp_sweep|${src}`;
        const n = this.distinctCount(key, dst, ts, s.sweep_threshold * 2);
        if (n) this.alert("arp_sweep", src, "LAN", ts, `ARP who-has for ${n} hosts in ${W}s`, sortTargets([...this.bucket(key).keys()]));
      }
    }

    osSignal(src, dst, ts, sig) {
      const key = `os_detect|${src}|${dst}`;
      const n = this.distinctCount(key, sig, ts, this.settings.os_signal_threshold);
      if (n) this.alert("os_detect", src, dst, ts, `${n} distinct Nmap OS-detection probe signatures`, sortTargets([...this.bucket(key).keys()]));
    }

    sharedPort(pkt) {
      const { dst, dport } = pkt;
      if (isMulticastOrBroadcast(dst)) return;
      const key = `shared|${dst}|${dport}`;
      const n = this.distinctCount(key, pkt.src, pkt.ts, this.settings.source_threshold);
      if (!n) return;
      const sources = sortTargets([...this.bucket(key).keys()]);
      for (const source of sources.slice(0, 20)) {
        this.alert("shared_port", source, `${dst}:${dport}`, pkt.ts, `${n} different sources hit ${dst}:${dport} in ${this.settings.window}s`, sources);
      }
    }

    gc(ts) {
      const cutoff = ts - this.settings.window;
      for (const [k, b] of this.distinct) { for (const [t, seen] of b) if (seen < cutoff) b.delete(t); if (!b.size) this.distinct.delete(k); }
      for (const [k, w] of this.counts) { while (w.length && w[0] < cutoff) w.shift(); if (!w.length) this.counts.delete(k); }
      for (const [k, when] of this.lastAlert) if (when < cutoff - this.settings.cooldown) this.lastAlert.delete(k);
    }

    hostDict(h) {
      const tags = [...h.tags.entries()]
        .sort((a, b) => SEVERITY_SCORE[SCAN_TYPES[b[0]].severity] - SEVERITY_SCORE[SCAN_TYPES[a[0]].severity])
        .map(([type, count]) => ({ type, count, ...SCAN_TYPES[type] }));
      const status = h.label === "trusted" ? "trusted" : (h.label === "flagged" || h.score >= 60) ? "malicious" : h.score > 0 ? "suspicious" : "normal";
      return { ip: h.ip, first_seen: h.first_seen, last_seen: h.last_seen, packets: h.packets, bytes: h.bytes,
               targets: h.targets.size, tags, score: Math.min(h.score, 100), status, label: h.label, private: isPrivate(h.ip) };
    }

    snapshot(packetSince, alertSince) {
      const hosts = [...this.hosts.values()].map((h) => this.hostDict(h));
      const flagged = hosts.filter((h) => h.status === "suspicious" || h.status === "malicious" || h.label)
        .sort((a, b) => b.score - a.score || b.last_seen - a.last_seen);
      const now = Math.floor(Date.now() / 1000);
      const ppsMap = new Map(this.pps);
      const pps = [];
      for (let sec = now - 59; sec <= now; sec++) pps.push(ppsMap.get(sec) || 0);
      const severity = {}, scanTypes = {};
      for (const a of this.alerts) { severity[a.severity] = (severity[a.severity] || 0) + 1; scanTypes[a.flag] = (scanTypes[a.flag] || 0) + 1; }
      return {
        packet_seq: this.packetSeq,
        alert_seq: this.alertSeq,
        packets: this.packets.filter((p) => p.id > packetSince).slice(-200),
        alerts: this.alerts.filter((a) => a.id > alertSince),
        suspicious: flagged.slice(0, 100),
        talkers: hosts.slice().sort((a, b) => b.packets - a.packets).slice(0, 15),
        stats: {
          packets: this.packetSeq, bytes: this.totalBytes, hosts: hosts.length, alerts: this.alerts.length,
          suspicious_hosts: hosts.filter((h) => h.status === "suspicious" || h.status === "malicious").length,
          malicious_hosts: hosts.filter((h) => h.status === "malicious").length,
          protocols: Object.fromEntries([...this.protocols.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8)),
          severity, scan_types: scanTypes, pps,
        },
        settings: { ...this.settings },
      };
    }
  }

  // ------------------------------------------------------- packet helpers
  const FLAG_NAMES = [[0x80, "CWR"], [0x40, "ECE"], [0x20, "URG"], [0x10, "ACK"], [0x08, "PSH"], [0x04, "RST"], [0x02, "SYN"], [0x01, "FIN"]];
  const flagText = (f) => (f == null ? "" : FLAG_NAMES.filter(([b]) => f & b).map(([, n]) => n).reverse().join(",") || "NONE");
  function describe(p) {
    switch (p.proto_l4) {
      case "tcp": return `${p.sport} → ${p.dport} [${flagText(p.flags)}] win=${p.win}`;
      case "udp": return `${p.sport} → ${p.dport} len=${p.udp_len}`;
      case "icmp": case "icmpv6": return `type=${p.icmp_type} code=${p.icmp_code ?? ""}`;
      case "arp": return p.arp_op === 1 ? `who-has ${p.dst} tell ${p.src}` : `${p.src} is-at`;
      default: return "";
    }
  }
  function makePacket(fields) {
    const p = { ts: Date.now() / 1000, length: 60, src: "", dst: "", sport: null, dport: null, flags: null, df: false, proto_l4: "other", ...fields };
    if (!p.proto) p.proto = p.proto_l4.toUpperCase();
    p.info = describe(p);
    return p;
  }

  // ---------------------------------------------------------- demo traffic
  const rand = (a, b) => a + Math.floor(Math.random() * (b - a + 1));
  const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];

  class Demo {
    constructor(engine, token) { this.e = engine; this.token = token; }
    LAN = [1, 10, 12, 15, 20, 33, 41, 57].map((i) => `192.168.1.${i}`);
    WEB = ["142.250.183.14", "151.101.1.69", "104.16.132.229", "52.95.120.34", "20.42.65.92"];
    PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443];

    emit(f) { this.e.process(makePacket(f)); }
    tcp(src, dst, dport, flags, o = {}) {
      this.emit({ src, dst, proto_l4: "tcp", sport: o.sport ?? rand(40000, 65000), dport, flags, win: o.win ?? 64240,
                  tcp_len: o.tcp_len ?? 0, length: o.length ?? 66, proto: o.proto ?? "TCP", df: o.df ?? true });
    }
    background(n) {
      for (let i = 0; i < n; i++) {
        const client = pick(this.LAN.slice(1)), server = pick(this.WEB), r = Math.random();
        if (r < 0.55) {
          const size = rand(54, 1514);
          this.tcp(client, server, 443, 0x18, { length: size, proto: "TLSv1.3", tcp_len: Math.max(0, size - 54) });
          this.tcp(server, client, rand(40000, 65000), 0x10, { sport: 443, length: 60 });
        } else if (r < 0.7) this.emit({ src: client, dst: "192.168.1.1", proto_l4: "udp", sport: rand(40000, 65000), dport: 53, udp_len: 40, proto: "DNS", length: 80 });
        else if (r < 0.8) this.tcp(client, server, 443, 0x02);
        else if (r < 0.9) this.emit({ src: client, dst: "224.0.0.251", proto_l4: "udp", sport: 5353, dport: 5353, udp_len: 90, proto: "MDNS", length: 120 });
        else this.tcp(client, server, 80, 0x18, { length: 400, proto: "HTTP", tcp_len: 346 });
      }
    }
    sleep(ms) { return new Promise((r) => setTimeout(r, ms)).then(() => this.token.stopped); }
    async paced(items, fn, perTick = 8, delay = 150) {
      let i = 0;
      for (const item of items) {
        fn(item);
        if (i++ % perTick === 0) { this.background(3); if (await this.sleep(delay)) return; }
      }
    }
    syn_scan() { return this.paced(this.PORTS, (p) => this.tcp("192.168.1.66", "192.168.1.10", p, 0x02, { win: 1024, length: 58, df: false })); }
    xmas_scan() { return this.paced(this.PORTS.slice(0, 10), (p) => this.tcp("10.0.0.23", "192.168.1.20", p, 0x29, { win: 1024, length: 54, df: false })); }
    async null_fin_scan() {
      await this.paced(this.PORTS.slice(0, 8), (p) => this.tcp("172.16.4.9", "192.168.1.12", p, 0x00, { win: 1024, length: 54, df: false }));
      await this.paced(this.PORTS.slice(8, 16), (p) => this.tcp("172.16.4.9", "192.168.1.12", p, 0x01, { win: 1024, length: 54, df: false }));
    }
    ack_scan() { return this.paced(this.PORTS, (p) => this.tcp("198.51.100.7", "192.168.1.15", p, 0x10, { win: 1024, length: 54, df: false })); }
    udp_scan() {
      const ports = [7, 9, 17, 19, 49, 53, 67, 68, 69, 111, 123, 137, 138, 161, 162, 500, 514, 520, 1900, 4500];
      return this.paced(ports, (p) => {
        this.emit({ src: "192.168.1.77", dst: "192.168.1.33", proto_l4: "udp", sport: 53211, dport: p, udp_len: 8, proto: "UDP", length: 42 });
        this.emit({ src: "192.168.1.33", dst: "192.168.1.77", proto_l4: "icmp", icmp_type: 3, icmp_code: 3, proto: "ICMP", length: 70 });
      });
    }
    ping_sweep() {
      const hosts = Array.from({ length: 30 }, (_, i) => 100 + i);
      return this.paced(hosts, (h) => this.emit({ src: "198.51.100.12", dst: `192.168.1.${h}`, proto_l4: "icmp", icmp_type: 8, icmp_code: 0, proto: "ICMP", length: 42 }), 10);
    }
    arp_sweep() {
      const hosts = Array.from({ length: 30 }, (_, i) => 150 + i);
      return this.paced(hosts, (h) => this.emit({ src: "192.168.1.99", dst: `192.168.1.${h}`, proto_l4: "arp", arp_op: 1, proto: "ARP", length: 42 }), 10);
    }
    os_scan() {
      const src = "203.0.113.50", dst = "192.168.1.41";
      for (const w of [1, 63, 4, 4, 16, 512]) this.tcp(src, dst, 22, 0x02, { win: w, length: 74, df: false });
      this.emit({ src, dst, proto_l4: "icmp", icmp_type: 8, icmp_code: 9, proto: "ICMP", length: 162 });
      this.tcp(src, dst, 22, 0xC2, { win: 3 });
      this.tcp(src, dst, 22, 0x00, { win: 128, length: 74 });
      this.tcp(src, dst, 22, 0x2B, { win: 256, length: 74, df: false });
      this.emit({ src, dst, proto_l4: "udp", sport: 45123, dport: 40125, udp_len: 308, data: "434343434343", proto: "UDP", length: 342 });
    }
    async run() {
      const scenarios = ["syn_scan", "ping_sweep", "xmas_scan", "os_scan", "udp_scan", "null_fin_scan", "arp_sweep", "ack_scan"];
      for (let i = 0; !this.token.stopped; i++) {
        for (let k = 0; k < 6; k++) { this.background(rand(15, 40)); if (await this.sleep(500)) return; }
        await this[scenarios[i % scenarios.length]]();
      }
    }
  }

  // ------------------------------------------------------- pcap / pcapng
  function portProto(l4, sport, dport) {
    const ports = [sport, dport];
    const has = (p) => ports.includes(p);
    if (l4 === "udp") {
      if (has(53)) return "DNS"; if (has(443)) return "QUIC"; if (has(5353)) return "MDNS"; if (has(67) || has(68)) return "DHCP";
      if (has(123)) return "NTP"; if (has(1900)) return "SSDP"; if (has(137) || has(138)) return "NBNS"; return "UDP";
    }
    if (has(443)) return "TLS"; if (has(80)) return "HTTP"; if (has(22)) return "SSH"; if (has(445)) return "SMB"; return "TCP";
  }
  const v4 = (dv, o) => `${dv.getUint8(o)}.${dv.getUint8(o + 1)}.${dv.getUint8(o + 2)}.${dv.getUint8(o + 3)}`;
  function v6(dv, o) {
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(dv.getUint16(o + i * 2).toString(16));
    // compress the longest zero run
    let best = [-1, 0], cur = [-1, 0];
    parts.forEach((p, i) => {
      if (p === "0") { if (cur[0] < 0) cur = [i, 0]; cur[1]++; if (cur[1] > best[1]) best = [...cur]; } else cur = [-1, 0];
    });
    if (best[1] > 1) { parts.splice(best[0], best[1], ""); if (best[0] === 0) parts.unshift(""); if (best[0] + best[1] === 8) parts.push(""); }
    return parts.join(":");
  }
  const hex = (dv, o, n) => Array.from({ length: Math.max(0, Math.min(n, dv.byteLength - o)) }, (_, i) => dv.getUint8(o + i).toString(16).padStart(2, "0")).join("");

  function parseL4(dv, o, end, proto, base) {
    if (proto === 6 && end - o >= 20) {
      const sport = dv.getUint16(o), dport = dv.getUint16(o + 2), hl = (dv.getUint8(o + 12) >> 4) * 4;
      return { ...base, proto_l4: "tcp", sport, dport, flags: dv.getUint8(o + 13), win: dv.getUint16(o + 14),
               tcp_len: Math.max(0, end - o - hl), proto: portProto("tcp", sport, dport) };
    }
    if (proto === 17 && end - o >= 8) {
      const sport = dv.getUint16(o), dport = dv.getUint16(o + 2);
      return { ...base, proto_l4: "udp", sport, dport, udp_len: dv.getUint16(o + 4), data: hex(dv, o + 8, 6), proto: portProto("udp", sport, dport) };
    }
    if (proto === 1 && end - o >= 2) return { ...base, proto_l4: "icmp", icmp_type: dv.getUint8(o), icmp_code: dv.getUint8(o + 1), proto: "ICMP" };
    if (proto === 58 && end - o >= 2) return { ...base, proto_l4: "icmpv6", icmp_type: dv.getUint8(o), icmp_code: dv.getUint8(o + 1), proto: "ICMPv6" };
    return { ...base, proto: `IP/${proto}` };
  }

  function parseNet(dv, o, etherType, ts, length) {
    const base = { ts, length, sport: null, dport: null, flags: null, df: false, proto_l4: "other" };
    if (etherType === 0x0800 && dv.byteLength - o >= 20) {
      const ihl = (dv.getUint8(o) & 0x0f) * 4, total = dv.getUint16(o + 2);
      const end = Math.min(dv.byteLength, o + (total || dv.byteLength - o));
      Object.assign(base, { src: v4(dv, o + 12), dst: v4(dv, o + 16), df: !!(dv.getUint8(o + 6) & 0x40) });
      return parseL4(dv, o + ihl, end, dv.getUint8(o + 9), base);
    }
    if (etherType === 0x86dd && dv.byteLength - o >= 40) {
      Object.assign(base, { src: v6(dv, o + 8), dst: v6(dv, o + 24) });
      let next = dv.getUint8(o + 6), off = o + 40;
      const end = Math.min(dv.byteLength, off + dv.getUint16(o + 4));
      for (let guard = 0; [0, 43, 60].includes(next) && off + 8 <= end && guard < 4; guard++) {
        const n = dv.getUint8(off); off += (dv.getUint8(off + 1) + 1) * 8; next = n;
      }
      return parseL4(dv, off, end, next, base);
    }
    if (etherType === 0x0806 && dv.byteLength - o >= 28) {
      return { ...base, proto_l4: "arp", arp_op: dv.getUint16(o + 6), src: v4(dv, o + 14), dst: v4(dv, o + 24), proto: "ARP" };
    }
    return null;
  }

  function parseFrame(dv, linkType, ts, length) {
    let o = 0, etherType;
    if (linkType === 1) { // Ethernet
      if (dv.byteLength < 14) return null;
      etherType = dv.getUint16(12); o = 14;
      while ((etherType === 0x8100 || etherType === 0x88a8) && dv.byteLength >= o + 4) { etherType = dv.getUint16(o + 2); o += 4; }
    } else if (linkType === 101 || linkType === 228 || linkType === 229 || linkType === 12) { // raw IP
      if (!dv.byteLength) return null;
      etherType = (dv.getUint8(0) >> 4) === 6 ? 0x86dd : 0x0800;
    } else if (linkType === 113) { etherType = dv.getUint16(14); o = 16; }  // Linux cooked
    else if (linkType === 276) { etherType = dv.getUint16(0); o = 20; }     // Linux cooked v2
    else if (linkType === 0) {                                               // BSD loopback
      const fam = dv.getUint32(0, true);
      etherType = fam === 2 ? 0x0800 : 0x86dd; o = 4;
    } else return null;
    const pkt = parseNet(dv, o, etherType, ts, length);
    if (!pkt || !pkt.src) return null;
    pkt.info = describe(pkt);
    return pkt;
  }

  function* readCapture(buffer) {
    const dv = new DataView(buffer);
    if (dv.byteLength < 24) throw new Error("File is too small to be a capture.");
    const magic = dv.getUint32(0, false);
    if ([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1].includes(magic)) {
      const le = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1;
      const nano = magic === 0xa1b23c4d || magic === 0x4d3cb2a1;
      const linkType = dv.getUint32(20, le) & 0xffff;
      for (let o = 24; o + 16 <= dv.byteLength;) {
        const sec = dv.getUint32(o, le), frac = dv.getUint32(o + 4, le), incl = dv.getUint32(o + 8, le), orig = dv.getUint32(o + 12, le);
        o += 16;
        if (o + incl > dv.byteLength) break;
        yield parseFrame(new DataView(buffer, o, incl), linkType, sec + frac / (nano ? 1e9 : 1e6), orig);
        o += incl;
      }
      return;
    }
    if (magic === 0x0a0d0d0a) {
      let le = true;
      const ifaces = [];
      for (let o = 0; o + 12 <= dv.byteLength;) {
        if (dv.getUint32(o, false) === 0x0a0d0d0a) le = dv.getUint32(o + 8, true) === 0x1a2b3c4d;
        const type = dv.getUint32(o, le), len = dv.getUint32(o + 4, le);
        if (len < 12 || o + len > dv.byteLength) break;
        if (type === 0x0a0d0d0a) ifaces.length = 0;
        else if (type === 1) { // interface description: link type + if_tsresol option
          let res = 1e6;
          for (let p = o + 16; p + 4 <= o + len - 4;) {
            const code = dv.getUint16(p, le), olen = dv.getUint16(p + 2, le);
            if (code === 0) break;
            if (code === 9 && olen >= 1) { const v = dv.getUint8(p + 4); res = v & 0x80 ? 2 ** (v & 0x7f) : 10 ** v; }
            p += 4 + Math.ceil(olen / 4) * 4;
          }
          ifaces.push({ linkType: dv.getUint16(o + 8, le), res });
        } else if (type === 6) { // enhanced packet
          const iface = ifaces[dv.getUint32(o + 8, le)] || { linkType: 1, res: 1e6 };
          const ts = (dv.getUint32(o + 12, le) * 2 ** 32 + dv.getUint32(o + 16, le)) / iface.res;
          const incl = dv.getUint32(o + 20, le), orig = dv.getUint32(o + 24, le);
          yield parseFrame(new DataView(buffer, o + 28, Math.min(incl, len - 28)), iface.linkType, ts, orig);
        } else if (type === 3) { // simple packet
          const iface = ifaces[0] || { linkType: 1 };
          const orig = dv.getUint32(o + 8, le);
          yield parseFrame(new DataView(buffer, o + 12, Math.min(orig, len - 16)), iface.linkType, Date.now() / 1000, orig);
        }
        o += len;
      }
      return;
    }
    throw new Error("Not a pcap or pcapng file.");
  }

  // ------------------------------------------------------------ API shim
  const engine = new Engine();
  let token = { stopped: true };
  const capture = { running: false, mode: "idle", last_mode: "idle", source: "", error: "", started_at: null, tshark: null };
  const status = () => ({ ...capture, mode: capture.running ? capture.mode : "idle" });
  const NO_LIVE = "This is the hosted demo. A website can't sniff your network, so live capture only works in the local app " +
                  "(python app.py with Wireshark/tshark). Here you can run Demo traffic or analyze a .pcap file in your browser.";

  function stop() { token.stopped = true; capture.running = false; }
  function begin(mode, source) {
    stop();
    token = { stopped: false };
    Object.assign(capture, { running: true, mode, last_mode: mode, source, error: "", started_at: Date.now() / 1000 });
    return token;
  }

  async function analyzeFile(file) {
    const buffer = await file.arrayBuffer();
    const magic = buffer.byteLength >= 24 ? new DataView(buffer).getUint32(0, false) : 0;
    if (![0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a].includes(magic)) {
      throw new Error(`${file.name} is not a pcap or pcapng capture.`);
    }
    const it = readCapture(buffer);
    stop();
    engine.reset();
    const tk = begin("pcap", file.name);
    (async () => {
      try {
        let n = 0;
        for (const pkt of it) {
          if (tk.stopped) return;
          if (pkt) engine.process(pkt);
          if (++n % 2000 === 0) await new Promise((r) => setTimeout(r, 0));
        }
      } catch (e) { capture.error = `Could not read ${file.name}: ${e.message}`; }
      if (!tk.stopped) capture.running = false;
    })();
  }

  window.localApi = async function (path, opts = {}) {
    const url = new URL(path, location.href);
    const method = (opts.method || "GET").toUpperCase();
    const body = typeof opts.body === "string" ? JSON.parse(opts.body || "{}") : opts.body;
    const route = `${method} ${url.pathname.replace(/^.*\/api\//, "/api/")}`;
    const hostLabel = url.pathname.match(/\/api\/hosts\/([^/]+)\/label$/);

    if (route === "GET /api/state") {
      return { ...engine.snapshot(Number(url.searchParams.get("packet_since") || 0), Number(url.searchParams.get("alert_since") || 0)), capture: status() };
    }
    if (route === "GET /api/status") return status();
    if (route === "GET /api/interfaces") throw new Error(NO_LIVE);
    if (route === "POST /api/capture/start") {
      if (body.mode !== "demo") throw new Error(NO_LIVE);
      stop(); engine.reset();
      new Demo(engine, begin("demo", "simulated traffic")).run();
      return status();
    }
    if (route === "POST /api/capture/stop") { stop(); return status(); }
    if (route === "POST /api/reset") { engine.reset(); return { ok: true }; }
    if (route === "POST /api/upload") {
      const file = body.get("file");
      if (!file || !/\.(pcapng|pcap|cap)$/i.test(file.name)) throw new Error("Upload a .pcap, .pcapng or .cap file.");
      await analyzeFile(file);
      return status();
    }
    if (route === "GET /api/settings") return { ...engine.settings };
    if (route === "POST /api/settings") return engine.updateSettings(body);
    if (method === "POST" && hostLabel) { engine.setLabel(decodeURIComponent(hostLabel[1]), body.label || ""); return { ok: true }; }
    throw new Error(`Unknown route ${route}`);
  };

  window.localExportCsv = function () {
    const q = (v) => `"${String(v).replace(/"/g, '""')}"`;
    const rows = [["time_utc", "severity", "nmap_flag", "type", "source_ip", "target", "detail", "evidence"]];
    for (const a of engine.alerts) {
      rows.push([new Date(a.ts * 1000).toISOString(), a.severity, a.flag, a.label, a.src, a.dst, a.detail, a.evidence.join(" ")]);
    }
    const blob = new Blob([rows.map((r) => r.map(q).join(",")).join("\r\n")], { type: "text/csv" });
    const link = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: "network_packet_sniffer_alerts.csv" });
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };

  // the hosted page starts with demo traffic so visitors see it working
  window.localApi("/api/capture/start", { method: "POST", body: JSON.stringify({ mode: "demo" }) });
})();
