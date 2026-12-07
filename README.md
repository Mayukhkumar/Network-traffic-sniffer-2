# Network Packet Sniffer: Web App

A web dashboard that captures packets on your Wi-Fi or LAN with **tshark**
(the Wireshark command-line tool). It detects IP addresses that are scanning
the network, such as Nmap `-sS`, `-sn` and `-O` scans, and **marks** each one
as *suspicious* or *malicious* with a threat score.

This is the web version of
[Network-traffic-sniffer-2](https://github.com/Mayukhkumar/Network-traffic-sniffer-2).
It builds on that project's tshark pipeline and its request-burst and
shared-port heuristics.

**Live demo:** https://mayukhkumar.github.io/Network-traffic-sniffer-2/

The hosted page runs entirely in your browser. It has demo traffic and
in-browser `.pcap`/`.pcapng` analysis, and uploaded files never leave your
computer. A website can't sniff your network, so for **live Wi-Fi capture**
run the app locally (see [Run](#run)).

## Features

- **Live capture** from any interface tshark can see (Wi-Fi, Ethernet), with an optional BPF filter.
- **Offline analysis**: upload a `.pcap` or `.pcapng` file saved from Wireshark.
- **Demo mode**: simulated traffic with scans mixed in, so you can try the UI without capture rights.
- **Scan detection** with the matching Nmap flag:

  | Flag | Detected as | How |
  |---|---|---|
  | `-sS` / `-sT` | TCP SYN / connect port scan | SYN to ≥15 distinct ports on one host in the window (window 1024 = Nmap signature) |
  | `-sN` | NULL scan | TCP packets with no flags set, to ≥5 ports |
  | `-sF` | FIN scan | FIN-only packets, to ≥5 ports |
  | `-sX` | Xmas scan | FIN+PSH+URG packets, to ≥5 ports |
  | `-sM` | Maimon scan | FIN+ACK with no payload, to ≥5 low ports |
  | `-sA` | ACK scan | bare ACKs to ≥15 distinct low ports |
  | `-sU` | UDP scan | ≥15 distinct UDP ports on one host (+ ICMP port-unreachable replies) |
  | `-sn` | Ping sweep / host discovery | ICMP echo/timestamp to ≥10 hosts, or ARP who-has to ≥20 hosts |
  | `-O` | OS fingerprinting | ≥2 Nmap OS-probe signatures (odd SYN windows, ECN SYN, SYN+FIN+URG+PSH, ICMP echo code 9, 300 × `C` UDP probe) |
  | flood | Request burst | ≥120 SYN/UDP packets to one `ip:port` in the window |
  | dist. | Shared-port probe | ≥8 different sources hitting one `ip:port` |

- **Marked IPs table**: threat score (0–100), status badge (normal, suspicious, malicious, trusted), detected-scan chips, and **✓ trust / ⚑ flag** buttons for marking IPs by hand. Trusted IPs still show alerts, but they are labelled as trusted.
- **Live packet feed**: packets from suspicious IPs are highlighted orange, and packets from malicious IPs red.
- Alert feed with evidence (the ports or hosts that were probed), a traffic chart, protocol mix, top talkers, adjustable thresholds and **CSV export** of alerts.

## Requirements

- Python 3.9 or newer
- [Wireshark](https://www.wireshark.org/download.html) with tshark. On Windows, install it **with Npcap**.
- Administrator or root rights for live capture. On Linux you can add yourself to the `wireshark` group instead.

## Run

```powershell
pip install -r requirements.txt
python app.py
```

Then open http://127.0.0.1:5000.

Options:

```powershell
python app.py --demo                 # start with simulated traffic
python app.py -i "Wi-Fi"             # start live capture right away
python app.py --host 0.0.0.0         # let other machines open the dashboard (trusted networks only)
```

If tshark is not on `PATH`, point to it with the `TSHARK` environment variable,
for example `$env:TSHARK = "C:\Program Files\Wireshark\tshark.exe"`.

## Testing it

From another machine you own, on the same network, run Nmap against the host
running Network Packet Sniffer:

```bash
nmap -sS <target>        # -> -sS/-sT alert
nmap -sn 192.168.1.0/24  # -> -sn alert (ARP or ICMP sweep)
nmap -O <target>         # -> -O alert (needs root on the scanning machine)
nmap -sX / -sN / -sF / -sU <target>
```

On Wi-Fi a normal (non-monitor-mode) adapter only sees its own traffic,
plus broadcast and multicast traffic. To watch the whole network, run
Network Packet Sniffer on the router or gateway, or on a mirror (SPAN) port.

## Project layout

```
app.py          Flask server and REST API
capture.py      tshark live/pcap reader, packet parser, demo traffic generator
detector.py     sliding-window scan detection and IP scoring
templates/      dashboard HTML
static/         dashboard JS + CSS (local-backend.js = browser-only engine for the hosted demo)
index.html      hosted GitHub Pages version of the dashboard
network_packet_sniffer.py   original command-line sniffer (still works on its own)
dashboard code.py           original Flask stub
```

## Disclaimer

Detections are heuristics, not proof of malicious intent. Only capture traffic
on networks that you own or are authorized to monitor.
