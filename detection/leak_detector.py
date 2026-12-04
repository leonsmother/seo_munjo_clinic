#!/usr/bin/env python3
"""
Seo Munjo Clinic - network privacy leak detector.

Watches unencrypted HTTP traffic and reports personal data it can read:
passwords, session cookies, national IDs, phone numbers, emails, names,
dates of birth, medical notes, and server details that help attackers.

Every value it finds is masked before it is printed or saved, so the
detector does not become a second leak.

Usage (on the AWS server, needs root to sniff):
    sudo python3 leak_detector.py                      # live, interface ens5, port 80
    sudo python3 leak_detector.py --ports 80,443 --duration 120
    python3 leak_detector.py --pcap capture.pcap       # analyse a saved capture

Only the Python standard library is used (works on Python 3.8+).
"""

import argparse
import datetime
import hashlib
import json
import re
import signal
import socket
import struct
import sys
import time
from collections import Counter, OrderedDict

# --------------------------------------------------------------------------
# Detection rules
#   name, severity, category, regex (on the raw payload text)
#   The value reported is the first non-empty capture group.
# --------------------------------------------------------------------------
RULES = [
    ("password", "HIGH", "credentials",
     r'"?(?:password|passwd|pwd)"?\s*[:=]\s*"?([^"&\s,}]{1,64})'),
    ("session_cookie", "HIGH", "credentials",
     r'(?:^|\n)(?:Cookie|Set-Cookie):[^\r\n]*?\b(?:sessionid|connect\.sid|session)=([^;\r\n]+)'),
    ("auth_header", "HIGH", "credentials",
     r'(?:^|\n)Authorization:\s*(?:Basic|Bearer)\s+([A-Za-z0-9+/=._-]+)'),
    ("national_id", "HIGH", "identifier",
     r'"(?:nationalId|national_id|nid)"\s*:\s*"?(\d{14})|(?<!\d)([23]\d{13})(?!\d)'),
    ("health_info", "HIGH", "special-category",
     r'"(?:notes|diagnosis|allergies|medicalHistory|medical_history)"\s*:\s*"([^"]{1,200})"'),
    ("phone", "MEDIUM", "contact",
     r'"(?:phone|mobile|tel)"\s*:\s*"([^"]{3,30})"|(?<!\d)(01[0125]\d{8})(?!\d)'),
    ("email", "MEDIUM", "contact",
     r'([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})'),
    ("date_of_birth", "MEDIUM", "identifier",
     r'"(?:dob|dateOfBirth|birth_date|birthDate)"\s*:\s*"([^"]{4,20})"'),
    ("patient_name", "MEDIUM", "identifier",
     r'"(?:name|fullName|patientName)"\s*:\s*"([^"]{1,100})"'),
    ("stack_trace", "LOW", "info-disclosure",
     r'"stack"\s*:\s*"([^"]{1,80})'),
    ("debug_header", "LOW", "info-disclosure",
     r'(?:^|\n)((?:X-Debug-Host|X-Backend-Framework|X-App-Version|X-Powered-By):\s*[^\r\n]+)'),
    ("server_version", "LOW", "info-disclosure",
     r'(?:^|\n)Server:\s*([^\r\n]*\d[^\r\n]*)'),
]
COMPILED = [(n, s, c, re.compile(r, re.IGNORECASE if n in ("password", "session_cookie", "auth_header",
                                                            "debug_header", "server_version") else 0))
            for n, s, c, r in RULES]

# Values that are about the server, not a person: safe to show unmasked
UNMASKED = {"info-disclosure"}

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
COLOURS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[96m"}
RESET = "\033[0m"

HTTP_START = re.compile(r'^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) (\S+)|^HTTP/1\.[01] (\d{3})')


def mask(value):
    """Keep just enough to recognise the value: first 2 and last 2 characters."""
    v = value.strip()
    if len(v) <= 4:
        return "*" * len(v)
    return v[:2] + "*" * min(len(v) - 4, 12) + v[-2:]


def fingerprint(value):
    """Short one-way hash of the value's bytes as they were on the wire, so the same
    value can be counted (and matched by the evaluator) without storing it."""
    return hashlib.sha256(value.strip().encode("latin-1", "replace")).hexdigest()[:12]


def readable(value):
    """Payload text is decoded byte-for-byte; turn UTF-8 (e.g. Arabic names) back into text for display."""
    try:
        return value.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return value


# --------------------------------------------------------------------------
# Packet parsing (IPv4 + TCP only)
# --------------------------------------------------------------------------
def parse_ipv4_tcp(ip):
    """Return (src, dst, sport, dport, payload) or None."""
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    total_len = struct.unpack("!H", ip[2:4])[0]
    if ip[9] != 6:  # not TCP
        return None
    ip = ip[:total_len] if total_len else ip
    src = socket.inet_ntoa(ip[12:16])
    dst = socket.inet_ntoa(ip[16:20])
    tcp = ip[ihl:]
    if len(tcp) < 20:
        return None
    sport, dport = struct.unpack("!HH", tcp[0:4])
    data_off = (tcp[12] >> 4) * 4
    return src, dst, sport, dport, tcp[data_off:]


def strip_link_layer(frame, linktype):
    """Return the IPv4 packet inside a captured frame, or None."""
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        etype = struct.unpack("!H", frame[12:14])[0]
        off = 14
        if etype == 0x8100 and len(frame) >= 18:  # VLAN tag
            etype = struct.unpack("!H", frame[16:18])[0]
            off = 18
        return frame[off:] if etype == 0x0800 else None
    if linktype == 113:  # Linux cooked v1
        return frame[16:] if len(frame) >= 16 and struct.unpack("!H", frame[14:16])[0] == 0x0800 else None
    if linktype == 276:  # Linux cooked v2
        return frame[20:] if len(frame) >= 20 and struct.unpack("!H", frame[0:2])[0] == 0x0800 else None
    if linktype in (101, 228):  # raw IPv4
        return frame
    return None


# --------------------------------------------------------------------------
# Detector
# --------------------------------------------------------------------------
class Detector:
    TAIL = 4096          # bytes kept per connection so a value split across packets is still found
    MAX_FLOWS = 2000

    def __init__(self, ports, log_path, quiet=False):
        self.ports = set(ports)
        self.log = open(log_path, "a", encoding="utf-8") if log_path else None
        self.quiet = quiet
        self.flows = OrderedDict()           # flow key -> (tail text, last http line)
        self.seen = set()                    # (rule, fingerprint, direction) already printed
        self.by_rule = Counter()
        self.by_severity = Counter()
        self.plain_packets = 0
        self.tls_packets = 0
        self.packets = 0
        self.started = time.time()

    def handle(self, ts, ip_packet):
        parsed = parse_ipv4_tcp(ip_packet)
        if not parsed:
            return
        src, dst, sport, dport, payload = parsed
        if src.startswith("169.254.") or dst.startswith("169.254."):
            return  # AWS's internal metadata service, not clinic traffic
        if 443 in (sport, dport):
            if payload:
                self.tls_packets += 1
            return
        if not (sport in self.ports or dport in self.ports) or not payload:
            return
        self.packets += 1
        self.plain_packets += 1

        key = (src, sport, dst, dport)
        old_tail, http_line = self.flows.pop(key, ("", ""))
        new = payload.decode("latin-1")
        text = old_tail + new
        boundary = len(old_tail)

        first = new.lstrip().split("\r\n", 1)[0]
        m = HTTP_START.match(first)
        if m:
            http_line = first[:80]

        direction = "request" if dport in self.ports else "response"
        for name, severity, category, rx in COMPILED:
            for match in rx.finditer(text):
                if match.end() <= boundary:
                    continue  # already reported with the previous packet
                value = next((g for g in match.groups() if g), None)
                if not value:
                    continue
                self.report(ts, src, sport, dst, dport, direction, http_line,
                            name, severity, category, value)

        self.flows[key] = (text[-self.TAIL:], http_line)
        if len(self.flows) > self.MAX_FLOWS:
            self.flows.popitem(last=False)

    def report(self, ts, src, sport, dst, dport, direction, http_line, name, severity, category, value):
        fp = fingerprint(value)
        text = readable(value)
        shown = text.strip()[:120] if category in UNMASKED else mask(text)
        self.by_rule[name] += 1
        self.by_severity[severity] += 1
        when = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
        record = {
            "time": when, "severity": severity, "rule": name, "category": category,
            "direction": direction, "src": "%s:%d" % (src, sport), "dst": "%s:%d" % (dst, dport),
            "http": http_line, "value_masked": shown, "value_sha256_12": fp,
        }
        if self.log:
            self.log.write(json.dumps(record) + "\n")
            self.log.flush()
        if self.quiet or (name, fp, direction) in self.seen:
            return
        self.seen.add((name, fp, direction))
        colour = COLOURS.get(severity, "") if sys.stdout.isatty() else ""
        end = RESET if colour else ""
        print("%s[%-6s]%s %s  %-8s %-21s -> %-21s %-15s %-16s %s" % (
            colour, severity, end, when[11:], direction, record["src"], record["dst"],
            name, category, shown) + ("   (%s)" % http_line if http_line else ""))

    def summary(self):
        total = sum(self.by_rule.values())
        mins = (time.time() - self.started) / 60
        print("\n" + "=" * 72)
        print("Leak detector summary")
        print("=" * 72)
        print("Plaintext packets inspected (ports %s): %d" % (",".join(map(str, sorted(self.ports))), self.plain_packets))
        print("Encrypted TLS packets on 443 (cannot be read): %d" % self.tls_packets)
        print("Findings: %d   (HIGH %d, MEDIUM %d, LOW %d)" % (
            total, self.by_severity["HIGH"], self.by_severity["MEDIUM"], self.by_severity["LOW"]))
        if total:
            print("\nBy type:")
            for name, count in sorted(self.by_rule.items(),
                                      key=lambda kv: (SEVERITY_ORDER[self.severity_of(kv[0])], -kv[1])):
                print("  %-16s %-7s %5d" % (name, self.severity_of(name), count))
        print("\nVerdict: " + (
            "PERSONAL DATA IS TRAVELLING IN PLAIN TEXT." if self.by_severity["HIGH"] + self.by_severity["MEDIUM"]
            else "No personal data seen in plain text."))
        if self.log:
            print("Full log (values masked): %s" % self.log.name)
        print("Ran for %.1f minutes." % mins)

    @staticmethod
    def severity_of(name):
        return next(s for n, s, _, _ in RULES if n == name)


# --------------------------------------------------------------------------
# Inputs: live interface or pcap file
# --------------------------------------------------------------------------
def run_live(det, iface, duration):
    if not hasattr(socket, "AF_PACKET"):
        sys.exit("Live capture needs Linux. Run it on the AWS server, or use --pcap.")
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.bind((iface, 0))
    except PermissionError:
        sys.exit("Permission denied: run with sudo.")
    except OSError as e:
        sys.exit("Cannot open interface %s: %s  (list interfaces with: ip -br link)" % (iface, e))
    sock.settimeout(1.0)
    print("Listening on %s, ports %s. Press Ctrl+C to stop.\n" % (
        iface, ",".join(map(str, sorted(det.ports)))))
    end = time.time() + duration if duration else None
    while end is None or time.time() < end:
        try:
            frame, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        if iface == "lo" and addr[2] == socket.PACKET_OUTGOING:
            continue  # loopback shows every packet twice
        ip = strip_link_layer(frame, 1)
        if ip:
            det.handle(time.time(), ip)


def run_pcap(det, path):
    with open(path, "rb") as f:
        header = f.read(24)
        if len(header) < 24:
            sys.exit("Not a pcap file (too short).")
        magic = header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            sys.exit("Unsupported file. Save captures with: tcpdump -w file.pcap (not pcapng).")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(endian + "I", header[20:24])[0]
        print("Reading %s (link type %d)\n" % (path, linktype))
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                break
            sec, frac, incl, _ = struct.unpack(endian + "IIII", rec)
            frame = f.read(incl)
            ip = strip_link_layer(frame, linktype)
            if ip:
                det.handle(sec + frac / (1e9 if nano else 1e6), ip)


def main():
    ap = argparse.ArgumentParser(description="Detect personal data leaking over plain HTTP.")
    ap.add_argument("--iface", default="ens5", help="network interface for live capture (default ens5)")
    ap.add_argument("--ports", default="80", help="plaintext ports to inspect, comma separated (default 80)")
    ap.add_argument("--pcap", help="analyse a saved tcpdump capture instead of live traffic")
    ap.add_argument("--duration", type=int, default=0, help="stop after N seconds (default: until Ctrl+C)")
    ap.add_argument("--log", default="leak_findings.jsonl", help="JSON Lines log file ('' to disable)")
    ap.add_argument("--quiet", action="store_true", help="no per-finding output, summary only")
    args = ap.parse_args()

    ports = [int(p) for p in args.ports.split(",") if p.strip()]
    det = Detector(ports, args.log or None, args.quiet)

    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
    try:
        if args.pcap:
            run_pcap(det, args.pcap)
        else:
            run_live(det, args.iface, args.duration)
    except KeyboardInterrupt:
        pass
    det.summary()


if __name__ == "__main__":
    main()
