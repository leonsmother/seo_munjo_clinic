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

# Only built-in Python modules, so nothing needs installing on the server
import argparse                 # reads the command-line options (--ports, --pcap ...)
import datetime                 # turns packet times into readable dates
import hashlib                  # makes the one-way hash (fingerprint) of each value
import json                     # writes each finding to the log file as JSON
import re                       # regular expressions: the search patterns
import signal                   # lets "kill" stop the script cleanly
import socket                   # opens the raw network socket and converts IP addresses
import struct                   # reads numbers out of raw packet bytes
import sys                      # exits with a message, checks if output is a terminal
import time                     # timestamps and the --duration timer
from collections import Counter, OrderedDict   # Counter: counts findings; OrderedDict: remembers connection order


# --------------------------------------------------------------------------
# Detection rules
#   Each rule = (name, severity, category, search pattern).
#   The pattern runs on the raw text of the traffic.
#   The part of the pattern in ( ) brackets is the value we report.
#   If a rule has two options joined by |, the first one that matched is used.
# --------------------------------------------------------------------------
RULES = [
    # "password":"admin123" or password=admin123 -> captures admin123
    ("password", "HIGH", "credentials",
     r'"?(?:password|passwd|pwd)"?\s*[:=]\s*"?([^"&\s,}]{1,64})'),
    # The login cookie in a Cookie: or Set-Cookie: header -> captures the cookie value
    ("session_cookie", "HIGH", "credentials",
     r'(?:^|\n)(?:Cookie|Set-Cookie):[^\r\n]*?\b(?:sessionid|connect\.sid|session)=([^;\r\n]+)'),
    # Authorization: Basic ... or Bearer ... header -> captures the token
    ("auth_header", "HIGH", "credentials",
     r'(?:^|\n)Authorization:\s*(?:Basic|Bearer)\s+([A-Za-z0-9+/=._-]+)'),
    # Egyptian national ID: a "nationalId" field, OR any 14-digit number starting with 2 or 3
    # (?<!\d) and (?!\d) mean "no digit just before / after", so it doesn't match inside a longer number
    ("national_id", "HIGH", "identifier",
     r'"(?:nationalId|national_id|nid)"\s*:\s*"?(\d{14})|(?<!\d)([23]\d{13})(?!\d)'),
    # Medical fields such as "notes":"Allergic to penicillin" (health = special-category data)
    ("health_info", "HIGH", "special-category",
     r'"(?:notes|diagnosis|allergies|medicalHistory|medical_history)"\s*:\s*"([^"]{1,200})"'),
    # A "phone" field, OR any Egyptian mobile number anywhere (010/011/012/015 + 8 digits)
    ("phone", "MEDIUM", "contact",
     r'"(?:phone|mobile|tel)"\s*:\s*"([^"]{3,30})"|(?<!\d)(01[0125]\d{8})(?!\d)'),
    # Anything shaped like an email address: name@domain.tld
    ("email", "MEDIUM", "contact",
     r'([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})'),
    # Date of birth fields
    ("date_of_birth", "MEDIUM", "identifier",
     r'"(?:dob|dateOfBirth|birth_date|birthDate)"\s*:\s*"([^"]{4,20})"'),
    # Name fields ("name", "fullName", "patientName")
    ("patient_name", "MEDIUM", "identifier",
     r'"(?:name|fullName|patientName)"\s*:\s*"([^"]{1,100})"'),
    # Error replies that include a stack trace (shows file paths and code details)
    ("stack_trace", "LOW", "info-disclosure",
     r'"stack"\s*:\s*"([^"]{1,80})'),
    # Debug headers that reveal the server's setup
    ("debug_header", "LOW", "info-disclosure",
     r'(?:^|\n)((?:X-Debug-Host|X-Backend-Framework|X-App-Version|X-Powered-By):\s*[^\r\n]+)'),
    # A Server: header that contains a version number
    ("server_version", "LOW", "info-disclosure",
     r'(?:^|\n)Server:\s*([^\r\n]*\d[^\r\n]*)'),
]

# Prepare ("compile") every pattern once at start-up, so searching is fast.
# Header-style rules ignore upper/lower case, because "Cookie" and "cookie" mean the same.
COMPILED = [(n, s, c, re.compile(r, re.IGNORECASE if n in ("password", "session_cookie", "auth_header",
                                                            "debug_header", "server_version") else 0))
            for n, s, c, r in RULES]

# Values that are about the server, not a person: safe to show unmasked
UNMASKED = {"info-disclosure"}

# Order used when printing the summary: HIGH first, then MEDIUM, then LOW
SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
# Terminal colours: red for HIGH, yellow for MEDIUM, cyan for LOW
COLOURS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[96m"}
RESET = "\033[0m"   # back to normal colour

# Recognises the first line of an HTTP message, e.g. "POST /api/login" or "HTTP/1.1 200"
HTTP_START = re.compile(r'^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) (\S+)|^HTTP/1\.[01] (\d{3})')


def mask(value):
    """Keep just enough to recognise the value: first 2 and last 2 characters."""
    v = value.strip()
    if len(v) <= 4:
        return "*" * len(v)                          # short values are hidden completely
    return v[:2] + "*" * min(len(v) - 4, 12) + v[-2:]  # e.g. 01012345678 -> 01*******78


def fingerprint(value):
    """Short one-way hash of the value's bytes as they were on the wire, so the same
    value can be counted (and matched by the evaluator) without storing it."""
    # SHA-256 can't be reversed: same value -> same hash, but the hash never reveals the value
    return hashlib.sha256(value.strip().encode("latin-1", "replace")).hexdigest()[:12]


def readable(value):
    """Payload text is decoded byte-for-byte; turn UTF-8 (e.g. Arabic names) back into text for display."""
    try:
        return value.encode("latin-1").decode("utf-8")   # rebuild the real characters
    except (UnicodeEncodeError, UnicodeDecodeError):
        return value                                      # not UTF-8: show it as it is


# --------------------------------------------------------------------------
# Packet parsing (IPv4 + TCP only)
#   A captured packet is like a letter inside several envelopes:
#   link layer (Ethernet) -> IP -> TCP -> the HTTP text we want.
# --------------------------------------------------------------------------
def parse_ipv4_tcp(ip):
    """Read the IP and TCP headers using fixed byte positions.
    Return (src, dst, sport, dport, payload) or None."""
    if len(ip) < 20 or ip[0] >> 4 != 4:              # too short, or not IP version 4
        return None
    ihl = (ip[0] & 0x0F) * 4                         # length of the IP header in bytes
    total_len = struct.unpack("!H", ip[2:4])[0]      # length of the whole IP packet
    if ip[9] != 6:  # not TCP
        return None
    ip = ip[:total_len] if total_len else ip         # drop any padding after the packet
    src = socket.inet_ntoa(ip[12:16])                # sender's IP address
    dst = socket.inet_ntoa(ip[16:20])                # receiver's IP address
    tcp = ip[ihl:]                                   # everything after the IP header = TCP part
    if len(tcp) < 20:
        return None
    sport, dport = struct.unpack("!HH", tcp[0:4])    # source and destination ports
    data_off = (tcp[12] >> 4) * 4                    # length of the TCP header: skip it to reach the payload
    return src, dst, sport, dport, tcp[data_off:]    # the payload is the actual HTTP text


def strip_link_layer(frame, linktype):
    """Remove the outer envelope (link layer). Its size depends on how the
    packet was captured. Return the IPv4 packet inside, or None."""
    if linktype == 1:  # Ethernet (live capture): 14-byte header
        if len(frame) < 14:
            return None
        etype = struct.unpack("!H", frame[12:14])[0]   # which protocol is inside
        off = 14
        if etype == 0x8100 and len(frame) >= 18:  # VLAN tag: 4 extra bytes
            etype = struct.unpack("!H", frame[16:18])[0]
            off = 18
        return frame[off:] if etype == 0x0800 else None   # 0x0800 = IPv4
    if linktype == 113:  # Linux cooked v1 (tcpdump -i any): 16-byte header
        return frame[16:] if len(frame) >= 16 and struct.unpack("!H", frame[14:16])[0] == 0x0800 else None
    if linktype == 276:  # Linux cooked v2 (newer tcpdump -i any): 20-byte header
        return frame[20:] if len(frame) >= 20 and struct.unpack("!H", frame[0:2])[0] == 0x0800 else None
    if linktype in (101, 228):  # raw IPv4: no outer envelope at all
        return frame
    return None                                       # anything else isn't supported


# --------------------------------------------------------------------------
# Detector: the "customs officer" that checks every packet
# --------------------------------------------------------------------------
class Detector:
    TAIL = 4096          # bytes kept per connection so a value split across packets is still found
    MAX_FLOWS = 2000     # most connections remembered at once (oldest is forgotten first)

    def __init__(self, ports, log_path, quiet=False):
        self.ports = set(ports)                                                 # plaintext ports to watch, e.g. {80}
        self.log = open(log_path, "a", encoding="utf-8") if log_path else None  # log file, added to (not overwritten)
        self.quiet = quiet                                                      # True = only print the summary
        self.flows = OrderedDict()           # flow key -> (tail text, last http line)
        self.seen = set()                    # (rule, fingerprint, direction) already printed
        self.by_rule = Counter()             # how many findings per rule
        self.by_severity = Counter()         # how many findings per severity
        self.plain_packets = 0               # readable packets checked
        self.tls_packets = 0                 # encrypted packets counted on port 443
        self.packets = 0
        self.started = time.time()           # start time, for "Ran for X minutes"

    def handle(self, ts, ip_packet):
        """Check one packet."""
        parsed = parse_ipv4_tcp(ip_packet)
        if not parsed:
            return                                   # not an IPv4 TCP packet: ignore
        src, dst, sport, dport, payload = parsed
        if src.startswith("169.254.") or dst.startswith("169.254."):
            return  # AWS's internal metadata service, not clinic traffic
        if 443 in (sport, dport):
            if payload:
                self.tls_packets += 1  # encrypted: we can't read it, only count it ("after TLS" evidence)
            return
        if not (sport in self.ports or dport in self.ports) or not payload:
            return  # not a watched port, or an empty packet: skip it
        self.packets += 1
        self.plain_packets += 1

        # Put the conversation back together: one HTTP message can be split over
        # several packets, so glue this packet onto the end of the last 4 KB we saw
        # on the same connection (same addresses and ports).
        key = (src, sport, dst, dport)
        old_tail, http_line = self.flows.pop(key, ("", ""))
        new = payload.decode("latin-1")   # latin-1 turns every byte into one character, so it never fails
        text = old_tail + new
        boundary = len(old_tail)          # where the new packet starts inside "text"

        # If this packet starts a new HTTP message, remember its first line for context
        first = new.lstrip().split("\r\n", 1)[0]
        m = HTTP_START.match(first)
        if m:
            http_line = first[:80]

        # Traffic going TO the watched port is a request; traffic coming FROM it is a response
        direction = "request" if dport in self.ports else "response"
        for name, severity, category, rx in COMPILED:      # try every rule...
            for match in rx.finditer(text):                # ...on every place it matches
                if match.end() <= boundary:
                    continue  # this match was already reported with the previous packet
                value = next((g for g in match.groups() if g), None)   # first non-empty ( ) group
                if not value:
                    continue
                self.report(ts, src, sport, dst, dport, direction, http_line,
                            name, severity, category, value)

        # Keep only the last 4 KB of this connection for the next packet
        self.flows[key] = (text[-self.TAIL:], http_line)
        if len(self.flows) > self.MAX_FLOWS:
            self.flows.popitem(last=False)   # too many connections: forget the oldest

    def report(self, ts, src, sport, dst, dport, direction, http_line, name, severity, category, value):
        """Write up one finding: hash it, mask it, count it, log it, print it."""
        fp = fingerprint(value)                     # one-way hash (no real value stored)
        text = readable(value)                      # fix Arabic and other non-English text for display
        shown = text.strip()[:120] if category in UNMASKED else mask(text)   # personal data is always masked
        self.by_rule[name] += 1
        self.by_severity[severity] += 1
        when = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
        record = {
            "time": when, "severity": severity, "rule": name, "category": category,
            "direction": direction, "src": "%s:%d" % (src, sport), "dst": "%s:%d" % (dst, dport),
            "http": http_line, "value_masked": shown, "value_sha256_12": fp,
        }
        if self.log:
            self.log.write(json.dumps(record) + "\n")   # every finding goes in the log, one JSON line each
            self.log.flush()                            # save to disk straight away
        # On screen, show each value only once per direction (the log still has every occurrence)
        if self.quiet or (name, fp, direction) in self.seen:
            return
        self.seen.add((name, fp, direction))
        colour = COLOURS.get(severity, "") if sys.stdout.isatty() else ""   # colours only in a real terminal
        end = RESET if colour else ""
        print("%s[%-6s]%s %s  %-8s %-21s -> %-21s %-15s %-16s %s" % (
            colour, severity, end, when[11:], direction, record["src"], record["dst"],
            name, category, shown) + ("   (%s)" % http_line if http_line else ""))

    def summary(self):
        """The final report, printed when the detector stops."""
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
            # Sort by severity (HIGH first), then by how many were found
            for name, count in sorted(self.by_rule.items(),
                                      key=lambda kv: (SEVERITY_ORDER[self.severity_of(kv[0])], -kv[1])):
                print("  %-16s %-7s %5d" % (name, self.severity_of(name), count))
        # Any HIGH or MEDIUM finding means personal data was readable on the network
        print("\nVerdict: " + (
            "PERSONAL DATA IS TRAVELLING IN PLAIN TEXT." if self.by_severity["HIGH"] + self.by_severity["MEDIUM"]
            else "No personal data seen in plain text."))
        if self.log:
            print("Full log (values masked): %s" % self.log.name)
        print("Ran for %.1f minutes." % mins)

    @staticmethod
    def severity_of(name):
        """Look up a rule's severity by its name."""
        return next(s for n, s, _, _ in RULES if n == name)


 
# Inputs: where the packets come from (live network card or a saved file)
 
def run_live(det, iface, duration):
    """Listen to a network card and check every packet as it passes."""
    if not hasattr(socket, "AF_PACKET"):
        sys.exit("Live capture needs Linux. Run it on the AWS server, or use --pcap.")
    try:
        # Raw socket: receives a copy of EVERY packet on the card (0x0003 = all protocols).
        # Reading other people's traffic is privileged, which is why it needs sudo.
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.bind((iface, 0))                            # listen on this card only (e.g. ens5)
    except PermissionError:
        sys.exit("Permission denied: run with sudo.")
    except OSError as e:
        sys.exit("Cannot open interface %s: %s  (list interfaces with: ip -br link)" % (iface, e))
    sock.settimeout(1.0)     # wake up every second, so --duration can be checked
    print("Listening on %s, ports %s. Press Ctrl+C to stop.\n" % (
        iface, ",".join(map(str, sorted(det.ports)))))
    end = time.time() + duration if duration else None   # None = run until Ctrl+C
    while end is None or time.time() < end:
        try:
            frame, addr = sock.recvfrom(65535)           # wait for the next packet
        except socket.timeout:
            continue                                     # nothing arrived this second: check the time, keep going
        if iface == "lo" and addr[2] == socket.PACKET_OUTGOING:
            continue  # loopback shows every packet twice
        ip = strip_link_layer(frame, 1)                  # live packets have an Ethernet envelope
        if ip:
            det.handle(time.time(), ip)


def run_pcap(det, path):
    """Read a capture file saved with: tcpdump -w file.pcap"""
    with open(path, "rb") as f:
        header = f.read(24)                              # every pcap file starts with a 24-byte header
        if len(header) < 24:
            sys.exit("Not a pcap file (too short).")
        # The first 4 bytes ("magic number") say the byte order and the time precision
        magic = header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"                                 # little-endian file
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"                                 # big-endian file
        else:
            sys.exit("Unsupported file. Save captures with: tcpdump -w file.pcap (not pcapng).")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")   # nanosecond timestamps?
        linktype = struct.unpack(endian + "I", header[20:24])[0]     # which outer envelope the packets have
        print("Reading %s (link type %d)\n" % (path, linktype))
        while True:
            rec = f.read(16)                             # each packet starts with a 16-byte record header
            if len(rec) < 16:
                break                                    # end of file
            sec, frac, incl, _ = struct.unpack(endian + "IIII", rec)   # time (seconds + fraction) and size
            frame = f.read(incl)                         # the packet itself
            ip = strip_link_layer(frame, linktype)
            if ip:
                det.handle(sec + frac / (1e9 if nano else 1e6), ip)


def main():
    # Command-line options
    ap = argparse.ArgumentParser(description="Detect personal data leaking over plain HTTP.")
    ap.add_argument("--iface", default="ens5", help="network interface for live capture (default ens5)")
    ap.add_argument("--ports", default="80", help="plaintext ports to inspect, comma separated (default 80)")
    ap.add_argument("--pcap", help="analyse a saved tcpdump capture instead of live traffic")
    ap.add_argument("--duration", type=int, default=0, help="stop after N seconds (default: until Ctrl+C)")
    ap.add_argument("--log", default="leak_findings.jsonl", help="JSON Lines log file ('' to disable)")
    ap.add_argument("--quiet", action="store_true", help="no per-finding output, summary only")
    args = ap.parse_args()

    ports = [int(p) for p in args.ports.split(",") if p.strip()]   # "80,443" -> [80, 443]
    det = Detector(ports, args.log or None, args.quiet)

    # Treat "kill" like Ctrl+C, so the summary is still printed
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
    try:
        if args.pcap:
            run_pcap(det, args.pcap)        # analyse a saved file
        else:
            run_live(det, args.iface, args.duration)   # listen to the network
    except KeyboardInterrupt:
        pass                                # Ctrl+C: stop listening and go to the summary
    det.summary()


# Run main() only when the file is started directly  
if __name__ == "__main__":
    main()