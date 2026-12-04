#!/usr/bin/env python3
"""
Traffic simulator for the leak detector evaluation.

Sends realistic, fully invented clinic traffic (logins, bookings, patient lookups,
plain page loads) and writes a labelled "answer key": for every request and
response, which personal data it really contained. evaluate.py then compares the
detector's findings against this answer key.

How a message is labelled (independently of the detector's regexes):
  * values we inject ourselves are labelled because we know what we sent;
  * responses are labelled by parsing their JSON and looking at field names
    (password, nationalId, notes, phone, email, dob, name, fullName ...);
  * the session cookie is labelled from the Set-Cookie / Cookie headers.

It also sends tricky cases on purpose:
  * hard negatives: a 14-digit booking reference that is NOT a national ID;
  * hard positives: an Egyptian phone written inside free text, an international
    phone format, an email in an extra field, a national ID written with spaces.

Only the Python standard library is used.

Usage (on the AWS server, while leak_detector.py listens on the Docker bridge):
    python3 simulate_traffic.py --base-url http://localhost --bookings 60
"""

import argparse
import datetime
import hashlib
import json
import random
import sys
import time
import urllib.error
import urllib.request

# JSON field name -> detector rule it should trigger
KEY_RULES = {
    "password": "password",
    "nationalId": "national_id", "national_id": "national_id", "nid": "national_id",
    "notes": "health_info", "diagnosis": "health_info", "allergies": "health_info",
    "phone": "phone", "mobile": "phone", "tel": "phone",
    "email": "email",
    "dob": "date_of_birth", "dateOfBirth": "date_of_birth",
    "name": "patient_name", "fullName": "patient_name", "patientName": "patient_name",
}

FIRST = ["Ahmed", "Mona", "Youssef", "Nour", "Karim", "Salma", "Omar", "Laila", "Hassan", "Farida",
         "Mostafa", "Hana", "Tarek", "Yasmin", "Amr", "Dina", "Khaled", "Rana", "Ziad", "Mariam"]
LAST = ["Hassan", "Farouk", "Mostafa", "Saeed", "Abdelrahman", "Nabil", "Kamal", "Ibrahim", "Fathy", "Samir"]
ARABIC = ["أحمد علي", "منى حسن", "يوسف كمال", "نور إبراهيم", "سلمى سمير"]
SERVICES = ["Teeth Cleaning", "Tooth Extraction", "Root Canal", "Checkup & X-Ray"]


def fp(value):
    """Same fingerprint the detector uses: sha256 of the value's UTF-8 bytes, first 12 hex chars."""
    return hashlib.sha256(value.strip().encode("utf-8")).hexdigest()[:12]


def mask(value):
    v = value.strip()
    return "*" * len(v) if len(v) <= 4 else v[:2] + "*" * min(len(v) - 4, 12) + v[-2:]


class Recorder:
    def __init__(self, path):
        self.out = open(path, "w", encoding="utf-8")
        self.messages = 0
        self.labelled_messages = 0
        self.labels = 0
        self.injected = []           # (rule, value) put into free text / extra fields, may be echoed later

    def message(self, sample, direction, endpoint, labels):
        uniq = {}
        for rule, value in labels:
            if value and value.strip():
                uniq[(rule, fp(value))] = value
        self.messages += 1
        self.labelled_messages += 1 if uniq else 0
        self.out.write(json.dumps({"type": "message", "sample": sample, "direction": direction,
                                   "endpoint": endpoint, "labels": len(uniq)}) + "\n")
        for (rule, h), value in uniq.items():
            self.labels += 1
            self.out.write(json.dumps({"type": "label", "sample": sample, "direction": direction,
                                       "endpoint": endpoint, "rule": rule, "value_sha256_12": h,
                                       "hint": mask(value)}, ensure_ascii=False) + "\n")
        self.out.flush()


def labels_from_json(obj):
    """Walk a parsed JSON body and label values by field name."""
    found = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                found += labels_from_json(v)
            elif isinstance(v, str) and k in KEY_RULES:
                found.append((KEY_RULES[k], v))
            elif isinstance(v, str) and k == "contact" and "@" in v:
                found.append(("email", v))
    elif isinstance(obj, list):
        for item in obj:
            found += labels_from_json(item)
    return found


class Client:
    def __init__(self, base, rec, forwarded_https):
        self.base = base.rstrip("/")
        self.rec = rec
        self.cookie = None
        self.forwarded_https = forwarded_https
        self.sample = 0

    def call(self, method, path, body=None, extra_labels=(), negative_values=()):
        """Send one request, record labels for the request and the response."""
        self.sample += 1
        sid = self.sample
        endpoint = "%s %s" % (method, path)
        data = None
        headers = {"Accept": "application/json"}
        req_labels = list(extra_labels)
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
            req_labels += labels_from_json(body)
        if self.cookie:
            headers["Cookie"] = "sessionid=" + self.cookie
            req_labels.append(("session_cookie", self.cookie))
        if self.forwarded_https:
            headers["X-Forwarded-Proto"] = "https"

        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            resp = urllib.request.urlopen(req, timeout=15)
            status, raw, hdrs = resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as e:
            status, raw, hdrs = e.code, e.read(), e.headers
        self.rec.message(sid, "request", endpoint, req_labels)

        resp_labels = []
        for sc in hdrs.get_all("Set-Cookie") or []:
            if sc.startswith("sessionid="):
                value = sc.split("=", 1)[1].split(";", 1)[0]
                resp_labels.append(("session_cookie", value))
                self.cookie = value
        text = raw.decode("utf-8", "replace")
        try:
            resp_labels += labels_from_json(json.loads(text))
        except ValueError:
            pass
        for rule, value in self.rec.injected:   # injected free-text PII echoed back by the server
            if value in text:
                resp_labels.append((rule, value))
        self.rec.message(sid, "response", endpoint, resp_labels)
        return status, text


def egy_phone(rng, used):
    while True:
        p = "01" + rng.choice("0125") + "".join(rng.choice("0123456789") for _ in range(8))
        if p not in used:
            used.add(p)
            return p


def national_id(rng):
    y, m, d = rng.randint(1960, 2005), rng.randint(1, 12), rng.randint(1, 28)
    century = "2" if y < 2000 else "3"
    return "%s%02d%02d%02d%02d%04d%d" % (century, y % 100, m, d, rng.randint(1, 35), rng.randint(0, 9999), rng.randint(0, 9))


def main():
    ap = argparse.ArgumentParser(description="Send labelled fake clinic traffic for the detector evaluation.")
    ap.add_argument("--base-url", default="http://localhost", help="clinic address (default http://localhost)")
    ap.add_argument("--bookings", type=int, default=60, help="number of booking samples (default 60)")
    ap.add_argument("--seed", type=int, default=26, help="random seed, for a repeatable test set")
    ap.add_argument("--truth", default="ground_truth.jsonl", help="answer key output file")
    ap.add_argument("--no-forwarded-https", action="store_true",
                    help="do not send X-Forwarded-Proto: https (see README)")
    ap.add_argument("--keep", action="store_true", help="do not delete the test appointments afterwards")
    ap.add_argument("--delay", type=float, default=0.15, help="seconds between requests (default 0.15)")
    ap.add_argument("--admin-password", default="admin123",
                    help="admin password (hardened mode uses the one in Parameter Store)")
    ap.add_argument("--reception-password", default="reception1",
                    help="reception password (hardened mode uses the one in Parameter Store)")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    rec = Recorder(args.truth)
    c = Client(args.base_url, rec, not args.no_forwarded_https)
    used_phones, created = set(), []
    pause = lambda: time.sleep(args.delay)

    print("Simulating traffic to %s (seed %d) ..." % (args.base_url, args.seed))

    # 1. Plain traffic with no personal data (negatives)
    for path in ["/api/health", "/", "/api/health"]:
        c.call("GET", path); pause()

    # 2. Staff logins (password goes in, and the app echoes it back)
    for user, pw in [("admin", args.admin_password), ("reception", args.reception_password)]:
        c.cookie = None
        c.call("POST", "/api/login", {"username": user, "password": pw}); pause()
    c.cookie = None
    status, _ = c.call("POST", "/api/login", {"username": "admin", "password": args.admin_password}); pause()
    if not c.cookie:
        print("  note: no session cookie received; logged-in requests will return 401 (see README).")
    c.call("GET", "/api/me"); pause()
    c.call("GET", "/api/patients"); pause()

    # 3. Bookings, with tricky variants mixed in
    today = datetime.date.today()
    variants = {"plain": 0, "reference_number": 0, "contact_email": 0,
                "international_phone": 0, "phone_in_text": 0, "spaced_national_id": 0, "arabic_name": 0}
    for i in range(args.bookings):
        name = "%s %s" % (rng.choice(FIRST), rng.choice(LAST))
        phone = egy_phone(rng, used_phones)
        body = {"name": name, "phone": phone, "service": rng.choice(SERVICES),
                "date": str(today + datetime.timedelta(days=rng.randint(1, 60))),
                "time": "%02d:%s" % (rng.randint(10, 19), rng.choice(["00", "30"])),
                "consent": True}
        extra = []
        r = rng.random()
        if r < 0.15:      # hard negative: looks like a national ID, is a booking reference
            body["service"] += " (ref %s)" % national_id(rng)
            variants["reference_number"] += 1
        elif r < 0.25:    # email in an extra field
            body["contact"] = "%s.%s%d@example.com" % (name.split()[0].lower(), name.split()[1].lower(), i)
            variants["contact_email"] += 1
        elif r < 0.35:    # international phone format in the phone field
            body["phone"] = "+20 %s %s %s" % (phone[1:3], phone[3:7], phone[7:])
            variants["international_phone"] += 1
        elif r < 0.45:    # second phone written inside free text
            other = egy_phone(rng, used_phones)
            body["service"] += " - call me on %s" % other
            extra.append(("phone", other))
            rec.injected.append(("phone", other))
            variants["phone_in_text"] += 1
        elif r < 0.52:    # national ID written with spaces (people do this)
            nid = national_id(rng)
            body["nid"] = " ".join([nid[0], nid[1:7], nid[7:9], nid[9:13], nid[13]])
            variants["spaced_national_id"] += 1
        elif r < 0.60:    # Arabic name
            body["name"] = rng.choice(ARABIC) + " " + str(i)
            variants["arabic_name"] += 1
        else:
            variants["plain"] += 1
        status, text = c.call("POST", "/api/appointments", body, extra_labels=extra); pause()
        try:
            created.append(json.loads(text)["appointment"]["id"])
        except (ValueError, KeyError, TypeError):
            pass
        if i % 10 == 9:
            c.call("GET", "/api/appointments"); pause()
            c.call("GET", "/api/patients/%d" % rng.randint(1, 8)); pause()
            c.call("GET", "/api/health"); pause()

    # 4. More negatives: not-found, health checks
    for path in ["/api/appointments/999999", "/api/patients/999999", "/api/health"]:
        c.call("GET", path); pause()

    # 5. Clean up test appointments, log out
    if not args.keep:
        for appt_id in created:
            c.call("DELETE", "/api/appointments/%d" % appt_id); pause()
    c.call("POST", "/api/logout"); pause()

    print("Done.")
    print("  messages sent/received : %d (%d requests + %d responses)" % (rec.messages, rec.messages // 2, rec.messages // 2))
    print("  messages with personal data : %d   without : %d" % (rec.labelled_messages, rec.messages - rec.labelled_messages))
    print("  labelled items : %d" % rec.labels)
    print("  booking variants : %s" % ", ".join("%s=%d" % kv for kv in variants.items()))
    print("  appointments created : %d, %s" % (len(created), "kept" if args.keep else "deleted again"))
    print("  answer key : %s" % args.truth)


if __name__ == "__main__":
    main()
