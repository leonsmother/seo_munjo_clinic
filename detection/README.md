# Leak detector

`leak_detector.py` watches the clinic's unencrypted traffic and reports any personal data it can read. It does on its own what we first did by hand with `tcpdump`.

Think of it as a customs officer at the server's door. Every package that arrives in a clear plastic bag (HTTP) gets checked for things that shouldn't be visible. Sealed boxes (HTTPS on port 443) get counted but can't be opened, which is the point of the TLS hardening.

## What it looks for

| Severity | Rule | Example |
| --- | --- | --- |
| HIGH | `password` | `"password":"admin123"` in a login request, or echoed back in the response |
| HIGH | `session_cookie` | `Cookie: sessionid=...` (lets someone hijack a logged-in session) |
| HIGH | `auth_header` | `Authorization: Basic ...` or `Bearer ...` |
| HIGH | `national_id` | 14-digit Egyptian national ID |
| HIGH | `health_info` | `notes`, `diagnosis`, `allergies` fields (special-category data) |
| MEDIUM | `phone` | `"phone":"..."` or an Egyptian mobile number (`010/011/012/015` + 8 digits) |
| MEDIUM | `email` | any email address |
| MEDIUM | `date_of_birth` | `dob`, `dateOfBirth` fields |
| MEDIUM | `patient_name` | `name`, `fullName`, `patientName` fields |
| LOW | `server_version` | `Server: DentalClinic-API/1.0 (Node v20...)` |
| LOW | `debug_header` | `X-Debug-Host`, `X-Backend-Framework`, `X-App-Version`, `X-Powered-By` |
| LOW | `stack_trace` | error responses that include a stack trace |

A value split across two network packets is still found. The script keeps the last 4 KB of each connection.

## The detector doesn't leak

Personal values are **masked** before they're printed or saved (`01*******00`, `29**********67`). The log also stores a short one-way hash of each value, so you can count repeats without keeping the value itself. Only server details (LOW findings) are shown in full, because they describe the server, not a person.

## Running it on the AWS server

Open a shell on the server, then:

```bash
cd /opt/clinic/repo/detection
sudo python3 leak_detector.py
```

Use the clinic site in your browser (log in, book an appointment, view patients). Findings appear as they happen. Press **Ctrl+C** for the summary.

Useful options:

```bash
sudo python3 leak_detector.py --duration 120              # stop by itself after 2 minutes
sudo python3 leak_detector.py --ports 80,443              # also count HTTPS traffic for the before/after
sudo python3 leak_detector.py --quiet                     # summary only
sudo python3 leak_detector.py --log ''                    # don't write a log file
```

Every finding also goes to `leak_findings.jsonl`, one JSON object per line, with values masked.

## Analysing a saved capture

Capture first, analyse later (also works on a laptop with Python, including Windows):

```bash
sudo tcpdump -i ens5 -w capture.pcap 'tcp port 80 or tcp port 443'
python3 leak_detector.py --pcap capture.pcap
```

Save with `-w` as shown. The newer pcapng format isn't supported.

## Before and after TLS

1. **Before:** run the detector while using the site over `http://`. Expect HIGH findings (passwords, session cookies, national IDs, health notes).
2. Youssef turns on TLS (`ENABLE_TLS=true`), and the site is used over `https://`.
3. **After:** run with `--ports 80,443` while using the site over `https://`. Expect zero findings, with the traffic showing up only as *encrypted TLS packets*.

Screenshot both summaries side by side for the report.

## Measuring it

`evaluate/` holds a traffic simulator and an evaluator that give precision, recall and false-positive numbers on a labelled test set. See `evaluate/README.md`.

## Limits

- It reads IPv4 TCP only, which covers our setup.
- It matches patterns, so it can miss data in unusual formats, and an unrelated 14-digit number could be flagged as a national ID.
- It needs `sudo` for live capture, because reading raw network traffic is a privileged action.
