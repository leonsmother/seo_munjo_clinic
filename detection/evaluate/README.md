# Detector evaluation: precision and recall

Two scripts measure how well `leak_detector.py` works:

- `simulate_traffic.py` sends invented clinic traffic and writes an **answer key** (`ground_truth.jsonl`): for every request and response, which personal data it really contained.
- `evaluate.py` compares the detector's findings with the answer key and prints precision, recall, F1, and the false positives and false negatives.

Think of it as an exam for the detector. The simulator writes the exam *and* the answer sheet; the detector sits it without seeing the answers; the evaluator marks it.

## What is in the test set

All data is invented. No real person's data is used.

| Part | What it tests |
| --- | --- |
| Health checks, home page, not-found pages | Negatives: messages with no personal data |
| Staff logins (admin, reception) | Passwords (request and the app's echo in the response), session cookies, staff names |
| Patient list and lookups (logged in) | National IDs, dates of birth, medical notes, emails, phones, names |
| 60 bookings, default seed 26 | Names (including Arabic) and Egyptian phone numbers |
| Hard negative: a 14-digit booking reference | Looks like a national ID but isn't. Tests false positives |
| Phone inside free text, international `+20` format | Phones in unusual places and formats |
| Email in an extra field | Data the app ignores but that still travels on the network |
| National ID written with spaces | A real ID in a format the detector doesn't expect. Tests false negatives |

**How the answer key is made:** values the simulator injects are labelled because it knows what it sent. Responses are labelled by parsing their JSON and checking the field names (`password`, `nationalId`, `notes`, `phone`, `email`, `dob`, `name`, `fullName`). The session cookie is labelled from the `Set-Cookie` and `Cookie` headers. None of this reuses the detector's regular expressions.

**Unit of evaluation:** one unique *(type, value, direction)* item, for example "this phone number travelled in a request". A value seen many times counts once. LOW findings (server version, debug headers) describe the server rather than a person, so they're listed but not scored.

## Running it on the AWS server

Everything runs on the server in a Session Manager shell, so there's nothing to install or copy. The simulator talks to the app at `http://localhost`, and the detector listens on the **Docker network bridge**, where that traffic flows between the host and the `web` container.

Ask the team **not to use the site** during the run, otherwise their traffic counts as false positives.

**1. Get the latest code and find the Docker bridge name:**
```bash
cd /opt/clinic/repo && sudo git pull
BR=br-$(sudo docker network inspect devops_default -f '{{.Id}}' | cut -c1-12); echo $BR
```

**2. Start the detector on the bridge** with a fresh log file:
```bash
cd /opt/clinic/repo/detection/evaluate
sudo rm -f eval_findings.jsonl
sudo python3 ../leak_detector.py --iface $BR --ports 3000 --log eval_findings.jsonl --quiet &
```

**3. Run the simulator** (about 1 minute):
```bash
sudo python3 simulate_traffic.py --base-url http://localhost --bookings 60
```

**4. Stop the detector and score it:**
```bash
sudo pkill -INT -f leak_detector.py; sleep 2
sudo python3 evaluate.py --truth ground_truth.jsonl --findings eval_findings.jsonl --json results.json
```

Screenshot the table. `results.json` keeps the numbers.

The test appointments are deleted at the end, but the test *patients* stay in the database (the app has no endpoint to delete patients). Each run adds about 60 invented patients. That's harmless, and `docker compose down -v` clears them if you ever reset the database.

## Leaky vs hardened mode

The answer key is built from what the server **actually sent**, so the scores are valid in both modes. The **leaky** version (`ENABLE_TLS=false`) sends many more kinds of personal data (national IDs, notes, emails), which makes a richer test set. Use it for the headline numbers, and say in the report which mode you used.

## Things to say in the report

- **Precision** = TP / (TP + FP): when the detector raises an alarm, how often it's real.
- **Recall** = TP / (TP + FN): of all the personal data that travelled, how much it caught.
- The false positives come from the booking references (any 14-digit number starting with 2 or 3 looks like an Egyptian national ID). The false negatives come from IDs written with spaces. Both are limits of pattern matching, and fixing one tends to worsen the other.
- The scores depend on the mix of the test set: more hard negatives means lower precision. Report the test set composition (`simulate_traffic.py` prints it) next to the numbers.
- The simulator sends `X-Forwarded-Proto: https` so the app issues its secure session cookie over plain HTTP. That works because the app trusts that header from anyone, which is itself a small finding. Use `--no-forwarded-https` to switch it off. Without a cookie, the logged-in parts return 401 and the test set gets smaller.
- On the Docker bridge, traffic between Caddy and the app is **plain HTTP even when users connect over HTTPS**. TLS ends at Caddy. That's normal for a reverse proxy, but worth one sentence in the report.
