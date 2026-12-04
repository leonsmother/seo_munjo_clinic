#!/usr/bin/env python3
"""
Compare the leak detector's findings with the simulator's answer key.

Unit of evaluation: one unique (rule, value, direction) item, e.g. "this phone
number travelled in a request". The same value seen many times counts once.

  TP  found by the detector and really in the traffic
  FP  found by the detector but not in the answer key (false alarm)
  FN  in the answer key but missed by the detector

  precision = TP / (TP + FP)     "when it raises an alarm, how often is it right?"
  recall    = TP / (TP + FN)     "of all the leaks, how many did it catch?"

LOW findings (server version, debug headers, stack traces) describe the server,
not a person, so they are reported separately and not scored.

Usage:
    python3 evaluate.py --truth ground_truth.jsonl --findings eval_findings.jsonl
"""

import argparse
import json
from collections import defaultdict

PERSONAL_CATEGORIES = {"credentials", "identifier", "contact", "special-category"}


def load_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def pct(x):
    return "  n/a" if x is None else "%5.1f%%" % (100 * x)


def ratio(a, b):
    return a / b if b else None


def main():
    ap = argparse.ArgumentParser(description="Score the leak detector against the simulator's answer key.")
    ap.add_argument("--truth", default="ground_truth.jsonl")
    ap.add_argument("--findings", default="eval_findings.jsonl")
    ap.add_argument("--show", type=int, default=15, help="how many FP/FN examples to list (default 15)")
    ap.add_argument("--json", help="also write the results to this JSON file")
    args = ap.parse_args()

    truth_rows = load_jsonl(args.truth)
    messages = [r for r in truth_rows if r["type"] == "message"]
    labels = [r for r in truth_rows if r["type"] == "label"]
    findings = load_jsonl(args.findings)

    truth = {}
    for r in labels:
        truth.setdefault((r["rule"], r["value_sha256_12"], r["direction"]), r)

    detected, low = {}, defaultdict(int)
    for f in findings:
        if f["category"] not in PERSONAL_CATEGORIES:
            low[f["rule"]] += 1
            continue
        detected.setdefault((f["rule"], f["value_sha256_12"], f["direction"]), f)

    rules = sorted({k[0] for k in truth} | {k[0] for k in detected})
    per_rule = {}
    tp_all = fp_all = fn_all = 0
    for rule in rules:
        t = {k for k in truth if k[0] == rule}
        d = {k for k in detected if k[0] == rule}
        tp, fp_, fn = len(t & d), len(d - t), len(t - d)
        tp_all, fp_all, fn_all = tp_all + tp, fp_all + fp_, fn_all + fn
        per_rule[rule] = {"TP": tp, "FP": fp_, "FN": fn,
                          "precision": ratio(tp, tp + fp_), "recall": ratio(tp, tp + fn)}

    precision = ratio(tp_all, tp_all + fp_all)
    recall = ratio(tp_all, tp_all + fn_all)
    f1 = (2 * precision * recall / (precision + recall)) if precision and recall else None

    neg_msgs = sum(1 for m in messages if m["labels"] == 0)
    print("=" * 74)
    print("Leak detector evaluation")
    print("=" * 74)
    print("Test set: %d messages (%d requests + %d responses)" % (
        len(messages), sum(m["direction"] == "request" for m in messages),
        sum(m["direction"] == "response" for m in messages)))
    print("          %d messages contain personal data, %d contain none" % (len(messages) - neg_msgs, neg_msgs))
    print("          %d unique labelled items (rule + value + direction)" % len(truth))
    print("Detector: %d unique personal-data findings, %d LOW server-info findings (not scored)\n" % (
        len(detected), sum(low.values())))

    print("%-16s %5s %5s %5s %10s %10s" % ("rule", "TP", "FP", "FN", "precision", "recall"))
    print("-" * 56)
    for rule in rules:
        r = per_rule[rule]
        print("%-16s %5d %5d %5d %10s %10s" % (rule, r["TP"], r["FP"], r["FN"], pct(r["precision"]), pct(r["recall"])))
    print("-" * 56)
    print("%-16s %5d %5d %5d %10s %10s" % ("OVERALL", tp_all, fp_all, fn_all, pct(precision), pct(recall)))
    print("F1 score: %s" % pct(f1))

    fps = [detected[k] for k in sorted(set(detected) - set(truth))]
    fns = [truth[k] for k in sorted(set(truth) - set(detected))]
    if fps:
        print("\nFalse positives (detector alarm, not personal data per the answer key):")
        for f in fps[:args.show]:
            print("  %-14s %-8s %-18s %s" % (f["rule"], f["direction"], f["value_masked"], f.get("http", "")))
        if len(fps) > args.show:
            print("  ... and %d more" % (len(fps) - args.show))
    if fns:
        print("\nFalse negatives (real personal data the detector missed):")
        for t in fns[:args.show]:
            print("  %-14s %-8s %-18s %s" % (t["rule"], t["direction"], t["hint"], t["endpoint"]))
        if len(fns) > args.show:
            print("  ... and %d more" % (len(fns) - args.show))
    if low:
        print("\nLOW server-info findings (not scored): " + ", ".join("%s=%d" % kv for kv in sorted(low.items())))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump({"messages": len(messages), "messages_without_personal_data": neg_msgs,
                       "labelled_items": len(truth), "TP": tp_all, "FP": fp_all, "FN": fn_all,
                       "precision": precision, "recall": recall, "f1": f1, "per_rule": per_rule}, f, indent=2)
        print("\nResults written to %s" % args.json)


if __name__ == "__main__":
    main()
