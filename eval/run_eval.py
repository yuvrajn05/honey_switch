"""Send every labelled sample through the running proxy and score the routing.

Each payload goes in as a query parameter: GET <proxy>/api/users?q=<payload>.
The two demo backends answer differently, so the response shows where the
proxy sent the request: the real backend returns a JSON list of users, the
honeypot returns {"status": "success", ...}. "Detected" means "sent to the
honeypot".

The set is split once, by a hash of each payload, into a "dev" half (looked at
while changing the detection rules) and a "test" half (held out, only scored).
Report the test half: rules tuned on dev cannot have been fitted to it.

Usage: python3 eval/run_eval.py [all|dev|test] [proxy-url]
       (defaults: all, http://localhost:8080)
"""

import hashlib
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
SPLIT = sys.argv[1] if len(sys.argv) > 1 else "all"
PROXY = sys.argv[2] if len(sys.argv) > 2 else "http://localhost:8080"


def split_of(payload):
    return "dev" if int(hashlib.sha256(payload.encode()).hexdigest(), 16) % 2 == 0 else "test"


def route(payload):
    url = f"{PROXY}/api/users?q={urllib.parse.quote(payload, safe='')}"
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            body = json.loads(r.read())
    except (urllib.error.URLError, ValueError, OSError) as e:
        return f"error: {getattr(e, 'code', type(e).__name__)}"
    if isinstance(body, list):
        return "real"
    if isinstance(body, dict) and body.get("status") == "success":
        return "honeypot"
    return "error: unexpected body"


def main():
    rows = [json.loads(line) for line in (HERE / "dataset.jsonl").open(encoding="utf-8")]
    if SPLIT != "all":
        rows = [r for r in rows if split_of(r["payload"]) == SPLIT]
    # the honeypot waits 2 s before answering, so run requests in parallel
    with ThreadPoolExecutor(max_workers=64) as pool:
        routes = list(pool.map(lambda r: route(r["payload"]), rows))

    per = Counter()
    errors = Counter()
    for row, where in zip(rows, routes):
        if where.startswith("error"):
            errors[(row["label"], row["category"], where)] += 1
            continue
        per[(row["label"], row["category"], where)] += 1

    def count(label, category=None, where=None):
        return sum(
            c for (l, cat, w), c in per.items()
            if l == label and (category is None or cat == category) and (where is None or w == where)
        )

    lines = ["| Set | Category | Samples | Sent to honeypot | Rate |", "|---|---|---:|---:|---:|"]
    for label in ("attack", "benign"):
        for category in sorted({cat for (l, cat, _) in per if l == label}):
            n, h = count(label, category), count(label, category, "honeypot")
            lines.append(f"| {label} | {category} | {n} | {h} | {h / n:.1%} |")
        n, h = count(label), count(label, where="honeypot")
        lines.append(f"| **{label}** | **all** | **{n}** | **{h}** | **{h / n:.1%}** |")

    tp, fn = count("attack", where="honeypot"), count("attack", where="real")
    fp, tn = count("benign", where="honeypot"), count("benign", where="real")
    summary = {
        "samples_scored": tp + fn + fp + tn,
        "errors": sum(errors.values()),
        "detection_rate": tp / (tp + fn),
        "false_positive_rate": fp / (fp + tn),
        "precision": tp / (tp + fp) if tp + fp else None,
        "accuracy": (tp + tn) / (tp + fn + fp + tn),
        "confusion": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "error_breakdown": {" / ".join(k): v for k, v in errors.items()},
    }
    print("\n".join(lines))
    print(json.dumps(summary, indent=2))

    # keep the misclassified samples, they show what the regexes get wrong
    missed = [r for r, w in zip(rows, routes) if r["label"] == "attack" and w == "real"]
    false_pos = [r for r, w in zip(rows, routes) if r["label"] == "benign" and w == "honeypot"]
    out = HERE / "results" if SPLIT == "all" else HERE / "results" / SPLIT
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (out / "table.md").write_text("\n".join(lines) + "\n")
    for name, items in (("missed_attacks.jsonl", missed), ("false_positives.jsonl", false_pos)):
        with (out / name).open("w", encoding="utf-8") as f:
            f.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in items)


if __name__ == "__main__":
    main()
