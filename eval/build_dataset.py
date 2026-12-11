"""Build the labelled evaluation set (eval/dataset.jsonl).

Attack payloads come from SecLists (MIT licence) at a pinned commit. Normal
("benign") inputs are generated with a fixed seed from SecLists name, email-domain
and English word lists, plus a few hand-written sentence templates.

Usage: python3 eval/build_dataset.py <path-to-SecLists-checkout>
"""

import json
import random
import sys
import urllib.parse
from pathlib import Path

SECLISTS_COMMIT = "d5bda8ae2d59ef644dec34d6da5e76f78d62f807"
SEED = 42
OUT = Path(__file__).with_name("dataset.jsonl")

ATTACK_FILES = {
    "sqli": [
        "Fuzzing/Databases/SQLi/Generic-SQLi.txt",
        "Fuzzing/Databases/SQLi/Generic-BlindSQLi.fuzzdb.txt",
        "Fuzzing/Databases/SQLi/quick-SQLi.txt",
        "Fuzzing/Databases/SQLi/sqli.auth.bypass.txt",
        "Fuzzing/Databases/SQLi/MSSQL.fuzzdb.txt",
        "Fuzzing/Databases/SQLi/MySQL.fuzzdb.txt",
        "Fuzzing/Databases/SQLi/Oracle.fuzzdb.txt",
    ],
    "xss": [
        "Fuzzing/XSS/human-friendly/XSS-Jhaddix.txt",
        "Fuzzing/XSS/human-friendly/XSS-RSNAKE.txt",
        "Fuzzing/XSS/human-friendly/XSS-payloadbox.txt",
    ],
    # commix lines are URL-encoded and highly repetitive, so they are decoded
    # once and sampled (RCE_SAMPLE) to keep the classes roughly balanced
    "rce": ["Fuzzing/command-injection-commix.txt", "Fuzzing/UnixAttacks.fuzzdb.txt"],
}
RCE_SAMPLE = 1000
PER_BENIGN_CATEGORY = 500

# Templates for free-text input such as comments, reviews and addresses.
# Apostrophes, semicolons and words like "select" or "update" are normal in
# real text, so they are deliberately present.
SENTENCES = [
    "I'd like to {w} my order",
    "Please {w} the delivery address; I moved last week",
    "Can't log in after the {w} update",
    "Great {w}, arrived on time",
    "Don't send the {w} before Monday",
    "Where's my {w}?",
    "The {w} doesn't work on my phone",
    "Select the {w} option and click save",
    "We'll pick up the {w} tomorrow",
    "Thanks! The {w} was exactly what I needed",
    "Order #{n}: {w} missing from the box",
    "My son's {w} broke after two days",
    "Delete my old {w} address please",
    "It's the second time the {w} arrived late",
    "Price drop on {w}? Let me know",
    "Flat {n}, {W} Road; ring the bell twice",
    "Update: the {w} is fine now",
    "Is the {w} available in size {n}?",
]
APOSTROPHE_SURNAMES = ["O'Brien", "O'Connor", "D'Souza", "D'Costa", "O'Neil", "D'Mello", "O'Reilly"]


def read_lines(root, rel):
    raw = (root / rel).read_bytes().decode("utf-8", errors="replace")
    return [line for line in raw.splitlines() if line.strip() and not line.startswith("#")]


def attacks(root, rng):
    rows = []
    for category, files in ATTACK_FILES.items():
        payloads = []
        for rel in files:
            lines = read_lines(root, rel)
            if "commix" in rel:
                lines = [urllib.parse.unquote(line) for line in lines]
            payloads += lines
        payloads = sorted(set(payloads))
        if category == "rce" and len(payloads) > RCE_SAMPLE:
            payloads = rng.sample(payloads, RCE_SAMPLE)
        rows += [{"label": "attack", "category": category, "payload": p} for p in payloads]
    return rows


def benign(root, rng):
    first = read_lines(root, "Usernames/Names/forenames-india-top1000.txt") + read_lines(
        root, "Usernames/Names/femalenames-usa-top1000.txt"
    )
    last = [s.title() for s in read_lines(root, "Usernames/Names/familynames-usa-top1000.txt")]
    domains = read_lines(root, "Fuzzing/email-top-100-domains.txt")
    words = [w for w in read_lines(root, "Miscellaneous/lang-english.txt") if w.isascii()]
    n = PER_BENIGN_CATEGORY

    def surname():
        return rng.choice(APOSTROPHE_SURNAMES) if rng.random() < 0.05 else rng.choice(last)

    gen = {
        "name": lambda: f"{rng.choice(first)} {surname()}",
        "email": lambda: f"{rng.choice(first).lower()}.{rng.choice(last).lower()}{rng.randint(1, 99)}@{rng.choice(domains)}",
        "number": lambda: rng.choice(
            [
                str(rng.randint(1, 10**6)),
                f"{rng.randint(2000, 2026)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
                f"+91 {rng.randint(70000, 99999)} {rng.randint(10000, 99999)}",
                f"{rng.randint(1, 999)}.{rng.randint(0, 99):02d}",
            ]
        ),
        "search": lambda: " ".join(rng.choice(words) for _ in range(rng.randint(1, 4))),
        "text": lambda: rng.choice(SENTENCES).format(
            w=rng.choice(words), W=rng.choice(words).title(), n=rng.randint(1, 999)
        ),
    }
    rows = []
    for category, make in gen.items():
        values = set()
        while len(values) < n:
            values.add(make())
        rows += [{"label": "benign", "category": category, "payload": v} for v in sorted(values)]
    return rows


def main():
    root = Path(sys.argv[1])
    rng = random.Random(SEED)
    rows = attacks(root, rng) + benign(root, rng)
    with OUT.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    counts = {}
    for row in rows:
        key = (row["label"], row["category"])
        counts[key] = counts.get(key, 0) + 1
    for (label, category), c in sorted(counts.items()):
        print(f"{label:7} {category:7} {c}")
    print(f"total {len(rows)} -> {OUT}")


if __name__ == "__main__":
    main()
