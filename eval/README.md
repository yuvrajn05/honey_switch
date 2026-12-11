# Evaluation: detection quality and proxy overhead

How well HoneySwitch tells attacks from normal traffic, and what the proxy costs
in speed. All measurements were run on 2026-12-11 and can be reproduced with the
commands at the end.

## Results after the detector rework (held-out half)

The detector was rewritten in `proxy/.../Detector.java`. The changes:
- **SQL injection:** look for SQL structure, not single characters. A quote is an attack only when followed by `OR`, `UNION`, a comment and so on. Also catch quote-less tautologies (`or 2 > 1`) and `sleep()`/`benchmark()` calls.
- **Command injection:** catch command chaining and substitution (`; cat`, `| id`, `$(...)`, backticks).
- **XSS:** catch any markup that starts with `<` and a letter, not only a fixed tag list.
- **Path traversal:** catch `../` and `/etc/passwd`.
- **Encoding:** check every value both as sent and after URL and HTML-entity decoding.

To avoid tuning the rules to the test data, the 5,615 inputs were split once, by a hash of each input, into two halves:
- a **dev half**, looked at while changing the rules
- a **test half**, scored only at the end

The table compares the original and the new detector on the same **test half**
(1,594 attacks, 1,243 normal inputs):

| Category | Original detector | New detector |
|---|---:|---:|
| SQL injection detected | 69.3% | 81.3% |
| XSS detected | 94.4% | 94.7% |
| Command injection / RCE detected | 74.9% | 96.7% |
| **All attacks detected** | **84.4%** | **93.3%** |
| Normal names flagged | 5.5% | 0.0% |
| Normal free text flagged | 75.5% | 0.0% |
| **All normal inputs flagged (false positives)** | **17.4%** | **0.0%** |
| Accuracy | 83.6% | 96.2% |

Per-category tables are in `results/baseline-test/` and `results/test/`. The misclassified test inputs of the new detector are in `results/test/`.

**Read the 0.0% with care:**
- **The normal inputs are generated.** Both halves come from the same name lists and the same 18 sentence templates, and the rules were written knowing those templates. Real traffic will produce some false positives. Two known examples are a quoted word followed by "or" (`the 'best' or ...`) and markup in a comment (`<b>`).
- **The split was not fully blind.** Before splitting, about 30 misclassified examples from the whole set were looked at, and some of them fall in the test half.
- **What is still missed:**
  - fragments that are not full attacks (`!`, `update`, a lone `&#x3c;`)
  - LDAP injection and format strings, which are out of scope
  - broken payloads (`<;IMG ...`)

**Speed:** the old and new proxies were benchmarked back to back with the same k6 run (50 VUs, 30 s): 12,804 vs 12,520 requests/s. That 2% difference is within run-to-run noise, so the extra decoding and rules have no measurable cost. Raw k6 summaries for the new proxy are in `results/v2/`.

## Jetty 9.4 → 12.1 upgrade check

The proxy moved from Jetty 9.4 (end of life) to Jetty 12.1. Two checks show the upgrade changed nothing:
- **Detection:** `python3 eval/run_eval.py test` through the Jetty 12 proxy rewrote `results/test/` with no git diff (same 1,487 / 107 / 0 / 1,243 confusion matrix).
- **Speed:** both versions benchmarked back to back with the same k6 runs, two rounds each (raw summaries in `results/jetty12/`):

| | Jetty 9.4 | Jetty 12.1 |
|---|---|---|
| Requests/s, 50 VUs, 30 s | 11,988 / 12,071 | 11,936 / 12,268 |
| p50 at 50 req/s | 1.29 / 1.41 ms | 1.50 / 1.44 ms |
| p99 at 50 req/s | 2.86 / 2.75 ms | 2.92 / 2.83 ms |
| Failed requests | 0 | 0 |

The differences are within the run-to-run spread. The machine was busier during this run than during the earlier benchmarks, so absolute latencies are about twice as high for both versions. Compare columns only within one table.

## Baseline (original detector, whole set)

### Detection

**Test set:** 5,615 labelled inputs (`dataset.jsonl`, built by `build_dataset.py`).

- **3,115 attacks** from [SecLists](https://github.com/danielmiessler/SecLists)
  (MIT licence, commit `d5bda8a`):
  - 480 SQL injection
  - 1,635 XSS
  - 1,000 command injection / RCE (a seeded sample of the 8,000+ commix lines)
- **2,500 normal inputs**, 500 per category, generated with a fixed seed:
  - names (SecLists name lists; 5% get an apostrophe surname such as O'Brien or D'Souza)
  - email addresses
  - numbers, dates and phone numbers
  - search phrases (SecLists English word list)
  - short free-text comments from 18 hand-written templates

**Method:** each input is sent through the running proxy as
`GET /api/users?q=<input>`. "Detected" means the proxy routed it to the honeypot.
`run_eval.py` tells the two apart by their responses. The proxy checks query
parameters, headers and body with the same function, so the query string stands in
for all three.

| Set | Category | Samples | Sent to honeypot | Rate |
|---|---|---:|---:|---:|
| attack | rce | 1000 | 744 | 74.4% |
| attack | sqli | 480 | 336 | 70.0% |
| attack | xss | 1635 | 1550 | 94.8% |
| **attack** | **all** | **3115** | **2630** | **84.4%** |
| benign | email | 500 | 0 | 0.0% |
| benign | name | 500 | 23 | 4.6% |
| benign | number | 500 | 0 | 0.0% |
| benign | search | 500 | 15 | 3.0% |
| benign | text | 500 | 365 | 73.0% |
| **benign** | **all** | **2500** | **403** | **16.1%** |

- **Detection rate (recall):** 84.4% (2,630 / 3,115)
- **False-positive rate:** 16.1% (403 / 2,500)
- **Precision:** 86.7%
- **Accuracy:** 84.2%
- **Errors:** 0 requests

Misclassified samples are listed in `results/missed_attacks.jsonl` and
`results/false_positives.jsonl`.

**What the numbers mean:**
- **False positives come from the SQL pattern.** It flags any `'` or `;`, so
  normal text with an apostrophe goes to the honeypot: "Can't log in", "my son's
  order", O'Brien. Every name false positive is an apostrophe surname, so the 4.6%
  mostly reflects the 5% share of such names in the set.
- **The overall false-positive rate depends on the mix.** It rises or falls with
  how much free text the set contains. The per-category rows are the honest view.
- **Missed SQLi** is mostly payloads without a quote or SQL keyword
  (` or 2 > 1`, ` or sleep(5)#`, curly quotes `’ or ‘1’=’1`).
- **Missed RCE** is mostly `&`, `|` or `$(...)` command chaining. The RCE regex
  only looks for `${`, `exec`, `system` and similar.
- **Some "attacks" are fragments, not full attacks.** SecLists fuzz lists include
  strings like `!` or `%3C`. They were kept rather than trimmed after seeing the
  results.

### Throughput and added latency (k6)

**Method:** k6 (`k6/bench.js`) sends only normal requests, each to two targets:
- the real backend directly (`:3001`)
- the same backend through the proxy (`:8080`)

**Setup:** the proxy, both Node backends and k6 ran on the same 4-vCPU Linux
container, so they compete for CPU. Absolute numbers depend on the machine.

| Run | Target | Requests/s | p50 | p95 | p99 |
|---|---|---:|---:|---:|---:|
| Fixed 50 req/s, 30 s | backend direct | 50 | 0.59 ms | 0.91 ms | 1.11 ms |
| Fixed 50 req/s, 30 s | through proxy | 50 | 1.25 ms | 2.16 ms | 2.75 ms |
| 50 VUs flat out, 30 s | backend direct | 16,591 | 2.59 ms | 5.43 ms | 7.83 ms |
| 50 VUs flat out, 30 s | through proxy | 9,246 | 1.76 ms | 33.0 ms | 49.5 ms |

- **Latency the proxy adds** at a steady 50 req/s: about **+0.7 ms at p50** and
  **+1.6 ms at p99**.
- **Throughput through the proxy:** about **9,200 requests/s**, roughly 555,000
  requests/min.
  - 0 failed requests.
  - Every response came from the real backend, not the honeypot.
- **Run-to-run variation:** an earlier identical run measured 9,963 req/s and
  +0.5 ms / +0.7 ms (p50 / p99). Treat these as approximate.

Raw k6 summaries are in `results/k6-*.json`.

## Reproduce

Requirements: Java 11+, Maven, Node.js, Python 3, Docker (for k6).

```bash
# 1. dataset (already committed; rebuild only if you change it)
git clone --depth 1 https://github.com/danielmiessler/SecLists.git /tmp/SecLists
git -C /tmp/SecLists checkout d5bda8ae2d59ef644dec34d6da5e76f78d62f807
python3 eval/build_dataset.py /tmp/SecLists

# 2. start the backends and the proxy
#    (logging only records attacks; it does not change routing)
mvn -q package
(cd demo && npm ci && (node app.js &) && (node honeypot.js &))
# logging off; rate limit off, since every eval request comes from one IP
sed -e 's/^logging.enabled=true/logging.enabled=false/' \
    -e 's/^ratelimit.requests_per_minute=.*/ratelimit.requests_per_minute=0/' \
    proxy/config.properties > /tmp/eval.properties
java -jar proxy/target/honeyswitch-proxy.jar /tmp/eval.properties &

# 3. detection: whole set, or one half (dev / test)
python3 eval/run_eval.py
python3 eval/run_eval.py test

# 4. benchmark (repeat with TARGET=http://localhost:3001 and MODE=throughput)
docker run --rm --network host -v "$PWD/eval/k6:/k6" \
  -e TARGET=http://localhost:8080 -e MODE=latency grafana/k6 run /k6/bench.js
```
