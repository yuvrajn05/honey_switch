# HoneySwitch

[![CI](https://github.com/yuvrajn05/honey_switch/actions/workflows/ci.yml/badge.svg)](https://github.com/yuvrajn05/honey_switch/actions/workflows/ci.yml)

**Live demo:** https://honeyswitch-demo.onrender.com (free tier: the first request after 15 idle minutes takes about a minute)

A security reverse proxy written in Java (Jetty 12). It inspects every incoming HTTP request for **SQL injection, XSS, command injection (RCE) and path traversal**. Clean requests are forwarded to the real backend. Suspicious ones are silently diverted to a **honeypot** decoy that answers with fake success, and the attacker's IP, request and payload are logged to MariaDB. A Spring Boot admin API and a Flask dashboard read the attack log.

Started as a course project (Feb–Apr 2025), then rebuilt with a measured detector, a Spring Boot API, rate limiting, Docker Compose and CI.

## Results

All numbers come from runs in [`eval/`](eval/README.md), where the commands, raw outputs and caveats are.

| What | Result |
|---|---|
| Attacks detected (held-out test set) | **93.3%** of 1,594 SQLi / XSS / RCE payloads from SecLists |
| Normal inputs wrongly flagged | **0.0%** of 1,243 generated inputs (names like O'Brien, emails, free text) |
| Accuracy | 96.2% on 2,837 held-out inputs (the original detector: 83.6%, with 17.4% false positives) |
| Latency the proxy adds | about **+0.3 ms at p50**, +0.5 ms at p99 (k6, steady 50 req/s) |
| Throughput through the proxy | **12,500–14,100 requests/s** across runs (k6, 50 virtual users, 30 s, 0 failed) |

The 0.0% false-positive rate is on generated normal inputs. Real traffic will see some false positives, as explained in [`eval/`](eval/README.md). The benchmark ran the proxy, the backends and k6 on one 4-vCPU machine.

## Screenshots

Demo page (`demo/public/index.html`, served through the proxy at `/`). Each button loads an example attack into the box with a one-line explanation; you can edit it before pressing Send, and the page shows which backend answered.

![Live demo page](docs/screenshots/live-demo.png)

Flask dashboard. The top four rows are real attacks sent through the proxy; the rest is sample data from `dashboard/populate_db.py`.

![Dashboard: attack log](docs/screenshots/dashboard-logs.png)

![Dashboard: analysis](docs/screenshots/dashboard-analysis.png)

Admin API, same data:

```console
$ curl -H "X-API-Key: $ADMIN_API_KEY" "localhost:8081/api/attacks?limit=1"
[{"id":975,"ipAddress":"172.19.0.1","method":"GET","requestUri":"/api/users",
  "queryString":"q=../../etc/passwd","userAgent":"curl/8.5.0",
  "attackType":"Path Traversal","timestamp":"2026-12-11T13:53:16"}]
```

## Architecture

```mermaid
flowchart LR
    C[Client] --> M["Proxy (Java, Jetty) :8080<br/>rate limit → Detector"]
    M -- clean --> R["Real backend<br/>(Node/Express) :3001"]
    M -- attack --> H["Honeypot<br/>(Node/Express) :3002"]
    M -- attack logs --> D[(MariaDB<br/>security_logs)]
    F["Dashboard<br/>(Flask) :5000"] --> D
    A["Admin API<br/>(Spring Boot) :8081"] --> D
```

For each request the proxy:
1. Checks the client IP's rate limit and answers `429` when it is over.
2. Runs `Detector` on the URL path, every query/form parameter, every header except a few standard ones (`Host`, `Accept`…) and the browser-generated `Sec-CH-*` / `Sec-Fetch-*` headers, and the POST/PUT body. Each value is checked as sent and after URL and HTML-entity decoding. The `security.check.*` switches in `config.properties` turn each part off; the proxy refuses to start if one is not exactly `true` or `false`.
3. Forwards clean requests to the real backend. Attacks go to the honeypot, and when DB logging is on, the attack is written to MariaDB.

## Project layout

| Path | What it is |
|---|---|
| `pom.xml` | Parent Maven build: `mvn package` builds and tests every module |
| `proxy/` | The proxy: `ProxyServer.java` (routing, DB logging) and `Detector.java` (regex rules), with unit tests |
| `proxy/config.properties` | Port, backend URLs, DB URL, rate limit, which request parts to check (no secrets) |
| `admin-api/` | Spring Boot admin/analytics API: read-only JSON over the attack log, protected by an API key |
| `db/` | Database schema (`setup_db.sql`) and reset script |
| `dashboard/` | Flask dashboard (`app.py`) and a sample-data generator (`populate_db.py`) |
| `demo/` | Demo real backend (`app.js`, also serves the demo page in `public/`) and honeypot (`honeypot.js`) |
| `scripts/` | `setup.sh` (build and start everything) and `stop.sh` |
| `docs/screenshots/` | README screenshots |
| `.github/workflows/` | CI workflow |
| `render/`, `render.yaml` | Single-container image and Blueprint for the public demo on Render |
| `eval/` | Labelled detection test set, evaluation script and k6 benchmark, with results |

## Running it with Docker (recommended)

Needs Docker with Compose (Docker Desktop on Windows/WSL works).

```bash
cp .env.example .env    # then fill in DB_USERNAME, DB_PASSWORD and ADMIN_API_KEY
docker compose up --build
```

| Service | URL | Notes |
|---|---|---|
| proxy | http://localhost:8080 | Send all traffic here; `/` is the demo page |
| dashboard | http://localhost:5000 | Flask attack-log viewer |
| admin-api | http://localhost:8081 | Needs the `X-API-Key` header (see below) |
| backend, honeypot, db | not published | Reachable only inside the compose network, so traffic has to go through the proxy |

The database lives in the `db-data` volume, so logged attacks survive `docker compose down`. `docker compose down -v` deletes it. The Java images are built in two stages: Maven compiles the jar, and only the jar is copied into a JRE image. All services run as non-root users.

## Public demo on Render

`render/Dockerfile` packs the proxy, the real backend and the honeypot into one container for Render's free plan (512 MB RAM, one public port). It has no MariaDB, so attacks are routed but not logged, and there is no dashboard or admin API. Under `docker run --memory=512m` it used 82 MiB after the six demo requests.

```bash
docker build -f render/Dockerfile -t honeyswitch-render .
docker run --rm -p 8080:8080 honeyswitch-render    # open http://localhost:8080
```

To deploy: Render dashboard → New → Blueprint → this repo (reads `render.yaml`). Free services sleep after 15 idle minutes, so the first request after that takes about a minute. Behind Render's load balancer every visitor shares one client IP, so the 600/min rate limit is one shared limit.

## Running it without Docker (Linux / WSL)

**Requirements:** Java 17+, Maven, Node.js, MariaDB, Python 3 (for the dashboard).

```bash
# Builds the proxy, installs Node deps, creates the DB, starts proxy + backends.
# On first run it asks for your MariaDB username/password and saves them to
# .env (git-ignored). You can also create .env yourself from .env.example.
./scripts/setup.sh
```

Then send traffic to the proxy:

```bash
curl -i http://localhost:8080/api/users                                       # → real backend
curl -i "http://localhost:8080/api/users?id=1%27%20OR%20%271%27%3D%271"         # SQLi → honeypot
curl -i -X POST http://localhost:8080/api/users -H "Content-Type: application/json" \
     -d '{"username": "<script>alert(1)</script>", "email": "a@example.com"}'  # XSS → honeypot
```

Dashboard:

```bash
pip install flask mysql-connector-python
set -a; . ./.env; set +a
cd dashboard && python app.py   # http://localhost:5000
```

Admin API (needs `ADMIN_API_KEY` and the DB variables in `.env`; `setup.sh` already built the jar):

```bash
set -a; . ./.env; set +a
java -jar admin-api/target/honeyswitch-admin-api.jar      # http://localhost:8081
curl -H "X-API-Key: $ADMIN_API_KEY" "localhost:8081/api/attacks?limit=20"
```

| Endpoint | Returns |
|---|---|
| `GET /api/attacks?limit=&type=&ip=` | Newest logged attacks (limit 1–500, default 50), optionally filtered by attack type or IP |
| `GET /api/stats/summary` | Total attacks and the count per attack type |
| `GET /api/stats/top-ips?limit=` | IPs with the most logged attacks |
| `GET /actuator/health` | `UP`/`DOWN`, including a database check. No key needed, so load balancers and probes can call it |

Every `/api/...` call without the right `X-API-Key` header gets `401`.

Stop everything with `./scripts/stop.sh`. Logs go to `demo/logs/`.

### Configuration

| Variable (in `.env`) | Purpose |
|---|---|
| `DB_USERNAME`, `DB_PASSWORD` | MariaDB credentials (required when `logging.enabled=true`) |
| `DB_URL` | Optional, overrides `db.url` in `config.properties` |
| `BACKEND_REAL_URL`, `BACKEND_HONEYPOT_URL` | Optional, override the backend URLs in `config.properties` |
| `RATE_LIMIT_PER_MINUTE` | Optional, overrides `ratelimit.requests_per_minute` (default 600, `0` turns it off) |
| `ADMIN_API_KEY` | Key the admin API requires in the `X-API-Key` header. The API refuses to start without one |
| `FLASK_DEBUG` | `1` enables Flask debug mode. Off by default, never enable it on a reachable host |

**Rate limiting:** the proxy allows at most `ratelimit.requests_per_minute` requests per client IP in each one-minute window and answers `429 Too Many Requests` (with `Retry-After: 60`) above that. It uses the TCP peer address and ignores `X-Forwarded-For`, which clients can forge.

The firewall block/unblock buttons in the dashboard run `sudo ip6tables` (Linux) or `netsh` (Windows), so they need those privileges. Only valid IP addresses are accepted.

## Tests and CI

```bash
mvn verify    # 52 unit tests: Detector, RateLimiter, header skip list, admin API (on in-memory H2)
```

GitHub Actions (`.github/workflows/ci.yml`) runs on every push and pull request:
1. `mvn -B verify` on JDK 17.
2. `docker compose up --build`, then a smoke test. It checks that clean traffic reaches the backend, a SQL injection gets the honeypot's reply, the admin API rejects a missing key, and the attack was logged.

The detection evaluation and the k6 benchmark are run by hand. See [`eval/`](eval/README.md).

## Known limitations

- Detection is regex-based. The normal inputs in the test set are generated, so real traffic will see some false positives. Fragments, LDAP injection and format-string attacks are not caught.
- Jetty itself rejects `..` path traversal in the URL path with `400 Bad Request` before the detector sees it, so those requests are blocked but not sent to the honeypot or logged.
- The eval set has no browser traffic. A live Chrome check found that Chrome's `Sec-CH-UA` header (`"Chromium";v="158"`) matched the SQLi rule and sent every Chrome request to the honeypot; those headers are now skipped. Other real-world headers may still cause false positives the 0.0% figure doesn't cover.
- An attack found only in a header is logged with the type `Unknown`, because the type is worked out from the path, parameters and body.
- On Linux the block button always uses `ip6tables`, so blocking an IPv4 address fails. In Docker the dashboard has no firewall access, so the button does nothing there.
- Behind Docker's port mapping, requests sent from the same machine all come from the Docker gateway IP, so they share one rate-limit bucket.

## Tech stack

Java 17 · Jetty 12 · Spring Boot 4 · Maven · JUnit 5 · Docker Compose · GitHub Actions · k6 · MariaDB (JDBC) · Python · Flask · Node.js · Express
