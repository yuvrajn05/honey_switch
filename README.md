# HoneySwitch

A security reverse proxy written in Java (Jetty). It inspects every incoming HTTP request for **SQL injection, XSS and remote-code-execution** patterns. Clean requests are forwarded to the real backend; suspicious ones are silently diverted to a **honeypot** decoy, and the attacker's IP, request and payload are logged to MariaDB. A Flask dashboard shows the attack logs and can block IPs at the firewall.

Course project, Feb–Apr 2025.

## Architecture

```mermaid
flowchart LR
    C[Client] --> M["Security middleware<br/>(Java, Jetty) :8080"]
    M -- clean --> R["Real backend<br/>(Node/Express) :3001"]
    M -- SQLi / XSS / RCE --> H["Honeypot<br/>(Node/Express) :3002"]
    M -- attack logs --> D[(MariaDB<br/>security_logs)]
    F["Dashboard<br/>(Flask) :5000"] --> D
    A["Admin API<br/>(Spring Boot) :8081"] --> D
```

## Project layout

| Path | What it is |
|---|---|
| `pom.xml` | Parent Maven build: `mvn package` builds and tests every module |
| `proxy/` | The proxy: `ProxyServer.java` (routing, DB logging) and `Detector.java` (regex rules), with unit tests |
| `proxy/config.properties` | Ports, backend URLs, which request parts to check (no secrets) |
| `admin-api/` | Spring Boot admin/analytics API: read-only JSON over the attack log, protected by an API key |
| `db/` | Database schema (`setup_db.sql`) and reset script |
| `dashboard/` | Flask dashboard (`app.py`) and a sample-data generator (`populate_db.py`) |
| `demo/` | Demo real backend (`app.js`) and honeypot (`honeypot.js`) |
| `scripts/` | `setup.sh` (build and start everything) and `stop.sh` |
| `eval/` | Labelled detection test set, evaluation script and k6 benchmark, with results |

## Running it (Linux / WSL)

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
| `ADMIN_API_KEY` | Key the admin API requires in the `X-API-Key` header. The API refuses to start without one |
| `FLASK_DEBUG` | `1` enables Flask debug mode. Off by default, never enable it on a reachable host |

The firewall block/unblock buttons in the dashboard run `sudo ip6tables` (Linux) or `netsh` (Windows), so they need those privileges. Only valid IP addresses are accepted.

## Known limitations

- Detection is regex-based. On a held-out labelled set it catches 93.3% of attacks and flags 0.0% of the normal inputs ([eval/](eval/README.md)). The normal inputs are generated, so real traffic will see some false positives. Fragments, LDAP injection and format-string attacks are not caught.
- On Linux the block button always uses `ip6tables`, so blocking an IPv4 address fails.

## Tech stack

Java 17 · Jetty 9 · Spring Boot 4 · Maven · MariaDB (JDBC) · Python · Flask · Node.js · Express
