# Threat-Informed Attack-Path & Control Assurance Platform

**Turns scan results and an asset inventory into a graph of how an attacker actually reaches your crown jewels — then tells you the one fix that closes the most of it per engineering hour.**

It loads your inventory and scan findings into Neo4j alongside public threat intelligence — MITRE ATT&CK, MITRE D3FEND, NIST NVD, CISA KEV, FIRST EPSS, CWE/CAPEC, and the Center for Threat-Informed Defense (CTID) mappings — and answers three questions a vulnerability count alone can't:

1. **How can an attacker get from the internet to my crown jewels?** The *k* most likely attack paths, scored from real CVE exploitability data, not just CVSS.
2. **How exposed am I, in one number?** A likelihood score per crown jewel and for the whole organization.
3. **What should I fix first?** A greedy remediation plan across patches, NIST 800-53, ATT&CK mitigations, D3FEND and AWS controls — each step costed in engineering hours, ordered by risk removed per hour, and fitted to a budget if you set one.

[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](backend/Dockerfile)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.128-009688?logo=fastapi&logoColor=white)](backend/requirements.txt)
[![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=white)](frontend/package.json)
[![Neo4j](https://img.shields.io/badge/Neo4j-5.26-008CC1?logo=neo4j&logoColor=white)](docker-compose.yml)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](docker-compose.yml)
[![MCP](https://img.shields.io/badge/MCP-server-6E56CF)](#use-it-from-claude-mcp)

---

## Contents

- [Demo](#demo)
- [What it looks like](#what-it-looks-like)
- [Everything it does](#everything-it-does)
- [Quick start](#quick-start)
- [Using it on your own environment](#using-it-on-your-own-environment)
- [How the risk model works](#how-the-risk-model-works)
- [How much to trust it](#how-much-to-trust-it) — validated against real exploitation, not just claimed
- [AWS (phase 2)](#aws-phase-2)
- [Use it from Claude (MCP)](#use-it-from-claude-mcp)
- [Data sources](#data-sources)
- [API reference](#api-reference)
- [Tests](#tests)
- [Known limits / not built yet](#known-limits--not-built-yet)

---

## Demo

![Live screen recording of the app's features in use: search, the What-if simulator, an advisory check and the fix plan](docs/screenshots/demo.gif)

*Real features in use (live recording, nothing sped up): searching for an asset · the **What-if simulator** dropping exposure from 14.7% to 2.0% and turning a crown jewel unreachable as fixes toggle · an **advisory check** finding which assets a pasted Log4Shell alert affects · the **fix plan** computing the risk-per-hour remediation order.*

## What it looks like

**Overview** — one page answering "how exposed are we, and to whom," with the data gaps that make the numbers imperfect shown plainly rather than hidden:

![Overview dashboard: org exposure, routes to each crown jewel, fix-now findings, data health](docs/screenshots/overview.png)

**Attack replay** — walk the most likely route hop by hop, with the exploit, the ATT&CK technique, whether a public detection rule would catch it, and what patching that hop leaves:

![Attack replay: step-by-step walkthrough of a route to db-prod](docs/screenshots/replay.png)

**Fix plan with sensitivity testing** — before you trust an ordering, see whether it survives when the model's assumptions change:

![Fix plan: greedy remediation ordered by risk cut per hour, with an 8-scenario sensitivity table](docs/screenshots/fix-plan.png)

## Everything it does

**Prioritization**
- **Worklist** — every finding gets a priority from its *role in the attack graph*, not CVSS alone: **Fix now** (best exploit on a route to a crown jewel, or exploited in the wild and reachable), **This month**, **This quarter**, **Backlog**. Each gets a due date (7/30/90/180 days from first seen), an owner, and the fixed version. Filterable; exports to CSV for Jira, ServiceNow or a spreadsheet, per owner or in full.
- **Triage** — accept a risk (reason + review date, after which it reopens) or mark a false positive (reason required, removed from the attack graph). Both logged for later review.
- **Fix plan** — greedy, risk-per-hour remediation across patches and four control frameworks, fitted to a budget. On the demo data: 92 engineer-hours to the same exposure that risk-only ordering needs 128 hours for.
- **Chokepoints** — the fewest assets whose lockdown cuts *every* route to a crown jewel (a minimum vertex cut over the whole graph, not just the top-k paths), plus which assets and exploits carry the most route risk.

**Investigation**
- **Attack paths / Replay** — the likely routes to each crown jewel, and a hop-by-hop walkthrough with technique, detection coverage, weakening controls, and the attacker's next-best exploit if you patch this one.
- **Blast radius** (each asset's page) — "this host is compromised, now what?": every asset reachable from it, likelihood, route, and what isolating it buys.
- **What-if simulator** — toggle any fix live (patch, control, IAM revoke) and watch exposure and the graph react. Nothing is saved.
- **Chat (RAG)** — ask the graph questions in plain English; every factual sentence must cite a real record (`[T1190]`, `[CVE-2021-44228]`, `[PATH-db-prod-1]`), and invented citations are stripped and flagged.
- **Advisory check** — paste a vendor advisory, CISA alert or article; CVE IDs match exactly, product names match against what you actually run (no LLM required; an LLM pass is optional), and you see affected assets, owners, route membership, and the exposure drop from patching.

**Assurance**
- **Detection coverage** — every hop on every attack route checked against the ~2,900-rule [SigmaHQ](https://github.com/SigmaHQ/sigma) set: watched (a rule for that exact CVE, on a log source you collect), partial (only generic technique rules), or blind.
- **Deploy gate** — `POST /gate/trivy` scores a candidate image's Trivy scan against today's graph, no state saved; fails on a meaningful exposure rise or a new KEV CVE. Wired into `.github/workflows/attack-path-gate.yml` as a PR check with a verdict comment.
- **What changed** — a snapshot before every sync and import; compares today against any snapshot (new KEV entries, new/closed routes, new/fixed findings, EPSS spikes, an exposure trend).
- **Alerts** — after each sync, Slack or Teams gets notified only when something needs a person (new KEV hit, new route, exposure jump, new fix-now finding); a quiet sync sends nothing.
- **Executive report** — one page: exposure rating, top 5 fixes, most likely path per crown jewel, which real ATT&CK groups could run it. Prints to PDF from the browser.
- **MCP server** — 12 read-only tools so Claude (or any MCP client) can query the same graph. See [Use it from Claude](#use-it-from-claude-mcp).

## Quick start

```bash
git clone https://github.com/realbhavya/Threat-informed-cybersecurity-Attack-path-analysis.git
cd Threat-informed-cybersecurity-Attack-path-analysis
cp .env.example .env              # add MODEL_API_KEY (Meta Muse) and, ideally, NVD_API_KEY
docker compose up -d --build      # neo4j, api (:8000), ui (:8080)
docker compose exec api python -m app.ingest schema attack d3fend kev ctid cwe_capec
sh demo/load_demo.sh              # inventory + real Trivy scans of vulnerable images
docker compose exec api python -m app.ingest nvd fallback epss rag
```

Open the UI at http://localhost:8080, the API docs at http://localhost:8000/docs, or Neo4j Browser at http://localhost:7474. If ports 8000/8080 are taken, set `API_PORT` / `UI_PORT` in `.env`.

**No cloud LLM?** Run `docker compose --profile ollama up -d`, then `docker compose exec ollama ollama pull llama3.1:8b` (on 8 GB RAM, use `llama3.2:3b` and set `LLM_FALLBACK_MODEL`). Chat answers in ~30 s on CPU with weaker reasoning; the citation checker still strips invented IDs either way. The RAG prompt caps at 16 records of 400 characters, because Ollama's default context window silently drops the start of longer prompts.

## Using it on your own environment

1. Write `assets.yaml`: zones, which zone reaches which on which ports, your assets, crown jewels, and implemented controls (`demo/assets.yaml` shows the format). Import with `POST /import/inventory`.
2. Import scans — re-importing replaces that scanner's earlier findings for the same assets, so fixed CVEs drop out:
   - Nessus: `POST /import/nessus` with a `.nessus` file (hosts matched by IP/hostname).
   - Trivy: `POST /import/trivy` with `trivy image --format json` output (matched by `image:` in the inventory, or `?asset=<id>`).
   - Running software: `POST /import/runtime?asset=<id>` with `scripts/running-packages.sh`'s output, so a CVE in an installed-but-idle package stops forming attack routes (see [below](#how-much-to-trust-it)).
3. Run `python -m app.ingest nvd fallback epss rag` (or click "Refresh vulns") to enrich the new CVEs.
4. Threat data refreshes daily on its own (`AUTO_SYNC_HOURS`). To schedule it yourself, set `AUTO_SYNC_HOURS=0` and cron `docker compose exec api python -m app.ingest kev nvd fallback epss rag`.
5. Work the queue in **Worklist**: export each owner's tickets, triage what you won't fix with a reason.

## How the risk model works

| Step | Rule |
|---|---|
| CVE likelihood | EPSS score, raised to at least 0.9 if the CVE is in CISA KEV. Halved for high privileges required or user interaction required (×0.8 for low privileges). High attack complexity halves it only when there is no EPSS score, since EPSS already reflects difficulty. Local/physical attack-vector and availability-only CVEs are excluded — they need a foothold already, or can only crash the service, not take it over. |
| CVE → technique | Every network-exploitable CVE gets T1190 and T1210. On top of that, CTID's KEV→ATT&CK mapping adds techniques where it exists, otherwise CWE → CAPEC → ATT&CK (noisier). |
| Controls | Each implemented control (NIST 800-53, ATT&CK mitigation, or non-detect-only D3FEND countermeasure) mapped to one of the CVE's techniques multiplies its likelihood by `1 − CONTROL_EFFECT`, up to 3 controls counted. Per-asset controls and per-control strength are settable in `assets.yaml`. |
| Edge A→B | Exists when A's zone can reach B on a port where B exposes a CVE (same-zone assets reach each other on any port). A package vuln with no known port is reachable through any open port, at half likelihood. `p` is the best single exploit plus a shrinking share for each further one (`EXTRA_EXPLOIT_WEIGHT`, default 0.25, to the *n*th power; top five only). `cost = −ln p`. |
| Read-only leaks | No integrity impact means no foothold — it counts only against a crown jewel, unless exploited in the wild. |
| Cloud IAM edge | An EC2 role that can read an S3 bucket scores 0.9; IMDSv2 earns no discount, since the attacker already runs code on the host. Maps to T1552.005, T1078.004, T1530. |
| Paths | Yen's k-shortest paths on `cost`. Path likelihood is the product of its edge likelihoods. |
| Exposure | Per crown jewel: the chance any of its top-*k* paths works, shared hops counted once. Org score: the chance of reaching *at least one* crown jewel, weighted by criticality/5. |
| Prioritization | Greedy: try every patch/control touching a CVE on a current top path, keep whichever cuts org exposure most, repeat. Tied best exploits on a hop are offered together — patching only one changes nothing. |

These are transparent heuristics, not calibrated probabilities — use them to rank risks against each other, not as ground truth. **Test the assumptions** (Fix plan page) shows whether the top fix survives when the knobs change; the data-health card on Overview lists what the numbers can't see.

Without `API_KEY`, the API answers only to hosts in `ALLOWED_HOSTS`. **Set a key before exposing it to anyone else.**

### Moves that aren't CVEs, and proven exploits

```yaml
moves:
  - { from: internet, to: hr-laptop, how: phishing with no MFA, likelihood: 0.3, technique: T1566 }
  - { from: orders-api, to: db-prod, how: database password in a config file, likelihood: 0.8 }
assets:
  - { id: orders-api, zone: app, confirmed: [CVE-2022-22965] }
```

`moves` covers phishing, reused passwords, misconfigurations, insiders — your estimate, with controls applying via technique (default T1078). `confirmed` marks a CVE a pentest or incident proved exploitable on that asset (scored 0.95 regardless of EPSS; remove once fixed).

## How much to trust it

This isn't just a claim — the model was tested three ways, and the honest result of each is below.

**1. Backtested against later-confirmed exploitation.** `python scripts/backtest.py <date>` scores every CVE with the EPSS it had on that date and checks which were added to CISA KEV afterwards:

| Scored as of | Later added to KEV | AUC (0.5 = guessing) | Caught in top 1% | Top 10% |
|---|---|---|---|---|
| 2025-06-26 | 120 | 0.75 | 30% | 57% |
| 2025-12-26 | 97 | 0.69 | 21% | 46% |

Clearly better than guessing, and it still misses about half of later-exploited CVEs in its top tenth. `backend/tests/test_cases.py` also reconstructs the Equifax (2017) and Capital One (2019) breaches among decoy paths and checks the real route ranks first — reconstructions, not independent proof.

**2. Verified against live exploitation, not just scan data.** Three hops this project's demo flags were tested for real, against the actual vulnerable containers (vulhub images), not just reasoned about from CVE text:

| Hop | Flagged CVE | Result |
|---|---|---|
| `search-solr` (log4j) | CVE-2021-44228 | **Confirmed real** — a JNDI trigger reached the vulnerable logging path and called back out. |
| `orders-api` (Tomcat) | CVE-2025-24813 | **False positive** — the exploit's own prerequisite (writes enabled on the default servlet) is off by default and wasn't configured here; a live PUT request returned 404. |
| `db-prod` (OpenLDAP) | CVE-2022-29155 | **False positive** — only the client library is loaded (by PostgreSQL); the vulnerable server binary (`slapd`) isn't even installed. |

One of three held up under direct testing. That's a small sample, but it shows plainly where the risk sits: in the scan feed's CVE-to-package matching, not in the graph logic layered on top. Two mitigations below exist because of what this test found.

**3. Honest about what it doesn't model:** path percentages have not been validated against a pentest of your own environment, EPSS stands in for "this exploit works" rather than measuring it directly, and only the best exploit per hop counts toward likelihood.

### Only running software can be attacked

A scanner lists everything *installed*. Collect what's actually running and upload it:

```sh
docker exec -i --privileged -u 0 <container> sh < scripts/running-packages.sh > orders-api.txt   # or: sudo sh running-packages.sh 3600
```

A flaw then forms attack routes only if a running process uses one of its packages (or is `confirmed`) — it stays in the worklist regardless. Language packages (Java, Python, ...) are never filtered, and the deploy gate ignores the list, since a new image may run different software. The list reflects only what was seen while sampling.

### A fixed version from the wrong branch isn't a fix

Some CVEs list one fixed version per maintained branch (Tomcat's advisories read like `11.0.3, 10.1.35, 9.0.99`). A scanner that only compares "installed < fixed" can flag a branch none of those cover. When the installed version matches none of several listed fixed branches, the edge counts at a third weight (`BRANCH_MISMATCH_FACTOR`, default 0.3) rather than full weight or zero — an unlisted branch isn't proof either way. See `/data-health` for the current list; confirm or rule out each one the normal way.

### Ask the LLM whether a finding is really there

A scanner can tell you a package is installed, not whether the CVE's *specific* vulnerable part — a server, say, versus a client library in the same package — is what's actually running. In the Worklist, "Ask AI: is this really exploitable?" (`POST /worklist/component-check`) puts the CVE's description, the package, and the asset's running-software list to the configured LLM. The answer is a suggestion, cached per (asset, CVE), shown with its reasoning — it never changes the attack graph by itself; one click copies it into the existing false-positive form, which you still confirm.

A small pilot comparing two open models on the three hand-verified cases above found a dedicated 421M-parameter "decision model" (Laya) confidently answered "yes, exploitable" on *both* false positives — wrong in exactly the direction that matters. A general chat model (Ollama, already the configured fallback) reasoned through both correctly from plain text. That's why this calls a general LLM, not a specialized classifier.

## AWS (phase 2)

Read-only: EC2 instances, security groups, IAM instance roles, S3 buckets. Never writes.

- Each instance gets its own zone, so security-group rules map exactly to reachability.
- Ingress from `0.0.0.0/0` means reachable from the internet.
- Tag instances/buckets with `CrownJewel=true` and `Criticality=1..5`.
- Scans attach to EC2 hosts by private IP — import Nessus/Trivy afterwards.

Try it locally against the Moto emulator, no AWS account needed:

```bash
# set AWS_ENDPOINT_URL=http://moto:5000 and test credentials in .env (see .env.example)
docker compose --profile aws up -d
docker compose exec api python /demo/aws_seed.py        # public IMDSv1 web host whose role can read s3://customer-data
curl -X POST localhost:8000/import/aws
curl -F file=@demo/scans/vulhub_solr_8.11.0.json "localhost:8000/import/trivy?asset=aws-web"
```

Against a real account, leave `AWS_ENDPOINT_URL` unset and give the API read-only credentials.

## Use it from Claude (MCP)

The `mcp` service is a read-only [MCP](https://modelcontextprotocol.io) server — Claude or any MCP client gets the same numbers as the dashboard, without ever marking a control implemented or accepting risk (that stays a person's call, in the UI). 12 tools: `get_exposure`, `get_attack_paths`, `replay_route`, `get_worklist`, `get_asset`, `get_chokepoints`, `get_fix_plan`, `simulate_fixes`, `check_advisory`, `get_detection_coverage`, `get_changes`, `search`.

**Claude Code** (Streamable HTTP, port 8001 from `docker compose up -d`):

```bash
claude mcp add --transport http threat-paths http://localhost:8001/mcp
# when API_KEY is set: add  --header "X-API-Key: <your key>"
```

**Claude Desktop** (stdio, in `claude_desktop_config.json`):

```json
{ "mcpServers": { "threat-paths": {
    "command": "docker",
    "args": ["compose", "-f", "/path/to/docker-compose.yml", "exec", "-T", "api", "python", "-m", "app.mcp_server"] } } }
```

Then ask: *"How could an attacker reach db-prod, and what's the cheapest way to stop it with 20 engineer-hours?"* or *"Does this advisory affect us?"* with pasted text. The HTTP server answers only requests addressed to `localhost` (protects against DNS rebinding); to serve under another hostname, set `MCP_ALLOWED_HOSTS`, put TLS in front, and set `API_KEY`.

## Data sources

| Source | Used for |
|---|---|
| [MITRE ATT&CK STIX](https://github.com/mitre-attack/attack-stix-data) | Techniques, tactics, mitigations, groups |
| [MITRE D3FEND](https://d3fend.mitre.org) | Countermeasures and their technique mappings |
| [NIST NVD API 2.0](https://nvd.nist.gov/developers) | CVSS, attack vector, CWE |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploitation, ransomware use, required action |
| [FIRST EPSS](https://www.first.org/epss/) | Probability of exploitation activity |
| [CTID Mappings Explorer](https://center-for-threat-informed-defense.github.io/mappings-explorer/) | KEV→ATT&CK, NIST 800-53→ATT&CK, AWS→ATT&CK |
| [CWE](https://cwe.mitre.org) / [CAPEC](https://capec.mitre.org) | Fallback CVE→technique mapping |
| [SigmaHQ rules](https://github.com/SigmaHQ/sigma) | Public detections per technique and per CVE, with required log source |

## API reference

`GET /stats` · `POST /ingest` + `GET /jobs/{id}` · `POST /import/{inventory\|nessus\|trivy\|aws\|runtime}` · `GET /assets` · `GET /exposure` · `GET /paths?target=` · `GET /controls?framework=patch,nist_800_53` · `PUT /controls/{id}` · `PUT /effort/{fix id}` · `GET /simulate/levers` · `POST /simulate` · `GET /report` · `GET /worklist` · `PUT /findings/status` · `POST /worklist/component-check` · `GET /assets/{id}` (blast radius) · `GET /history` · `POST /history` · `GET /changes?since=` · `GET /search?q=` · `GET /sync` · `POST /advisory` · `GET /detection` · `PUT /detection/logsources` · `GET /replay?target=&route=` · `GET /chokepoints` · `POST /gate/trivy?asset=&format=json\|markdown` · `GET /alerts` · `POST /alerts/test` · `POST /ask` · `GET /data-health` · `GET /sensitivity` · `POST /analysis/materialize` (writes `CAN_COMPROMISE` edges to Neo4j for Bloom)

If `API_KEY` is set, every call needs header `X-API-Key`.

## Tests

```bash
docker compose exec api pytest -q
```

57 tests: risk-model math, path factoring, control prioritization, import/parsing edge cases, the idle-software and branch-mismatch filters, the AI component-check cache, and the Equifax/Capital One reconstructions.

## Known limits / not built yet

- **Threat-actor matching is broad** — every exploit hop includes T1190/T1210, which most groups use, so the ranking favors groups covering more of a path's *specific* techniques rather than being a precise match.
- **Detection coverage** says a public rule exists for logs you collect, not that your SIEM runs it or fires on it; generic technique rules may miss this specific exploit (why they only count as partial). Set `os:` per asset so wrong-OS rules are excluded.
- **Deploy gate's** PR workflow needs a runner that can reach the platform API (usually self-hosted); unscored CVEs are judged from scanner severity alone.
- **Due dates** count from first scan report; findings imported before tracking existed start their clock on upgrade day.
- **No user accounts** — triage decisions aren't attributed to a person (one shared API key).
- **No OpenVAS parser.**
- **AWS** — IAM `Deny` statements/conditions are ignored (over-reports access, the safe direction); EKS, Lambda and RDS aren't imported yet.
- **No multi-tenancy or SSO/RBAC.**

## License

[Personal Use Only License 1.0](LICENSE) (adapted from PolyForm Noncommercial 1.0.0) — free only for a private individual's own personal use (research, study, hobby). Any use by or on behalf of an organization — commercial, government, nonprofit, educational or otherwise — needs the author's permission.

---

*Built as an exploration of threat-informed defense: turning disconnected scan output and threat-intel feeds into one ranked, continuously-validated view of what to fix first.*
