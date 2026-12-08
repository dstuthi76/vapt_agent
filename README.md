# VAPT-Agent

**An AI-assisted agent for authorized, human-supervised vulnerability assessment and penetration testing (VAPT).**

Describe an assessment in plain English. VAPT-Agent checks that the target is in scope, proposes a plan, runs the scans you approve, merges results from several security tools, ranks them by risk, and produces a PDF and JSON report with the evidence behind each finding.

> **Authorized use only.** Scan only systems you own or have written permission to test. Public IP addresses are refused by default.

## Why

A typical assessment uses several scanners, each with its own format, severity scale and duplicates. Analysts spend hours merging results and writing the report. VAPT-Agent automates that work and leaves intrusive decisions to a person.

## How it works

| Stage | What happens |
|---|---|
| **In** | A request such as *"Run a full network and web assessment of 172.28.10.0/24"*, a scope file, and optional scanner exports |
| **Inside** | Scope check → plan → analyst approval → scans → merge duplicates → score confidence and risk → optional approved validation |
| **Out** | A prioritised PDF report, a JSON export, raw tool output and an audit log |

```mermaid
flowchart LR
  A[Analyst request] --> B[Scope check]
  B --> C[Proposed plan]
  C --> D{Analyst approves?}
  D -->|yes| E[Run scans]
  E --> F[Merge and score findings]
  F -->|new evidence| G[Plan follow-ups]
  G -->|non-intrusive| E
  G -->|intrusive or validation| H{Separate approval}
  H -->|yes| E
  F --> I[Analyst review]
  I --> J[PDF and JSON report]
```

The agent chooses follow-up tools from what it finds. For example, an open web port leads to Nikto and ZAP, and an SMB service leads to targeted Nmap scripts. It records the reason for each step.

### What the LLM does

The LLM is optional. Without one, a rule engine handles planning.

| The LLM can | The LLM cannot |
|---|---|
| Interpret the request | Add targets that are not written in the request |
| Rank or skip actions proposed by the rules | Invent tools, targets or parameters |
| Answer questions about the assessment | Approve or run tools |
| Write the executive summary | Create findings or CVSS scores |

CVE IDs in its chat answers and executive summary are removed if they do not appear in the tool evidence. If an LLM call fails, the agent falls back to the rules.

## Features

- Plain-English requests and a web console for plans, jobs, findings, approvals and reports
- Scope enforcement for targets, exclusions, tools, ports and the engagement time window
- Duplicate merging across tools, with every piece of evidence kept
- Confidence and risk scores that show how they were calculated
- CWE, OWASP and MITRE ATT&CK mapping where available
- SHA-256 hashes for raw output and a hash-chained audit log
- Failed or missing tools recorded as coverage gaps

## Supported tools

| Tool | Support | Notes |
|---|---|---|
| Nmap | Live and import | TCP services and an allow-list of NSE scripts |
| Nikto | Live and import | Denial-of-service checks disabled; severity is assigned by the agent |
| OWASP ZAP | Live and import | Spider and passive scan; active scan needs separate approval |
| Metasploit | Live, approval required | Allow-listed modules only; exploit modules use `check`, with no payloads |
| Nessus | Import only | `.nessus` v2 |
| OpenVAS / Greenbone | Import | XML; live mode is experimental |
| Burp Suite | Import only | "Report issues" XML |

The Metasploit allow-list includes `tomcat_mgr_login`, which **attempts logins** against Tomcat Manager. Consider account lockout rules before approving it.

## Quick start

**You need:** Docker with Compose v2.24+, about 8 GB RAM and 6 GB of free disk space.

```bash
git clone https://github.com/dstuthi76/vapt_agent.git
cd vapt_agent/vapt-agent
docker compose up -d --build
```

Open **http://localhost:8080**. This starts the agent, ZAP and two deliberately vulnerable practice apps, OWASP Juice Shop and DVWA.

Optional extras:

```bash
# Add Metasploitable 2
docker compose --profile full up -d --build

# Also add Metasploit validation. First set MSF_RPC_HOST=msf in .env
docker compose --profile full --profile validation up -d --build

# Stop everything
docker compose --profile full --profile validation down
```

> The practice apps are intentionally vulnerable. The Compose file does not publish their ports to the host, but the Docker network still allows outbound traffic. Do not expose them to the internet.

For native Linux/Kali, Windows and macOS setup, see the [detailed guide](vapt-agent/README.md).

### First assessment

1. Enter `Run a full end-to-end network and web assessment of 172.28.10.0/24`.
2. Review the reasons in **Plan & Approvals**, then approve the plan.
3. Follow progress in **Jobs** and **Decisions**.
4. Upload any Nessus, OpenVAS or Burp exports in **Imports**.
5. Review **Findings** and mark false positives with a reason.
6. Approve or reject any intrusive or validation actions.
7. Generate and download the report.

To see the scope check work, enter `Scan 8.8.8.8`. It should be rejected.

### Demo with sample data

From `vapt_agent/vapt-agent`:

```bash
pip install -r requirements.txt
python scripts/offline_demo.py
```

This imports synthetic scanner files and creates a watermarked PDF. Scanners are not required, but **if they are installed, the demo can run them** against the lab range `172.28.10.0/24`. See also the [sample report](vapt-agent/docs/sample_report_SYNTHETIC.pdf).

## Configuration

Copy `.env.example` to `.env` inside `vapt-agent/`.

| Variable | Purpose |
|---|---|
| `LLM_PROVIDER` | `none`, `anthropic`, `openai` or `ollama` |
| `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL` | Anthropic settings |
| `OPENAI_API_KEY`, `OPENAI_MODEL`, `OPENAI_BASE_URL` | OpenAI-compatible settings |
| `OLLAMA_URL`, `OLLAMA_MODEL` | Local model settings |
| `ZAP_URL`, `ZAP_API_KEY` | ZAP connection |
| `MSF_RPC_HOST`, `MSF_RPC_PASS` | Metasploit connection |
| `VAPT_SCOPE_FILE` | Scope file path for native runs |
| `VAPT_AUTO_APPROVE_FOLLOWUPS` | Run non-intrusive follow-ups after plan approval (default `true`) |
| `VAPT_JOB_TIMEOUT` | Job timeout in seconds (default `900`) |
| `VAPT_MAX_ACTIONS` | Planning stops once an assessment reaches this many actions (default `40`) |

With no `.env` file, the LLM is off. `.env.example` selects `ollama`, so change it to `none` if you do not run Ollama. With a cloud provider, requests, host details and findings are sent to that provider.

### Scope

Edit `vapt-agent/config/scope.lab.json`, then click **Reload scope file** in the console. Set `targets`, `exclusions`, `allowed_ports`, `allowed_tools`, `max_rate_pps`, `window` and `authorization_ref`. `max_rate_pps` applies to Nmap only. Keep `allow_non_private` set to `false` unless you have explicit authorization for public addresses.

## Merging and scoring

Findings on the same asset are merged when they share a CVE, belong to the same known category, or have very similar titles. Findings on different assets are never merged.

```text
risk = base × exposure × exploitability × asset criticality × (0.5 + 0.5 × confidence)
```

The score is capped at 10. `base` is the CVSS score supplied by a tool, or a value based on severity if there is none.

| Priority | Risk score |
|---|---|
| P1 | 8.5 or higher |
| P2 | 6.5 to 8.4 |
| P3 | 4.0 to 6.4 |
| P4 | Above 0 and below 4.0 |

## Safety controls

- Scope is checked during planning and again before each job. Out-of-scope imported results are dropped.
- ZAP active scans and all Metasploit actions need their own approval.
- The Metasploit adapter blocks unapproved actions and modules outside its allow-list.
- The console is available only on localhost by default.

**Known limits of these controls:** the console has no login and analyst names are self-entered, so keep it on localhost. `VAPT_API_TOKEN` protects the API, but the web console does not send the token. The audit log detects edited entries, but not entries removed from the end or a fully rewritten log.

## Project structure

```text
vapt_agent/
├── README.md
└── vapt-agent/
    ├── vapt_agent/
    │   ├── app.py             REST API and web server
    │   ├── orchestrator.py    Assessment workflow, jobs and approvals
    │   ├── intent.py          Request parsing
    │   ├── planner.py         Evidence-based planning
    │   ├── scope.py           Scope enforcement
    │   ├── correlate.py       Merging and confidence
    │   ├── risk.py            Risk scoring
    │   ├── report.py          PDF and JSON reports
    │   ├── llm.py             LLM providers and CVE filter
    │   ├── audit.py           Hash-chained audit log
    │   ├── knowledge.py       Mappings, fixes and module allow-list
    │   ├── models.py          Shared data models
    │   ├── adapters/          Security tool integrations
    │   └── static/            Web console
    ├── config/                Scope files
    ├── docs/                  Architecture, demo script and sample report
    ├── scripts/               Sample-data demo
    ├── tests/                 Tests and synthetic fixtures
    └── docker-compose.yml     Agent and practice lab
```

**Built with:** Python, Flask, ReportLab, Docker, and plain HTML/JavaScript.

## Tests

From `vapt_agent/vapt-agent`:

```bash
pip install -r requirements.txt pytest
python -m pytest -q tests
```

The 14 tests cover scope rules, parsers, merging, scoring, approval blocks, audit tampering and an import-based end-to-end run.

## Limitations

- No authenticated web scanning, UDP scanning or IPv6 sweeps
- No comparison between assessments for retesting
- No user accounts or roles
- Automated findings need review by a qualified analyst

## Documentation

- [Detailed setup and usage](vapt-agent/README.md)
- [Architecture](vapt-agent/docs/ARCHITECTURE.md)
- [Demo script](vapt-agent/docs/DEMO_SCRIPT.md)

## License

[MIT](vapt-agent/LICENSE). Third-party tools and practice apps keep their own licenses.
