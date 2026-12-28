# SiberAI

SiberAI reads Windows Sysmon events, checks them against detection rules, and groups related activity into incidents with an explained verdict.

The engine is written in Python. A FastAPI service exposes its results, and a Next.js app provides the website and an early dashboard.

**Status:** version 0.1, in active development. See [what works today](#what-works-today).

[siberai.dev](https://siberai.dev)

## How it works

```
Sysmon event log
  → normalize      Event IDs 1 (process created) and 3 (network connection) become one event format
  → detect         10 rules run against each process event
  → correlate      events from the same process within 15 minutes join one incident
  → analyze        a deterministic decision engine gives a verdict, reasons and next steps
  → store          SQLite
  → serve          read-only REST API
```

Only a high or critical detection opens an incident. Every verdict is marked for human review.

## Example

A Word document starts PowerShell with a hidden window and the script policy bypassed. This is the engine's output for a made-up event:

```
[MEDIUM] PowerShell launched with evasive options
Rule: DET-PS-002
Host: DEMO-PC
Process: powershell.exe
Risk: 70/100
MITRE: T1059.001, T1562.001

[HIGH] Office application spawned a command interpreter
Rule: DET-OFFICE-001
Host: DEMO-PC
Process: powershell.exe
Risk: 78/100
MITRE: T1204.002, T1059

[INCIDENT] Office application spawned a command interpreter
ID: INC:{11111111-2222-3333-4444-555555555555}
Severity: HIGH
Risk: 78/100
Events: 1
[ANALYSIS]
Verdict: LIKELY_MALICIOUS
Confidence: 0.90
Severity: HIGH
Risk: 78/100
Reasons: evasive_powershell_options, multiple_high_confidence_detections, office_spawned_interpreter
Human review: required
```

Confidence values are fixed heuristics, not probabilities from a trained model.

## Detection rules

| Rule | Detects | Severity | MITRE ATT&CK |
|---|---|---|---|
| `DET-PS-001` | Encoded PowerShell command | High | T1059.001 |
| `DET-PS-002` | PowerShell with two or more evasive options | Medium | T1059.001, T1562.001 |
| `DET-OFFICE-001` | Office app starting a command interpreter | High | T1204.002, T1059 |
| `DET-LOL-001` | Certutil downloading or decoding content | Medium | T1105, T1140 |
| `DET-LOL-002` | MSHTA running remote or inline script | High | T1218.005 |
| `DET-LOL-003` | Rundll32 running script-protocol content | High | T1218.011 |
| `DET-CRED-001` | Full memory dump of LSASS | Critical | T1003.001 |
| `DET-PERSIST-001` | Scheduled task creation | Medium | T1053.005 |
| `DET-PERSIST-002` | Registry Run key change | High | T1547.001 |
| `DET-DEFENSE-001` | Attempt to turn off Defender real-time monitoring | Critical | T1562.001 |

## What works today

| Part | State |
|---|---|
| Sysmon collection, normalization, detection, correlation, analysis | Working |
| SQLite storage and REST API | Working |
| Dashboard: Security Events | Reads from the API |
| Dashboard: Overview | Sample data only, not connected to the engine |
| Machine learning | Feature extraction only. No model has been trained |

## Run it

You need Python 3.10 or newer, and Node.js for the dashboard. Collecting live events also needs Windows with [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) installed. The tests, API and dashboard run on any system.

### Engine

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -r requirements-dev.txt
```

On Windows, in a terminal that can read the Sysmon log:

```bash
python -m engine --count 20   # check the 20 most recent events, without saving them
python -m engine --watch      # watch for new events and save the results
python -m engine --recent     # list saved detections
```

Results are saved to `data/siberai.db`. Use `--database` to choose another file.

### API

```bash
python -m uvicorn engine.api.app:app --port 8000
```

Interactive documentation is at `http://127.0.0.1:8000/docs`. Set `SIBERAI_DATABASE` to read a different database file.

| Endpoint | Returns |
|---|---|
| `GET /api/health` | Service and database status |
| `GET /api/events` | Recent events |
| `GET /api/events/{event_id}` | One event with its detections |
| `GET /api/detections` | Recent detections |
| `GET /api/detections/{detection_id}` | One detection |
| `GET /api/incidents` | Recent incidents |
| `GET /api/incidents/{incident_id}` | One incident with its events and detections |
| `GET /api/incidents/{incident_id}/analysis` | Verdict, reasons and recommended actions |

The API has no authentication. Keep it on your own machine.

### Dashboard

With the API running:

```bash
npm install
cp .env.example .env.local
npm run dev
```

Open `http://localhost:3000/app/security-events`.

## Tests

```bash
python -m unittest discover -s engine/tests -t .
```

131 tests cover the rules, normalization, correlation, analysis, storage and API.

## Project layout

```
engine/
  ingestion/     Sysmon collection, XML parsing and normalization
  detection/     detection rules
  correlation/   incident grouping
  analysis/      decision engine
  storage/       SQLite schema and queries
  api/           FastAPI service
  ml/            feature extraction for future models
  tests/
src/             Next.js website and dashboard
```
