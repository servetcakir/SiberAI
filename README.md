# SiberAI

SiberAI reads Windows Sysmon events, checks them against detection rules, and groups related activity into incidents with an explained verdict.

The engine is written in Python. A FastAPI service exposes its results, and a Next.js app provides the website and the dashboard.

**Status:** version 0.8, beta. See [what works today](#what-works-today).

[siberai.dev](https://siberai.dev)

## How it works

```
Sysmon event log
  → normalize      7 kinds of Sysmon events become one event format
  → detect         48 rules run against the events they apply to
  → correlate      a process, its parents and its children join one incident, within 15 minutes
  → analyze        a deterministic decision engine gives a verdict, reasons and next steps
  → store          SQLite
  → serve          REST API
```

Only a high or critical detection opens an incident. Every verdict is marked for human review.

## Try it

You don't need Windows. This replays a simulated attack through the whole engine:

```bash
python -m engine --demo
```

A Word document starts a chain that ends with stolen credentials, deleted backups and a cleared log. The engine puts it all in one incident:

```
[INCIDENT] Process memory dump through comsvcs.dll
Host: PC-01
Verdict: MALICIOUS (0.97)
Risk: 95/100

explorer.exe (not part of the incident)
  WINWORD.EXE
    cmd.exe
      [HIGH] Office application spawned a command interpreter
      powershell.exe
        [HIGH] Suspicious encoded PowerShell execution
        [MEDIUM] PowerShell launched with evasive options
        [MEDIUM] PowerShell downloaded and ran a script
        -> 203.0.113.10:80
        whoami.exe
        reg.exe
          [HIGH] Registry Run key modification observed
        updater.exe
          [CRITICAL] Process memory dump through comsvcs.dll
          [MEDIUM] Windows tool running under another name
          -> 203.0.113.10:443
        vssadmin.exe
          [HIGH] Backups or recovery options removed
        wevtutil.exe
          [HIGH] Windows event log cleared
```

The attack is simulated, so none of these commands ever run. The [console on siberai.dev](https://siberai.dev/app/incidents) shows the same incident.

Confidence values are fixed heuristics, not probabilities from a trained model.

## Analyze your own events

[siberai.dev/app/analyze](https://siberai.dev/app/analyze) runs the engine on a Sysmon log saved from Windows. The page shows how to save one, and has a sample file.

It reads `.evtx` files up to 80 MB, which is more than a full Sysmon log with the default size. From a longer log it uses the newest 10,000 events. XML files work too, up to 20 MB and 10,000 events.

The engine runs in the browser with [Pyodide](https://pyodide.org), so the file is never uploaded. It is the same Python code as the rest of the project, not a second version. [python-evtx](https://github.com/williballenthin/python-evtx) reads the `.evtx` format.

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
| `DET-PS-003` | PowerShell downloading and running a script | Medium | T1059.001, T1105 |
| `DET-CRED-002` | Memory dump through comsvcs.dll | Critical | T1003.001, T1218.011 |
| `DET-DEFENSE-002` | Windows event log cleared | High | T1070.001 |
| `DET-DEFENSE-003` | Windows tool running under another name | Medium | T1036.003 |
| `DET-IMPACT-001` | Backups or recovery options removed | High | T1490 |
| `DET-FILE-001` | Office app creating a program or script | High | T1204.002 |
| `DET-FILE-002` | Program added to the Startup folder | Medium | T1547.001 |
| `DET-REG-001` | Program set to start at sign-in | Medium | T1547.001 |
| `DET-REG-002` | Run key set to start a script tool | High | T1547.001 |
| `DET-REG-003` | Defender protection turned off in the registry | High | T1562.001 |
| `DET-DNS-001` | Script tool looking up an internet address | Medium | T1071.004 |
| `DET-CRED-003` | Windows password store copied | Critical | T1003.002, T1003.003, T1003.004 |
| `DET-CRED-004` | Credential theft command used | Critical | T1003, T1558 |
| `DET-TOOL-001` | Known attack tool used | High | T1588.002 |
| `DET-DEFENSE-004` | Windows logging turned off by a command | High | T1562.002 |
| `DET-LOL-004` | Bitsadmin downloaded a file | High | T1197, T1105 |
| `DET-LOL-005` | Windows tool used to run outside code | High | T1218 |
| `DET-LOL-006` | Help file started a command tool | High | T1218.001 |
| `DET-PS-004` | PowerShell unpacked and ran hidden code | High | T1059.001, T1027 |
| `DET-PERSIST-003` | Scheduled task runs hidden or remote code | High | T1053.005 |
| `DET-PERSIST-004` | Service command starts a script tool | High | T1543.003 |
| `DET-LATERAL-001` | Task created on another computer as SYSTEM | High | T1053.005, T1021.002 |
| `DET-WEB-001` | Web server started a command tool | High | T1505.003, T1059 |
| `DET-FILE-003` | Script added to the Startup folder | High | T1547.001 |
| `DET-FILE-004` | Program copied in from another computer | High | T1021.002, T1570 |
| `DET-REG-004` | Windows logging turned off or redirected in the registry | High | T1562.002 |
| `DET-REG-005` | Logon script set in the registry | High | T1037.001 |
| `DET-REG-006` | Service set to start a script tool | High | T1543.003 |
| `DET-INJECT-001` | Program started code in another program | Medium | T1055 |
| `DET-INJECT-002` | Code injected into another program | High | T1055, T1055.001 |
| `DET-CRED-005` | Program can read LSASS memory | Medium | T1003.001 |
| `DET-CRED-006` | LSASS memory read in a suspicious way | Critical | T1003.001 |
| `DET-UAC-001` | Administrator prompt turned off | High | T1548.002 |
| `DET-UAC-002` | Windows command redirected for one user | High | T1548.002 |
| `DET-UAC-003` | Windows folder redirected for one user | High | T1548.002 |
| `DET-UAC-004` | Fake Windows folder used | High | T1548.002, T1036.005 |
| `DET-UAC-005` | Windows program with administrator rights started something unusual | High | T1548.002 |
| `DET-UAC-006` | Update tool used to write into the Windows folder | High | T1548.002 |

The file, registry and DNS rules look at what a program did, so they also catch attacks that never show up in a command line.

Rules check the name stored inside a program as well as its file name, so renaming `powershell.exe` does not hide it. Encoded PowerShell commands are decoded and checked too, but never run.

## Tested against recorded attacks

### Security Datasets

The engine was run on 121 recordings of real attack techniques from [Security Datasets](https://github.com/OTRF/Security-Datasets) (commit `d9d40ef`), which were made in a lab. Together they hold about 341,000 Sysmon events of the kinds the engine reads.

The recordings were split before anything was measured. 17 rules were written from the first group only. The second group was kept aside and measured once, after the rules were finished.

| Recordings that opened an incident | Before | After |
|---|---|---|
| Used to write the rules (80) | 11 | 45 |
| Kept aside (41) | 6 | 15 |

The second row is the fair one. Even so, some attacks in it are close variants of attacks in the first group, so expect less on attacks that look different.

The rules for injected code, LSASS memory and UAC bypass came later, when both groups had already been seen. With them, 69 of the 121 recordings open an incident. That shows they work on these recordings, but it is not a fair test like the one above.

An incident here means the engine noticed the attack, not that it named the exact technique. The recordings are attacks, so they do not show how often the engine raises false alarms. [Ordinary computers](#ordinary-computers) covers that.

Most of what it still misses is one of these:

- commands that are also ordinary, such as `net user`
- attacks where the attacker was already inside when the recording started

### EVTX-ATTACK-SAMPLES

The first 42 rules were then run once on [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (commit `4ceed2f`), a different collection that no rule was written from. **29 of its 181 usable files opened an incident.** Another 19 matched a medium rule only.

This is a harder test. More than half of the files hold five events or fewer, cut out of a longer recording, so there is less to notice. It also shows a real gap: of the 36 files about getting administrator rights without the Windows prompt (UAC bypass), only 1 opened an incident.

The six `DET-UAC` rules were written from those 36 files. With them, 26 of the 36 open an incident, and 55 of all 181. These numbers are not a fair test, because the rules were written from the same files. Most of the 10 still missed show only a DLL written to a temporary folder, or a command prompt started from Task Manager or the management console, which people also do.

### Ordinary computers

False alarms were measured on two logs from [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) (v0.8.5). They were recorded on clean Windows computers while common programs were installed and used.

| Log | Sysmon events read | Incidents | Medium detections |
|---|---:|---:|---:|
| Windows 10, before fixes | 334,391 | 2 | 65 |
| Windows 10, after fixes | 334,391 | 0 | 66 |
| Windows 11, kept aside | 659,357 | 0 | 114 |

The Windows 10 log showed two mistakes. Word's own shortcuts and cache files looked like programs it had created, and OneDrive deleting its old version looked like a script set to run at sign-in. Both were fixed. The Windows 11 log was measured once, after the fixes. The attack recordings above gave the same results as before.

These were test computers used for a day or two. An office computer with management software may raise more alarms.

A file is usable when it has at least one event the engine reads. The other 96 hold different logs or other Sysmon events, and one file is a copy.

## Sysmon events

| Event ID | Meaning |
|---|---|
| 1 | Process started |
| 3 | Network connection |
| 8 | Code started in another program |
| 10 | Program opened by another program. Only access that can read LSASS memory is kept |
| 11 | File created |
| 13 | Registry value set |
| 22 | DNS query |

Your Sysmon configuration decides which of these are recorded.

## How events are grouped

An event joins an open incident when it comes from:

- a process already in the incident
- a child of a detected process, or a child of that child
- a detected process that shares a parent with the incident

Ordinary events of types 8, 10, 11, 13 and 22 join only when their process is suspicious, up to 50 of each kind per process. Events that match a rule always join.

`explorer.exe`, `services.exe` and similar programs start almost everything, so sharing one of them as a parent does not count.

## Review incidents

On an incident's page you can close it, mark it as a false alarm, or open it again. The incidents page starts with the open ones. It can be searched by title, rule or computer, and filtered by status, severity and computer.

A closed incident or a false alarm no longer changes. If the same programs trigger a high or critical rule again, a new incident opens, and it can include earlier events for context. Marking a false alarm does not change the rules, so the same activity can raise it again.

**Download report** saves one incident, or the whole analysis of a file, as a single HTML file. It loads nothing from the internet. It can contain user names, file paths and commands from the log, so check it before you share it.

Each incident starts with **What happened**: the steps in order, in plain sentences. SiberAI writes it from the rules and the log with fixed sentences, so it needs no AI and works for your own file too. The report includes it.

On siberai.dev there is no engine to save to, so your changes stay in your browser tab.

## Explain with Claude

This is optional and off by default. When you turn it on, an incident's page on your own computer gets an **Explain with Claude** button. Claude, an AI model made by Anthropic, then explains the incident in its own words.

To use it, sign in to a [Claude API](https://platform.claude.com) account that has credit, with [Anthropic's `ant` tool](https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart):

```bash
ant auth login   # or set ANTHROPIC_API_KEY
```

Then add `SIBERAI_CLAUDE=on` to `.env.local` and restart the dashboard. In a small test in December 2026, one explanation cost about one cent.

- You see the exact text before anything is sent. It holds the programs, commands, files and addresses of that incident.
- User names, computer names and passwords are hidden where SiberAI recognizes them. It can miss some, so read the text.
- Claude cannot change the verdict or the incident. It gets no tools, and it is told not to follow instructions found in a log.
- AI can be wrong. The page warns you when an answer names a file or address that was not in the text.
- Answers are not saved. The button is never on siberai.dev, and a file you analyze in the browser is never sent.

Anthropic [normally deletes API data within 30 days](https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data) and [does not train on it by default](https://privacy.claude.com/en/articles/7996868-is-my-data-used-for-model-training).

## What works today

| Part | State |
|---|---|
| Sysmon collection, normalization, detection, correlation, analysis | Working |
| SQLite storage and REST API | Working |
| Dashboard: Overview, Incidents, Security Events, incident summaries, marking incidents, reports | Working. Shows bundled demo data when no API address is set |
| Analyze a file | Working. Runs the engine in the browser |
| Running all the time: one start command, continuing after a stop, deleting old events | New in 0.8. Tested with recorded and simulated events, not yet over days on a real computer |
| Explain with Claude | Working, on your own computer only. Off by default |
| Machine learning | Feature extraction only. No model has been trained |

## Run it

You need Python 3.10 or newer, and Node.js 20.9 or newer for the dashboard. Collecting live events also needs Windows with [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) installed. The tests, API and dashboard run on any system.

Install it once:

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -r requirements-dev.txt
npm install
```

### Everything together

On Windows, in a terminal that can read the Sysmon log:

```bash
python -m engine --start
```

This watches the computer and runs the API and the dashboard. Open `http://localhost:3000/app`. Ctrl+C stops all three. The first start after an update takes longer, because it prepares the dashboard.

On any system, `python -m engine --start --demo` does the same with the simulated attack.

**When it was closed.** SiberAI remembers the last event it read. The next start reads what Sysmon recorded in between. The very first start begins with new events only. Windows removes the oldest events when the Sysmon log is full, and SiberAI tells you when it missed some, or when the log was cleared.

**Old events.** Once a day, SiberAI deletes events older than 30 days that matched no rule and belong to no incident. Incidents, detections and your decisions stay. Change the number with `--keep-days 90`, or keep everything with `--keep-days 0`. The database file does not get smaller, but it uses the free space again.

The sections below run one part at a time.

### Engine

```bash
python -m engine --count 20   # check the 20 most recent events, without saving them
python -m engine --watch      # watch for new events and save the results, without the dashboard
python -m engine --recent     # list saved detections
python -m engine --demo       # replay a simulated attack, on any system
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
| `GET /api/summary` | Totals for the overview page |
| `GET /api/events` | Recent events |
| `GET /api/events/{event_id}` | One event with its detections |
| `GET /api/detections` | Recent detections |
| `GET /api/detections/{detection_id}` | One detection |
| `GET /api/incidents` | Recent incidents |
| `GET /api/incidents/{incident_id}` | One incident with its events, detections and process tree |
| `GET /api/incidents/{incident_id}/analysis` | Verdict, reasons and recommended actions |
| `PATCH /api/incidents/{incident_id}` | The incident, after changing its status to `open`, `closed` or `false_alarm` |

The API has no authentication. Keep it on your own machine. It answers only requests sent to `127.0.0.1` or `localhost`, and browsers do not let other websites change an incident. The dashboard also listens only on your own computer. With an engine behind it, the console refuses requests made under any other name.

### Dashboard

With the API running:

```bash
cp .env.example .env.local
npm run dev
```

Open `http://localhost:3000/app`. Without `.env.local`, the dashboard shows the bundled demo data.

## Tests

```bash
python -m unittest discover -s engine/tests -t .
```

243 tests cover the rules, normalization, correlation, analysis, storage, API, file analysis, demo, and continuing after a stop. GitHub Actions runs them on Linux and Windows, and also starts and stops everything together on Windows.

`npm test` checks that the engine gives the same result in the browser's Python as in normal Python. It also tests the incident filters, the report, the summaries and the text for Claude.

If you change the rules or the demo, update the website's demo data and sample file with `python -m engine.demo`.

## Project layout

```
engine/
  ingestion/     Sysmon collection, .evtx and XML reading, normalization
  detection/     detection rules
  correlation/   incident grouping by process tree
  analysis/      decision engine and process tree
  storage/       SQLite schema and queries
  api/           FastAPI service
  file_analysis.py analysis of one exported file
  watch.py       reads new events, continues after a stop, deletes old events
  start.py       runs the engine, the API and the dashboard together
  demo.py        the simulated attack
  ml/            feature extraction for future models
  tests/
public/analyzer/ runs the engine in the browser
scripts/         prepares and tests the browser version
src/             Next.js website and dashboard
```
