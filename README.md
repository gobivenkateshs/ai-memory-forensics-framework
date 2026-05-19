# AI Memory Forensics & Malware Investigation Framework
### Version 2.1 · Python + FastAPI + ML

A full-stack digital forensics tool for automated Windows memory dump analysis. Built for SOC analysts, DFIR researchers, and academic use.

---

## Features

| Module | Description |
|--------|-------------|
| **Memory Parser** | Volatility 3 integration — extracts processes, DLLs, handles, network, registry, cmdlines, injected code |
| **Process Analyzer** | Heuristic detection — typosquatting, wrong parent-child relationships, duplicate singletons, suspicious paths |
| **AI Detection Engine** | Isolation Forest (scikit-learn) + rule-based anomaly scoring with MITRE ATT&CK mapping |
| **Malware Scanner** | YARA rule engine (builtin + custom `.yar` files) + VirusTotal API hash lookup |
| **IOC Extractor** | Extracts IPs, domains, URLs, file paths, registry keys, commands, mutexes, and file hashes |
| **Timeline Engine** | Chronological attack reconstruction organized by MITRE tactic phases |
| **Report Generator** | Professional PDF report (ReportLab) with severity scoring, IOC tables, and remediation steps |

---

## Quick Start

### Linux / macOS
```bash
git clone <repo>
cd forensics-framework
chmod +x run.sh
./run.sh
```

### Windows
```cmd
run.bat
```

Then open **http://localhost:8000** in your browser.

---

## Requirements

- Python 3.10+
- 4 GB RAM minimum (8 GB recommended for large dumps)
- (Optional) [Volatility 3](https://github.com/volatilityfoundation/volatility3) for live memory analysis
- (Optional) [yara-python](https://pypi.org/project/yara-python/) for real YARA scanning
- (Optional) VirusTotal API key for cloud hash reputation

### Install manually
```bash
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
cd backend
uvicorn main:app --reload --port 8000
```

---

## Memory Dump Input

The tool accepts two input methods:

1. **File Upload** — drag and drop `.raw`, `.dmp`, `.mem`, `.vmem`, `.bin` files directly in the browser
2. **File Path** — enter an absolute path to a dump already on the server (e.g. `/mnt/evidence/win10.raw`)

---

## Analysis Modes

### Live Mode (Volatility 3 installed)
Runs actual Volatility 3 plugins against the dump:
- `windows.pslist` — process list
- `windows.dlllist` — loaded DLLs
- `windows.netscan` — network connections
- `windows.handles` — open handles
- `windows.cmdline` — command line arguments
- `windows.malfind` — injected code regions
- `windows.registry.hivelist` — registry hives

### Simulation Mode (no Volatility)
Generates realistic forensic artifacts representing a compromised Windows system — useful for testing, demos, and understanding the workflow without a real dump.

---

## Project Structure

```
forensics-framework/
├── backend/
│   ├── main.py                  # FastAPI application + background job runner
│   └── modules/
│       ├── memory_parser.py     # Module 1 — Volatility integration
│       ├── process_analyzer.py  # Module 2 — process heuristics
│       ├── ai_detection.py      # Module 3 — ML anomaly detection
│       ├── malware_scanner.py   # Module 4 — YARA + VirusTotal
│       ├── ioc_extractor.py     # Module 5 — IOC extraction
│       ├── timeline_engine.py   # Module 6 — timeline reconstruction
│       └── report_generator.py  # Module 7 — PDF report generation
├── frontend/
│   ├── templates/index.html     # Single-page application
│   └── static/
│       ├── css/main.css
│       └── js/app.js
├── yara_rules/
│   └── forensics_rules.yar      # Builtin detection rules (add more here)
├── uploads/                     # Uploaded memory dumps (auto-created)
├── reports/                     # Generated PDF reports (auto-created)
├── requirements.txt
├── run.sh                       # Linux/macOS launcher
└── run.bat                      # Windows launcher
```

---

## Adding Custom YARA Rules

Place any `.yar` file in the `yara_rules/` directory. They are automatically compiled and applied to every scan.

```yara
rule MyCustomRule {
    meta:
        description = "My detection rule"
        severity = "high"
    strings:
        $s1 = "suspicious_string" nocase
    condition:
        $s1
}
```

---

## VirusTotal Integration

Enter your free/premium VirusTotal API key in the **Analysis Options** panel. The framework will hash the memory dump and query VT for reputation data. Leave blank to skip.

Get a free API key: https://www.virustotal.com/gui/join-us

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/analyze` | Submit analysis job (multipart form) |
| `GET` | `/api/job/{job_id}` | Poll job status and results |
| `GET` | `/api/jobs` | List all jobs |
| `GET` | `/api/report/{job_id}` | Download PDF report |

### Example cURL
```bash
# File upload
curl -X POST http://localhost:8000/api/analyze \
  -F "file=@/path/to/dump.raw" \
  -F "virustotal_api_key=YOUR_KEY"

# File path
curl -X POST http://localhost:8000/api/analyze \
  -F "file_path=/mnt/evidence/dump.raw"

# Poll status
curl http://localhost:8000/api/job/<job_id>
```

---

## Technologies

| Category | Tools |
|----------|-------|
| Language | Python 3.10+ |
| Backend | FastAPI, Uvicorn |
| Forensics | Volatility 3, Autopsy-compatible output |
| AI/ML | scikit-learn (Isolation Forest), NumPy, Pandas |
| Malware | YARA, VirusTotal API |
| Reports | ReportLab PDF |
| Frontend | Vanilla HTML/CSS/JS (no build step) |

---

## Disclaimer

This tool is intended for **authorized digital forensic investigations**, academic research, and defensive security operations only. Always obtain proper legal authorization before analyzing any system's memory. The authors are not responsible for misuse.

---

## License

MIT License — free for research and commercial DFIR use.
