# ThreatStream SA

**ThreatStream SA** is a lightweight, defensive **Cyber Threat Intelligence (CTI) Data Engineering Platform** built in Python.

Its goal is to collect publicly available cybersecurity threat intelligence feeds, process and normalize the indicators of compromise (IoCs), and surface actionable insights for defensive security analysis.

---

## 1. Project Focus

ThreatStream SA tracks and analyzes five core domains of public threat intelligence:

- **Malicious IP Addresses** – Known command-and-control (C2) servers, scanners, and botnet nodes.
- **Phishing URLs** – Active and historical credential-harvesting and social-engineering links.
- **Malware Intelligence** – File hashes, malware families, and distribution artifacts.
- **Known Vulnerabilities** – Public CVEs, exploited vulnerabilities, and patch advisories.
- **Cyber Threat Trends** – Aggregated patterns across threat categories over time.

> **Disclaimer:** This is strictly a **defensive cybersecurity and data engineering** educational project. It only consumes publicly available threat intelligence feeds for analysis and defensive monitoring.

---

## 2. Project Architecture & Directory Structure

Each directory in the project represents a distinct stage of a data engineering pipeline (Separation of Concerns):

```text
ThreatStream.SA/
│
├── data/
│   └── raw/          # Landing zone for raw JSON responses fetched from threat feeds
├── ingestion/        # Scripts that connect to public sources and collect raw threat data
├── processing/       # Data cleaning, validation, deduplication, and transformation logic
├── database/         # Storage layer schemas, queries, and database connection utilities
├── dashboard/        # Visualization and reporting layer for threat insights
├── tests/            # Unit and integration tests to verify pipeline reliability
├── docs/             # Architecture notes, data dictionaries, and documentation
│
├── .gitignore        # Files and directories excluded from Git version control
├── README.md         # Project overview and setup guide
└── requirements.txt  # Python package dependencies
```

---

## 3. Technology Stack (Stage 1: Foundation)

To keep the platform lightweight and resource-friendly on machines with limited RAM, the project starts with a minimal stack:

- **Language:** Python
- **Data Format:** JSON
- **Version Control:** Git & GitHub

---

## 4. Local Development Setup

### Prerequisites
- **Python:** Python 3.11 as the minimum target; newer versions require compatibility verification (Python 3.11, 3.13 and 3.14 are currently CI-verified on Ubuntu 24.04; Python 3.13 is the recommended development version)
- Git

### 1. Clone the Repository
```powershell
git clone git@github.com:lebogangnare/ThreatStream.SA.git
cd ThreatStream.SA
```

### 2. Create and Activate the Virtual Environment
```powershell
# Create the virtual environment (Python 3.13 is the recommended development version;
# other CI-verified versions such as 3.11 or 3.14 may also be used)
py -3.13 -m venv .venv

# Activate on Windows PowerShell
.\.venv\Scripts\Activate.ps1
```

### 3. Install Dependencies
```powershell
python -m pip install -r requirements.txt
```

---

## 5. Roadmap

- [x] **Stage 1:** Project foundation, repository structure, and virtual environment setup
- [ ] **Stage 2:** Public cybersecurity API integration & raw JSON ingestion
- [ ] **Stage 3:** Data cleaning, schema validation, and duplicate detection
- [ ] **Stage 4:** Lightweight SQL database storage & data transformation
- [ ] **Stage 5:** Pipeline automation & scheduling
- [ ] **Stage 6:** Threat analytics & interactive dashboard
- [ ] **Stage 7:** Automated test suite
