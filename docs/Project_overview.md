# ThreatStream SA
## Project Overview, Technical Architecture & Developer Onboarding Guide

- **Project:** ThreatStream SA
- **Domain:** Cybersecurity / Cyber Threat Intelligence (CTI) / Data Engineering
- **Primary language:** Python
- **Python target:** Python 3.11 as the minimum target; newer versions require compatibility verification
- **Recommended development version:** Python 3.13
- **CI-verified Python versions:** Python 3.11, 3.13 and 3.14 (Ubuntu 24.04)
- **Initial historical runtime:** Python 3.10 (retired following its 1 October 2026 EOL)
- **Initial operating environment:** Linux (Pop!_OS)
- **Latest completed ingestion stage:** Stage 2B — Feodo Tracker Integration
- **Project approach:** Security-first, lightweight, modular and incrementally developed.

---

# 1. Project Introduction

ThreatStream SA is a Python-based Cyber Threat Intelligence (CTI) data engineering platform designed to collect, preserve, validate, organize and eventually analyse publicly available cybersecurity threat intelligence.

The platform aims to bring information from multiple trusted cybersecurity intelligence sources into one structured environment.

Rather than requiring a security analyst or researcher to visit several websites, download separate datasets and manually organize threat information, ThreatStream SA will automate the initial collection and preparation of this information.

The long-term objective is to create a lightweight but security-conscious intelligence platform that can help users understand cybersecurity threats, identify relevant indicators of compromise, monitor known vulnerabilities and explore emerging threat trends.

The platform will initially focus on collecting reliable public threat intelligence and progressively develop into a more comprehensive data processing and analysis system.

ThreatStream SA is being developed as a portfolio-quality cybersecurity and software engineering project. Its architecture should demonstrate sound engineering practices, responsible security decisions, maintainability, testing and an understanding of how security should be incorporated throughout the Software Development Life Cycle (SDLC).

# 2. The Problem the Project Is Trying to Solve

Cybersecurity threat intelligence is distributed across multiple sources.

Different organizations publish information about:
- Malicious IP addresses.
- Phishing websites and URLs.
- Malware campaigns and malware indicators.
- Known exploited vulnerabilities.
- Command-and-control infrastructure.
- Emerging cybersecurity threats.

Examples of organizations and sources publishing this information include CISA and abuse.ch.

Although these sources provide valuable information, collecting and working with it can be inconvenient.

A security researcher may need to:
1. Visit multiple intelligence sources.
2. Download or retrieve information separately.
3. Understand different data formats.
4. Manually organize the collected information.
5. Identify duplicate records.
6. Validate whether records contain the expected fields.
7. Compare historical information with newer intelligence.
8. Prepare the data before it can be analysed.

This process can become repetitive and inefficient.

There are also data quality and security concerns:
- External data may be malformed or unexpectedly structured.
- A remote service may become unavailable.
- A response may be unexpectedly large.
- Historical information may accidentally be overwritten.
- Data may become corrupted during storage.
- An external source may change its response format.
- A poorly designed ingestion process may introduce vulnerabilities into the application.

ThreatStream SA aims to address these challenges by introducing a controlled and repeatable process for collecting, preserving, validating and preparing cybersecurity intelligence.

## The core problem statement

ThreatStream SA aims to reduce the manual effort involved in collecting and organizing publicly available cybersecurity threat intelligence while maintaining data integrity, source traceability, reliability and security throughout the ingestion and processing lifecycle.

# 3. Project Objectives

The project has several main objectives.

## 3.1 Automated threat intelligence collection

Retrieve information from selected public cybersecurity intelligence sources using automated ingestion modules.

## 3.2 Preserve original intelligence

Store the original responses received from external sources without transforming or overwriting them.

This creates a historical record of what was collected.

## 3.3 Validate incoming data

Ensure that incoming information:
- Uses an expected encoding.
- Contains valid JSON where JSON is expected.
- Has the expected top-level structure.
- Contains required fields.
- Uses appropriate data types.
- Meets source-specific validation rules.

## 3.4 Maintain data integrity

Use cryptographic hashing to identify accidental changes or corruption in stored datasets.

Maintain a manifest containing information about collected snapshots.

## 3.5 Build a reusable architecture

Design common ingestion components that can eventually support multiple threat intelligence sources without duplicating security and storage logic.

## 3.6 Prepare intelligence for analysis

Transform and normalize raw information into consistent structures that can eventually be stored in a database and queried.

## 3.7 Develop analytical capabilities

In later stages, introduce analytics and visualizations that help users explore threat intelligence and understand patterns.

## 3.8 Demonstrate secure software engineering

Apply appropriate security controls from the beginning rather than attempting to add security after the application has been built.

# 4. Threat Intelligence Domains

ThreatStream SA is intended to cover five main intelligence areas.

## 4.1 Malicious IP addresses

Collect intelligence about IP addresses associated with malicious activity.

Potential applications include:
- Identifying suspicious network infrastructure.
- Investigating potentially malicious connections.
- Recognizing command-and-control infrastructure.
- Supporting basic threat investigations.

## 4.2 Phishing URLs

Collect information about URLs associated with phishing campaigns.

Potential applications include:
- Identifying malicious websites.
- Tracking phishing infrastructure.
- Understanding common phishing patterns.
- Supporting URL-based threat analysis.

## 4.3 Malware intelligence

Collect information about malware-related indicators, including:
- File hashes.
- Malware families.
- Distribution infrastructure.
- Other publicly available malware indicators.

Malware hashes can help identify known malicious files by comparing their calculated fingerprints against known intelligence.

## 4.4 Known exploited vulnerabilities

Collect information about vulnerabilities that have been identified as actively exploited.

The first source selected for this area is the CISA Known Exploited Vulnerabilities (KEV) Catalog.

## 4.5 Cyber threat trends

As the platform matures, information from the different intelligence domains can be used to explore:
- Changes in reported threats.
- Frequently appearing indicators.
- Vulnerability trends.
- Historical intelligence patterns.
- Potential relationships between different threat categories.

These are intended future analytical capabilities, not features that should be assumed to exist in the current implementation.

# 5. Data Sources

ThreatStream SA will begin with two public intelligence sources.

The sources are deliberately being integrated sequentially rather than simultaneously.

## 5.1 CISA Known Exploited Vulnerabilities (KEV)

**Organization:** Cybersecurity and Infrastructure Security Agency (CISA).

**Official feed:**

https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

CISA's KEV Catalog identifies vulnerabilities known to have been exploited in real-world attacks.

It provides useful information for understanding which vulnerabilities have evidence of exploitation.

The catalog contains information such as:
- CVE identifiers.
- Vulnerability descriptions.
- Vendor and product information.
- Date added to the catalog.
- Due dates and remediation information.
- Catalog version and release information.

The first integration will preserve the complete original JSON response.

The implementation will validate the expected top-level fields and vulnerability records before accepting the response.

## 5.2 Feodo Tracker

**Organization:** abuse.ch.

Feodo Tracker is the second planned intelligence source.

It provides intelligence associated with botnet command-and-control infrastructure.

Its integration is deliberately deferred until the CISA integration is complete and tested.

The objective is to reuse the shared ingestion, HTTP security, storage and integrity modules instead of creating a completely separate implementation.

**Important:** Feodo Tracker is part of the roadmap, not the current Stage 2A implementation.

# 6. High-Level System Architecture

ThreatStream SA follows a modular architecture.

The major components are:

1. Configuration.
2. HTTP client.
3. Data ingestion.
4. Data validation.
5. Raw data storage.
6. Integrity management.
7. Processing and normalization.
8. Database storage.
9. Analytics and dashboard.
10. Automated testing.

The intended data flow is:

External intelligence source  
→ Secure HTTP client  
→ Raw response bytes  
→ Encoding and schema validation  
→ Raw snapshot storage  
→ SHA-256 calculation  
→ Manifest recording  
→ Future data processing  
→ Future database storage  
→ Future analytics and dashboard.

The system deliberately separates raw ingestion from data transformation.

This means the original intelligence is preserved before the application attempts to clean, normalize or otherwise change it.

# 7. Project Directory Structure

The overall planned project structure is:

```text
ThreatStream.SA/
│
├── data/
│   └── raw/
│       ├── cisa_kev/
│       │   └── historical JSON snapshots
│       │
│       ├── feodo_tracker/
│       │   └── future raw snapshots
│       │
│       └── ingestion_manifest.jsonl
│
├── ingestion/
│   ├── __init__.py
│   ├── config.py
│   ├── exceptions.py
│   ├── http_client.py
│   ├── integrity.py
│   ├── storage.py
│   └── cisa_kev.py
│
├── processing/
│
├── database/
│
├── dashboard/
│
├── tests/
│   ├── __init__.py
│   ├── test_http_client.py
│   ├── test_storage_integrity.py
│   └── test_cisa_kev.py
│
├── docs/
│
├── .gitignore
├── requirements.txt
└── README.md
```

This is the intended structure as the project progresses. Some directories are reserved for later development stages.

## Directory responsibilities

### data/

Contains collected intelligence datasets.

The raw directory is the initial landing zone for original source responses.

Raw datasets should not be manually modified or transformed by the ingestion layer.

### ingestion/

Contains the modules responsible for retrieving and securely storing external intelligence.

This directory is the main focus of Stage 2A.

### processing/

Reserved for cleaning, normalization, schema handling and duplicate detection.

This will be developed in Stage 3.

### database/

Reserved for structured database storage.

SQLite is the selected initial database technology for Stage 4.

### dashboard/

Reserved for future data visualization and analytical interfaces.

### tests/

Contains automated tests for the application's functionality and security controls.

### docs/

Contains technical documentation, architectural decisions and other project documentation.

# 8. Technology Stack and Development Environment

The initial technology choices are intentionally lightweight.

| Technology | Purpose |
|---|---|
| Python | Python 3.11 as the minimum target; newer versions require compatibility verification (Python 3.13 is the recommended development version) |
| Python 3.11, 3.13 and 3.14 | Currently CI-verified versions on Ubuntu 24.04 |
| Python 3.10 (retired) | Historical initial runtime (Stages 1–2A; EOL 1 October 2026) |
| requests | HTTP communication |
| JSON | Raw intelligence format |
| JSONL | Append-only manifest format |
| SHA-256 | Data integrity fingerprints |
| SQLite | Planned future database |
| unittest | Automated testing |
| Git | Version control |
| Linux / Pop!_OS | Current development environment |

## Why Python?

Python is suitable because it provides:
- Straightforward HTTP communication.
- Built-in JSON processing.
- Standard-library hashing.
- Built-in filesystem operations.
- Database support through sqlite3.
- Good testing support.
- A large cybersecurity and data engineering ecosystem.

## Python support policy

ThreatStream SA uses Python 3.11 as the minimum target; newer versions require compatibility verification. Python 3.11, 3.13 and 3.14 are currently CI-verified on Ubuntu 24.04. Python 3.13 is the recommended development version.

Other Python versions (including intermediate releases such as Python 3.12 or newer future releases) are not automatically considered supported until they undergo compatibility verification.

### Historical note: Python 3.10 (retired)

Stages 1 and 2A were originally bootstrapped on Python 3.10 because that was the system runtime available on the initial Pop!_OS development machine, while maintaining compatibility with Python 3.13. Following Python 3.10's official end-of-life on 1 October 2026 (PEP 619 / Python Developer's Guide), Python 3.10 has been retired as an active runtime recommendation and is no longer tested in CI.

## Why requests?

The requests library provides a straightforward interface for making HTTP requests.

Only one additional runtime dependency is planned for the initial ingestion stage:

```text
requests>=2.31.0,<3.0.0
```

Existing requirements must be preserved when adding this dependency.

The rest of the initial ingestion functionality should use Python's standard library.

## Virtual environment

The project uses a local Python virtual environment:

```text
.venv/
```

It should be created using the recommended Python 3.13 interpreter:

```bash
python3.13 -m venv .venv
```

Other CI-verified interpreters (`python3.11` or `python3.14`) may also be used. Other Python versions (including a system default `/usr/bin/python3` such as Python 3.12 on Ubuntu 24.04) require compatibility verification before being considered supported, and retired Python 3.10 should not be used for new virtual environments.

Install dependencies using:

```bash
.venv/bin/pip install -r requirements.txt
```

Run Python through:

```bash
.venv/bin/python
```

The virtual environment must not be committed to Git.

# 9. Data Storage Strategy

ThreatStream SA uses a two-layer storage approach.

The first layer is raw JSON storage.

The second layer, introduced later, is structured database storage.

These layers serve different purposes.

## 9.1 Raw JSON snapshots

The original response from each intelligence source is stored as a separate timestamped JSON file.

Example:

```text
data/raw/
│
├── cisa_kev/
│   ├── cisa_kev_20261210T090000Z.json
│   ├── cisa_kev_20261211T090000Z.json
│   └── cisa_kev_20261212T090000Z.json
│
└── ingestion_manifest.jsonl
```

The timestamps are in UTC.

The system must never overwrite previous historical snapshots.

If two snapshots are generated within the same second, the storage module should use a suffix such as:

```text
cisa_kev_20261210T090000Z.json
cisa_kev_20261210T090000Z_01.json
cisa_kev_20261210T090000Z_02.json
```

### Why preserve raw JSON?

Preserving original responses provides:
- Historical records.
- Source fidelity.
- Reproducibility.
- A way to investigate processing errors.
- A reference point when the source changes its schema.
- The ability to reprocess data without downloading it again.

The ingestion stage should not rewrite the original JSON to make it prettier or rearrange its fields.

The application may decode and parse the response for validation, but it must save the original response bytes.

## 9.2 Why not use SQL immediately?

SQLite is deliberately deferred until Stage 4.

Raw JSON and SQL are not competing solutions.

They serve different purposes.

Raw JSON preserves the original source information.

SQLite will eventually provide structured storage for:
- Querying records.
- Filtering vulnerabilities.
- Finding duplicate indicators.
- Connecting related records.
- Performing historical comparisons.
- Supporting dashboard queries.

SQLite has been selected because it is:
- Lightweight.
- Serverless.
- Supported by Python's standard library.
- Suitable for a single-user application.
- Appropriate for the project's current hardware constraints.

# 10. The Ingestion Architecture

The ingestion layer is designed around reusable components.

## 10.1 config.py

Centralizes application configuration.

Planned responsibilities include:
- Project directory paths.
- Raw data directory.
- Manifest location.
- CISA feed URL.
- Allowed hostnames.
- HTTP timeouts.
- Maximum response size.
- File permissions.
- Directory permissions.

Important configuration values:

```python
HTTP_TIMEOUT = (10, 30)

MAX_RESPONSE_BYTES = 20 * 1024 * 1024

DIR_MODE = 0o700

FILE_MODE = 0o600
```

The timeout values represent a 10-second connection timeout and a 30-second read timeout.

The maximum response size is 20 MB.

These limits help prevent unexpectedly large responses from consuming excessive resources.

## 10.2 exceptions.py

Defines application-specific exceptions.

The planned exception hierarchy includes:

- IngestionError
- InvalidURLSecurityError
- NetworkTimeoutError
- UnexpectedRedirectError
- HTTPStatusError
- ResponseTooLargeError
- NetworkError
- ValidationError
- StorageError
- IntegrityError
- ManifestWriteError

Using specific exceptions makes failures easier to identify and handle.

For example, an HTTP timeout should not be confused with invalid JSON or a filesystem permission failure.

ManifestWriteError will also communicate whether manifest rollback succeeded.

## 10.3 http_client.py

Responsible for secure communication with external intelligence sources.

This module should be reusable by future source integrations.

Its responsibilities include:

- Validate URLs before connecting.
- Require HTTPS.
- Reject embedded URL credentials.
- Reject unexpected ports.
- Enforce exact hostname allowlisting.
- Verify TLS certificates.
- Apply connection and read timeouts.
- Disable automatic redirects.
- Stream responses rather than loading unbounded data into memory.
- Check response size.
- Close HTTP responses on every success and failure path.
- Return the original response bytes.

### Why HTTPS?

HTTPS protects information exchanged between the application and the remote source while it travels across the network.

TLS certificate verification must remain enabled.

The application must not use:

```python
verify=False
```

Disabling certificate verification would weaken protection against interception and impersonation.

### Why an allowlist?

The initial CISA integration should only communicate with:

```text
www.cisa.gov
```

An exact hostname comparison helps prevent the application from unintentionally connecting to an unapproved destination.

The application should not assume that every HTTPS URL is trustworthy.

### Why disable redirects?

A redirect could send the request to a different host.

Disabling automatic redirects ensures the application does not silently follow an unexpected destination.

Unexpected 3xx responses should raise a dedicated exception.

### Why limit response size?

The application should not download unlimited data into memory.

Both Content-Length and the actual number of streamed bytes must be checked.

Content-Length alone cannot be trusted as the only size control.

## 10.4 storage.py

Responsible for safely storing raw intelligence.

Its responsibilities include:

- Validate the raw directory.
- Reject symbolic links in protected directory paths.
- Enforce restrictive directory permissions.
- Create source-specific directories.
- Generate timestamped filenames.
- Prevent accidental overwriting.
- Preserve exact response bytes.
- Publish completed snapshots atomically.
- Clean up temporary files after failures.

### Atomic snapshot publication

The intended process is:

1. Create a temporary file in the destination directory.
2. Use restrictive file permissions.
3. Write the original response bytes.
4. Flush the file.
5. Call fsync.
6. Publish the completed file using an atomic no-overwrite operation.
7. Remove the temporary file.

The planned publication method uses:

```python
os.link(temp_path, final_path)
```

followed by:

```python
os.unlink(temp_path)
```

The exclusive hard-link creation prevents overwriting an existing snapshot.

Writing to a temporary file before publication prevents incomplete files from appearing under the final `.json` filename during ordinary interrupted writes.

Filesystem support for hard links and relevant durability operations must be considered.

## 10.5 integrity.py

Responsible for calculating, recording and verifying file integrity.

The main cryptographic algorithm used initially is SHA-256.

### What is SHA-256?

SHA-256 is a cryptographic hash function.

It takes input data and produces a fixed-length 256-bit digest.

The same input should produce the same digest.

A small change in the input should produce a different digest with overwhelming probability.

For example:

```text
Original file
    ↓
SHA-256
    ↓
File fingerprint
```

ThreatStream SA will use this fingerprint to check whether a stored snapshot still matches the digest recorded when it was collected.

### Why SHA-256?

It is:
- Available through Python's hashlib module.
- Widely used.
- Suitable for file integrity checking.
- Efficient enough for the project's expected dataset sizes.
- Not dependent on an additional package.

The hash should be calculated in chunks rather than requiring an entire file to be loaded into memory.

### Important security distinction

SHA-256 does not encrypt data.

It does not hide the contents of a file.

It also does not prove that a file came from CISA.

The current manifest is a local integrity record, not an authenticated or immutable record.

An attacker who can modify both a snapshot and its manifest entry could calculate a new hash.

Cryptographic signing or a separately protected HMAC key could strengthen authenticity and tamper resistance later, but those mechanisms are deliberately outside the current implementation scope.

## 10.6 cisa_kev.py

This module orchestrates the complete CISA ingestion process.

The intended execution sequence is:

1. Request the CISA KEV feed through the secure HTTP client.
2. Receive the original response bytes.
3. Decode the response using strict UTF-8.
4. Parse the JSON.
5. Validate the expected CISA structure.
6. Publish the original response bytes as a timestamped snapshot.
7. Calculate the snapshot's SHA-256 digest.
8. Append the corresponding manifest entry.
9. Log a concise operational summary.
10. Report failures using appropriate application exceptions.

The module should not contain duplicate HTTP, storage or hashing implementations.

It should coordinate the shared modules.

# 11. CISA KEV Data Validation

Before storing a CISA response, the application must validate its structure.

The agreed initial validation rules include:

### Top-level structure

The response must be a JSON object represented by a Python dictionary.

### Required fields

The following fields must be present and valid:

- catalogVersion: non-empty string.
- dateReleased: non-empty string.
- count: integer, not a Boolean.
- vulnerabilities: list.

The count must match the number of vulnerability records.

### Vulnerability records

Each vulnerability must:
- Be represented by a dictionary.
- Contain a non-empty string cveID.

The application should reject invalid UTF-8, malformed JSON and unexpected structures before writing a snapshot.

The validation rules are based on the agreed initial integration scope. If CISA changes its schema, the implementation should be reviewed and updated deliberately rather than silently accepting unexpected data.

# 12. The Ingestion Manifest

The manifest provides a record of collected snapshots.

It will be stored at:

```text
data/raw/ingestion_manifest.jsonl
```

JSONL means JSON Lines.

Each line represents one independent JSON object.

An entry is planned to contain:

```json
{
  "source": "cisa_kev",
  "collected_at_utc": "2026-12-10T09:00:00Z",
  "file_path": "data/raw/cisa_kev/cisa_kev_20261210T090000Z.json",
  "file_size_bytes": 123456,
  "sha256": "example_sha256_digest",
  "record_count": 1779,
  "source_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
}
```

The example is illustrative; actual values must come from the real response and calculated digest.

### Why have a manifest?

It allows the application to associate a snapshot with:
- Its intelligence source.
- Its collection time.
- Its storage location.
- Its file size.
- Its calculated digest.
- Its record count.
- Its source URL.

This makes historical data easier to track and verify.

### Manifest security

The manifest should:
- Be stored inside the protected raw-data directory.
- Not be a symbolic link.
- Have restrictive permissions.
- Be validated before use.
- Reject malformed entries.
- Reject invalid digest formats.
- Reject absolute paths and path traversal.
- Reject symbolic links in the snapshot path.

The integrity verifier should never silently ignore malformed or incomplete manifest entries.

A verification failure should be reported explicitly and should result in a non-zero process exit status.

# 13. Transactional Failure Handling

One of the important design decisions in Stage 2A is keeping snapshot storage and manifest recording consistent.

Consider this situation:

The application successfully stores a snapshot but fails while writing its manifest entry.

The application must not simply report success.

The agreed strategy uses rollback.

## Normal operation

1. Publish the snapshot.
2. Calculate its SHA-256 digest.
3. Prepare the manifest entry.
4. Record the manifest's original file size.
5. Append the new entry.
6. Flush and fsync the manifest.
7. Report successful ingestion.

## If manifest writing fails

The application should:

1. Restore the manifest to its original size.
2. Flush the restored manifest.
3. Call fsync.
4. Confirm that rollback succeeded.
5. Only after successful manifest rollback, delete the newly published snapshot.

If snapshot deletion also fails, the application must log a critical error identifying the affected paths.

## If manifest rollback fails

The newly published snapshot must be retained.

Deleting it could make an existing or partially written manifest entry point to a missing file.

The application must:
- Log a critical error.
- Identify both affected paths.
- Explain the inconsistent state.
- Require manual recovery.
- Raise StorageError.

Earlier historical snapshots and their manifest entries must remain untouched.

## If checksum calculation fails

If checksum calculation fails before the manifest is opened or modified, the application should remove only the newly published snapshot.

If removal fails, it must log a critical error.

## Important limitation

This transactional strategy handles expected failures and exceptions.

It cannot guarantee complete recovery from every sudden process termination, operating-system crash or power failure.

For example, a process may stop before its rollback logic can execute.

The project must document these limitations and provide a safe manual recovery procedure.

Concurrent ingestion must also be prevented or explicitly treated as unsupported during this initial single-writer implementation. Otherwise, one process could interfere with another process's manifest rollback.

# 14. Security Architecture and Security Philosophy

Security is a foundational design principle in ThreatStream SA.

The project follows a progressive security maturity strategy.

The objective is to apply appropriate security controls from the beginning without introducing unnecessary complexity.

The project must not claim to be completely secure merely because it implements hashing, HTTPS or restrictive file permissions.

Security is achieved through multiple layers of controls, testing, monitoring and responsible design.

## 14.1 Confidentiality

Confidentiality means preventing unauthorized parties from accessing information.

In the current ingestion stage, most collected intelligence is publicly available.

Therefore, encrypting every public CISA JSON snapshot is not necessary simply because it is cybersecurity information.

The more important confidentiality controls are:
- Protecting configuration and credentials.
- Avoiding accidental exposure of sensitive files.
- Restricting local filesystem permissions.
- Avoiding secrets in source code.
- Avoiding unnecessary sensitive information in logs.
- Keeping private keys and secret files out of version control.

Future features involving user accounts, private information or sensitive operational data may require additional access controls and encryption.

## 14.2 Integrity

Integrity means ensuring information has not been improperly changed.

Current controls include:
- SHA-256 file digests.
- Historical raw snapshots.
- Manifest records.
- Strict manifest validation.
- Atomic snapshot publication.
- Transactional rollback.
- Automated integrity tests.
- Restrictive filesystem permissions.

The current manifest is not cryptographically authenticated.

A future security maturity stage may introduce signed manifests or HMAC-based authentication using a separately protected key.

## 14.3 Availability

Availability means ensuring the system and its information remain accessible when required.

Initial availability-related controls include:
- HTTP timeouts.
- Response-size limits.
- Controlled exception handling.
- Atomic file publication.
- Historical snapshot preservation.
- Resource-conscious implementation.
- Automated testing.

Future improvements may include scheduling, monitoring, retry policies, backups and recovery procedures.

## 14.4 Secure HTTP communication

The application must:
- Use HTTPS.
- Verify TLS certificates.
- Enforce an exact host allowlist.
- Reject unexpected ports and embedded credentials.
- Disable automatic redirects.
- Apply timeouts.
- Limit response sizes.
- Close connections reliably.

## 14.5 Secure filesystem handling

The initial implementation uses:

```python
DIR_MODE = 0o700
FILE_MODE = 0o600
```

On POSIX systems, these permissions mean:

**Directories — 0700**
- Owner can read.
- Owner can write.
- Owner can access the directory.
- Group and other users have no permissions.

**Files — 0600**
- Owner can read.
- Owner can write.
- Group and other users have no permissions.

The application must inspect existing directories rather than assuming that specifying a permission during directory creation automatically changes the permissions of an existing directory.

It must also reject unexpected symbolic links in protected paths.

These permission controls are POSIX-specific; the implementation should document platform limitations.

## 14.6 Input validation

External data is untrusted input, even when it comes from a reputable source.

The application must validate:
- URLs.
- HTTP responses.
- Encoding.
- JSON syntax.
- Data structure.
- Required fields.
- Data types.
- File paths.
- Manifest entries.

## 14.7 Safe logging and error handling

Logs should provide enough information to investigate failures without exposing unnecessary data.

The application should log operational events such as:
- Successful ingestion.
- Source name.
- Collection timestamp.
- Record count.
- Snapshot path.
- Validation failures.
- HTTP failures.
- Integrity failures.
- Rollback failures.

It should not dump the entire raw intelligence payload into application logs.

## 14.8 Git safety

The repository must not accidentally include:
- The virtual environment.
- Raw intelligence snapshots.
- The local JSONL manifest.
- Environment files.
- Private keys.
- Secret files.

The `.gitignore` file will include appropriate patterns.

However, `.gitignore` is not a security boundary. It does not remove files that have already been committed.

Sensitive material accidentally committed to Git must be treated as exposed and handled through an appropriate cleanup and credential-rotation process.

# 15. Progressive Security Maturity Roadmap

ThreatStream SA does not intend to implement every enterprise security control immediately.

Instead, the project will mature in stages.

## Level 1 — Security-first foundation

**Current development priority.**

Controls include:
- HTTPS and TLS verification.
- Host allowlisting.
- Input validation.
- Schema validation.
- SHA-256 integrity checking.
- Restrictive file permissions.
- Safe filesystem operations.
- Secure configuration.
- Controlled exceptions.
- Dependency minimization.
- Automated security tests.
- Git safety.

## Level 2 — Advanced security engineering

Introduced as the application grows.

Potential controls include:

### Dependency vulnerability scanning

Identify vulnerable third-party packages.

### Static Application Security Testing (SAST)

Inspect source code for potentially insecure patterns.

### Software Composition Analysis (SCA)

Review dependencies and their associated security risks.

### Threat modelling

Use a framework such as STRIDE to identify possible threats and determine appropriate mitigations.

### Security testing in CI/CD

Automatically run tests and security checks during code integration.

### Stronger integrity and authenticity

Introduce signed manifests or protected HMAC keys if the threat model justifies them.

## Level 3 — Enterprise-inspired security

Introduced only when the platform's complexity and operational requirements justify it.

Potential controls include:
- Role-Based Access Control (RBAC).
- Encryption at rest.
- Centralized security logging.
- Monitoring and alerting.
- Backup and recovery procedures.
- Key management.
- Incident response procedures.
- Formal security policies.

These are future considerations, not immediate requirements.

# 16. Development Roadmap

The project is divided into incremental development stages.

Each stage should be implemented, tested, reviewed and understood before moving forward.

## Stage 1 — Project Foundation

**Status: Completed.**

The initial project foundation was established.

This stage focused on:
- Repository structure.
- Python environment.
- Basic project organization.
- Git configuration.
- Initial documentation.

## Stage 2 — Public Intelligence Integration

**Current stage.**

The objective is to build a reusable, secure ingestion foundation.

### Stage 2A — CISA KEV Integration

**Status: Approved for implementation.**

This increment includes:
- Secure HTTP communication.
- CISA KEV retrieval.
- Strict UTF-8 and JSON validation.
- Raw snapshot storage.
- Timestamped historical files.
- SHA-256 integrity checks.
- JSONL manifest.
- Transactional rollback.
- Automated tests.

Feodo Tracker is not included in this increment.

### Stage 2B — Feodo Tracker Integration

Planned after Stage 2A has been implemented and reviewed.

The objective is to:
- Add the second public intelligence source.
- Reuse the existing HTTP client.
- Reuse storage functionality.
- Reuse integrity functionality.
- Add source-specific validation.
- Add appropriate tests.

The goal is to demonstrate that the architecture can support multiple sources without duplicating core functionality.

## Stage 3 — Data Cleaning and Normalization

This stage will prepare raw intelligence for analysis.

Planned activities include:
- Cleaning inconsistent records.
- Standardizing data structures.
- Schema validation.
- Duplicate detection.
- Normalizing common fields.
- Handling missing or invalid values.

The raw source data must remain unchanged.

Processing should operate on separate derived datasets or structured records.

## Stage 4 — Database Integration

SQLite is the planned initial database.

Potential activities include:
- Designing database tables.
- Establishing relationships.
- Storing normalized intelligence.
- Implementing safe database operations.
- Using parameterized SQL queries.
- Adding database tests.

The raw JSON landing zone remains part of the architecture.

## Stage 5 — Automation and Scheduling

Introduce automated ingestion scheduling.

Potential activities include:
- Scheduled feed retrieval.
- Controlled retries.
- Failure logging.
- Monitoring ingestion results.
- Preventing overlapping ingestion processes.

## Stage 6 — Analytics and Dashboard

Introduce a user-facing analytical interface.

Potential capabilities include:
- Vulnerability summaries.
- Malicious IP intelligence views.
- Phishing URL information.
- Malware intelligence summaries.
- Historical comparisons.
- Threat trend visualizations.

The dashboard should present processed information rather than directly manipulating raw source snapshots.

## Stage 7 — Expanded Testing and Quality Assurance

Expand automated testing and quality controls.

Potential activities include:
- Broader unit testing.
- Integration testing.
- End-to-end testing.
- Security testing.
- Regression testing.
- Performance checks.
- CI/CD integration.

# 17. Testing Strategy

Testing is a core part of the development process.

The initial implementation uses Python's built-in testing tools:

```python
unittest
unittest.mock
```

No additional test framework is required for Stage 2A.

## Unit testing

Individual modules should be tested independently.

Examples:
- URL validation.
- Response-size enforcement.
- JSON validation.
- Hash calculation.
- File storage.
- Manifest validation.

## Mocked HTTP tests

Unit tests must not depend on a live CISA service.

HTTP requests should be mocked.

This allows tests to run predictably without depending on internet connectivity or the availability of an external service.

## Temporary directories

Storage and integrity tests should use temporary directories.

Tests must not overwrite actual historical project data.

## Security-focused tests

The test suite should cover:

### HTTP security
- HTTP instead of HTTPS.
- Invalid hostnames.
- Embedded URL credentials.
- Unexpected ports.
- Redirects.
- Timeouts.
- HTTP errors.
- Oversized responses.
- Response cleanup.

### Filesystem security
- Symbolic links.
- Broad directory permissions.
- Permission enforcement failures.
- File creation failures.
- Temporary file cleanup.
- Same-second filename collisions.
- Failed atomic publication.

### Integrity security
- Correct SHA-256 calculation.
- Modified snapshots.
- Missing snapshots.
- Invalid manifest entries.
- Invalid digest values.
- Path traversal.
- Manifest symlinks.
- Failed manifest writes.
- Failed manifest rollback.

### Transactional behaviour
- Partial manifest writes.
- Flush failures.
- fsync failures.
- Failed manifest truncation.
- Failed snapshot deletion.
- Preservation of earlier historical snapshots.

## Live integration testing

After the automated tests pass, perform one controlled live CISA ingestion.

Then:
1. Confirm the snapshot was created.
2. Verify the manifest entry.
3. Run the integrity verification command.
4. Check file and directory permissions.
5. Confirm raw data remains excluded from Git.

# 18. Running Stage 2A

The planned commands are:

## Create the virtual environment

```bash
python3.13 -m venv .venv
```

*(Python 3.13 is the recommended development version. Other CI-verified interpreters — `python3.11` or `python3.14` — may also be used; other Python versions require compatibility verification.)*

## Install dependencies

```bash
.venv/bin/pip install -r requirements.txt
```

## Run the automated tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

## Run CISA ingestion

```bash
.venv/bin/python -m ingestion.cisa_kev
```

## Verify manifest integrity

```bash
.venv/bin/python -m ingestion.integrity
```

## Inspect raw-data permissions

```bash
ls -la data/raw data/raw/cisa_kev
```

## Inspect Git status

```bash
git status
```

These are the agreed Stage 2A execution commands. They should be verified against the implemented module names and actual project structure.

# 19. Important Engineering Decisions and Their Reasons

The following decisions have already been made and should not be changed casually.

| Decision | Reason |
|---|---|
| Python | Suitable for cybersecurity and data engineering |
| Python 3.10 initially (historical; retired 1 October 2026) | Available in the initial Pop!_OS environment during Stages 1–2A; superseded after its 1 October 2026 EOL by Python 3.11 as the minimum target; newer versions require compatibility verification (Python 3.11, 3.13 and 3.14 CI-verified on Ubuntu 24.04; Python 3.13 recommended) |
| requests | Lightweight HTTP dependency |
| CISA first | Establishes the initial ingestion architecture |
| Feodo Tracker second | Tests reusability after CISA is stable |
| Raw JSON first | Preserves original intelligence |
| SQLite later | Separates collection from structured storage |
| SHA-256 | Lightweight integrity checking |
| JSONL manifest | Simple historical collection record |
| Atomic snapshot publication | Prevents incomplete final snapshot files during ordinary write failures |
| Transactional rollback | Handles caught manifest-write failures |
| unittest | No additional test dependency required |
| 0700/0600 permissions | Restricts local access on POSIX systems |
| HTTPS and host allowlisting | Controls external communication |
| Incremental development | Makes the system easier to understand, test and maintain |
| Progressive security maturity | Avoids premature enterprise complexity |

# 20. What Is Deliberately Out of Scope Right Now?

A new developer must understand that adding more technology does not automatically make the project better.

The following should not be introduced into Stage 2A without a specific, justified architectural decision:

- PostgreSQL.
- Docker or Kubernetes.
- Complex microservices.
- Redis.
- Kafka.
- RBAC.
- Enterprise key-management systems.
- Cryptographic signing infrastructure.
- A full authentication system.
- A large dashboard.
- Additional unnecessary dependencies.
- Feodo Tracker integration.

These technologies or capabilities may become appropriate later.

For now, the objective is to build a reliable and secure foundation.

# 21. Operational and Security Limitations

The current architecture is designed for an initial lightweight, single-user platform.

A developer must understand its limitations.

1. **The manifest is not tamper-proof.** SHA-256 verification depends on the trustworthiness of the local manifest.
2. **Public source data is not automatically trustworthy.** Every response must be validated.
3. **HTTPS does not guarantee that the remote source is correct.** It protects the communication channel, not the truthfulness of the information.
4. **Filesystem permissions are not a substitute for operating-system security.** A privileged attacker may still modify files.
5. **Rollback cannot guarantee recovery from every crash.** Unexpected termination may require manual recovery.
6. **Concurrent manifest writers are not supported unless explicit coordination is implemented.**
7. **The initial application does not provide multi-user access controls.**
8. **Historical raw snapshots will consume disk space as the catalog is collected repeatedly.** Retention and backup policies may need to be introduced later.
9. **Source schema changes may break validation.** Such changes should be investigated and handled deliberately.

A developer must not describe these controls as providing absolute security.

The correct description is that ThreatStream SA applies layered security controls appropriate to its current scope and progressively improves its security maturity.

# 22. Developer Working Principles

Anyone contributing to ThreatStream SA should follow these principles.

## 22.1 Understand before changing

Do not modify a module without understanding its responsibility and its relationship with other modules.

## 22.2 Reuse existing security components

New ingestion sources should reuse the shared HTTP client, storage and integrity functionality.

Do not create weaker alternative implementations.

## 22.3 Preserve raw data

Never modify historical raw snapshots as part of data cleaning or normalization.

## 22.4 Validate external data

Treat external intelligence as untrusted input.

## 22.5 Test failure scenarios

Do not test only successful ingestion.

Network failures, malformed responses, permission errors, interrupted writes and integrity failures are important application behaviours.

## 22.6 Keep dependencies minimal

Introduce a dependency only when there is a clear reason.

Prefer the standard library where it is appropriate.

## 22.7 Document security decisions

Important security decisions should explain:
- What risk is being addressed.
- What control is being implemented.
- Why the control was selected.
- What limitations remain.

## 22.8 Avoid unnecessary complexity

A simple design that is well understood and tested is preferable to an elaborate design that is difficult to maintain.

## 22.9 Maintain backward compatibility where practical

Changes to shared modules must not unintentionally break previously implemented ingestion sources.

## 22.10 Do not move to the next stage prematurely

Each development increment must be implemented, tested, reviewed and understood before the next increment begins.

# 23. What the Next Developer Should Do First

The next developer should begin with the approved Stage 2A implementation.

The immediate work is:

1. Inspect the existing repository and confirm the Stage 1 foundation.
2. Review the existing requirements.txt and .gitignore before changing them.
3. Create the local virtual environment.
4. Implement the shared ingestion modules.
5. Implement the CISA KEV integration.
6. Implement the integrity manifest and rollback behaviour.
7. Write the automated tests.
8. Run the complete test suite.
9. Perform one live CISA ingestion.
10. Verify snapshot integrity.
11. Check filesystem permissions.
12. Review Git status.
13. Document any implementation deviations and limitations.
14. Stop and submit the implementation for review.

Do not start Feodo Tracker or later stages before Stage 2A has been reviewed and accepted.

---

# 24. Project Success Criteria

ThreatStream SA should not be considered successful merely because it downloads a JSON file.

The initial ingestion foundation should demonstrate that:

- The application communicates with an approved external source securely.
- Unexpected destinations and redirects are rejected.
- Network timeouts and response-size limits are enforced.
- External data is validated before storage.
- Original response bytes are preserved.
- Historical snapshots are not overwritten.
- Incomplete snapshots are not published as completed files.
- File permissions are appropriately restricted.
- SHA-256 integrity checks work.
- Manifest entries are validated.
- Failed operations do not silently report success.
- Rollback protects earlier historical data.
- Automated tests cover both successful and unsuccessful operations.
- The developer can explain the architecture and security decisions.

The long-term platform should evolve into a reusable CTI collection and analysis system with reliable data provenance, consistent processing, structured storage and useful security analytics.

# 25. Final Project Vision

ThreatStream SA is intended to become a lightweight, modular and security-conscious Cyber Threat Intelligence platform.

Its purpose is to make publicly available cybersecurity intelligence easier to collect, preserve, organize and analyse.

The project begins with a small but important capability: securely collecting and preserving the CISA Known Exploited Vulnerabilities Catalog.

It then expands to additional intelligence sources, data normalization, structured storage, automation and analytics.

Security is not intended to be a separate feature added at the end. It is an engineering principle that influences the architecture, data flow, validation, storage, testing and operational decisions throughout the project.

The guiding philosophy is:

**Build small. Build securely. Preserve data integrity. Test failure conditions. Understand every component. Mature the architecture as the project grows.**

ThreatStream SA should demonstrate not only that its developer can write Python code, but also that they understand how to design, build, test and progressively secure a real-world cybersecurity data platform.