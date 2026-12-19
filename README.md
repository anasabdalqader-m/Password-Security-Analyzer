
<div align="center">

# Password Wall

### Offline-First Password Security & Management System

![Version](https://img.shields.io/badge/version-1.0.0-red)
![Platform](https://img.shields.io/badge/platform-PWA-blue)
![Encryption](https://img.shields.io/badge/encryption-AES--256--GCM-green)
![License](https://img.shields.io/badge/license-MIT-yellow)
![Dependencies](https://img.shields.io/badge/runtime_dependencies-0-green)
![Privacy](https://img.shields.io/badge/privacy-local_processing-red)

**Analyze. Generate. Protect.**

An offline-first password security suite built with browser-native technologies.

[Download Release](https://github.com/Anas962ai/password-wall/releases/tag/v1.0.0) |
[Features](#features) |
[Screenshots](#screenshots) |
[Installation](#getting-started) |
[Security](#security-architecture)

<img src="docs/screenshots/analysis.png" alt="Password Wall Security Analysis" width="95%">

</div>

---

## Overview

Password Wall is an offline-first password security application designed to analyze, generate, and manage passwords locally without requiring a backend server or cloud storage.

The project demonstrates secure software development, browser-based cryptography, database management, asynchronous programming, and Progressive Web Application architecture.

### Project Objectives

- Build a privacy-focused password security application.
- Implement browser-native cryptographic operations.
- Protect stored credentials through authenticated encryption.
- Support offline operation without external runtime dependencies.
- Implement persistent duplicate password detection.
- Demonstrate modular software architecture and automated testing.

## Features

### Password Analysis

- Password strength scoring from 0 to 100.
- Estimated password entropy.
- Eight security checks.
- Common password detection.
- Sequence and repetition detection.
- Security recommendations.
- Analysis of up to 1,024 Unicode characters.

### Password Generation

- Cryptographically secure random generation.
- Maximum Security Mode.
- Custom Generation Mode.
- Configurable password lengths from 8 to 24 characters.
- Configurable character types.
- Persistent duplicate password detection.
- Direct transfer to the encrypted vault.

### Encrypted Vault

- AES-256-GCM authenticated encryption.
- Master password authentication.
- Local encrypted account storage.
- Account creation, editing, searching, and deletion.
- Password reveal and copy controls.
- Automatic session locking.
- Privacy protection when switching tabs.

### Backup and Restoration

- Encrypted backup files.
- Password-protected export.
- Backup validation before restoration.
- Duplicate account detection during import.
- Concurrent import protection.

### Offline Architecture

- Installable Progressive Web Application.
- Service Worker resource caching.
- Local processing.
- No backend server required.
- No cloud synchronization.
- No external runtime libraries.
- Responsive dark-mode interface.

---

## Screenshots

### Password Tool

<table>
<tr>
<td width="50%" align="center">
<strong>Maximum Security Mode</strong>
<br><br>
<img src="docs/screenshots/home.png" alt="Maximum Security Mode" width="100%">
</td>
<td width="50%" align="center">
<strong>Custom Generation Mode</strong>
<br><br>
<img src="docs/screenshots/custom-generator.png" alt="Custom Generation Mode" width="100%">
</td>
</tr>
</table>

### Password Security Analysis

<div align="center">

<img src="docs/screenshots/analysis.png" alt="Password strength analysis dashboard" width="95%">

</div>

The analysis engine evaluates password characteristics, estimates entropy, and provides a security score with detailed checks.

Security scores and entropy values are estimates, not guarantees of password security.

### Encrypted Password Vault

<table>
<tr>
<td width="50%" align="center">
<strong>Master Password Authentication</strong>
<br><br>
<img src="docs/screenshots/vault-locked.png" alt="Locked Vault" width="100%">
</td>
<td width="50%" align="center">
<strong>Encrypted Account Management</strong>
<br><br>
<img src="docs/screenshots/vault-unlocked.png" alt="Unlocked Vault" width="100%">
</td>
</tr>
</table>

### Account Management and Settings

<table>
<tr>
<td width="50%" align="center">
<strong>Add Account</strong>
<br><br>
<img src="docs/screenshots/add-account.png" alt="Add Account Form" width="100%">
</td>
<td width="50%" align="center">
<strong>Application Settings</strong>
<br><br>
<img src="docs/screenshots/settings.png" alt="Application Settings" width="100%">
</td>
</tr>
</table>

All demonstration accounts and passwords are intended to be fictional.

---

## Security Architecture

| Component | Technology |
|---|---|
| Vault encryption | AES-256-GCM |
| Encryption key size | 256 bits |
| Key derivation | PBKDF2-SHA256 |
| PBKDF2 iterations | 600,000 |
| Duplicate detection | HMAC-SHA256 |
| Random generation | Web Crypto API |
| Local database | IndexedDB |
| Import concurrency | Web Locks API |
| Offline architecture | Service Worker |
| Content protection | Content Security Policy |

Vault records are encrypted before being stored in IndexedDB.

Generated password history uses keyed fingerprints rather than storing generated passwords directly.

### Vault Encryption Workflow

```text
Master Password
       |
       v
PBKDF2-SHA256
600,000 iterations
       |
       v
Key Encryption Key
       |
       v
Unlock Random Vault Key
       |
       v
AES-256-GCM
       |
       v
Encrypted Vault Records
       |
       v
IndexedDB
```

### Password Generation Workflow

```text
Generation Options
       |
       v
Cryptographically Secure Random Generation
       |
       v
Password Validation
       |
       v
HMAC-SHA256 Fingerprint
       |
       v
Persistent Duplicate Check
       |
       v
Register Unique Fingerprint
       |
       v
Return Generated Password
```

Duplicate detection is local to the application's browser storage and does not provide cross-device uniqueness.

---

## System Architecture

```text
Password Wall
|
+-- User Interface
|   +-- Password Analyzer
|   +-- Password Generator
|   +-- Encrypted Vault
|   +-- Settings
|
+-- Security Layer
|   +-- Cryptography
|   +-- Authentication
|   +-- Session Management
|
+-- Storage Layer
|   +-- IndexedDB
|   +-- Vault Storage
|   +-- Password History
|   +-- Encrypted Backup
|
+-- PWA Layer
    +-- Service Worker
    +-- Offline Cache
    +-- Web App Manifest
```

## Technologies

| Technology | Purpose |
|---|---|
| HTML5 | Application structure |
| CSS3 | Responsive user interface |
| JavaScript ES Modules | Modular application logic |
| Web Crypto API | Cryptographic operations |
| IndexedDB | Persistent local storage |
| Service Workers | Offline resource management |
| Web Locks API | Import concurrency control |
| PWA | Installable application experience |
| Python HTTP Server | Local development server |
| Git and GitHub | Version control and releases |

## Project Structure

```text
password-wall/
|
+-- css/
|   +-- style.css
|   +-- vault.css
|
+-- docs/
|   +-- screenshots/
|       +-- home.png
|       +-- analysis.png
|       +-- custom-generator.png
|       +-- vault-locked.png
|       +-- vault-unlocked.png
|       +-- add-account.png
|       +-- settings.png
|
+-- icons/
|
+-- js/
|   +-- core/
|   +-- security/
|   +-- storage/
|   +-- ui/
|   +-- pwa/
|   +-- app.js
|
+-- tests/
+-- index.html
+-- manifest.json
+-- service-worker.js
+-- README.md
+-- SECURITY.md
+-- LICENSE
+-- .gitignore
```

---

## Getting Started

### Requirements

- A modern browser supporting Web Crypto and IndexedDB.
- Service Worker support for offline functionality.
- Web Locks API support for backup imports.
- Python 3 for the local development server.
- Git for cloning the repository.

### Clone the Repository

```bash
git clone https://github.com/Anas962ai/password-wall.git
```

```bash
cd password-wall
```

### Run Locally

```bash
python -m http.server 8000 --bind 127.0.0.1
```

Open the following address in your browser:

```text
http://127.0.0.1:8000/index.html
```

Wait until the application reports that offline resources are ready.

No package installation or backend configuration is required.

### Install as a PWA

1. Open Password Wall in a compatible browser.
2. Wait for the offline resources to become ready.
3. Use the browser's application installation option.
4. Launch Password Wall from the installed application.

Installation availability depends on browser and operating system support.

Service Workers and Web Crypto require a secure context, such as HTTPS or localhost.

---

## Testing

The project includes dedicated tests for cryptography, authentication, database operations, password analysis, password generation, vault operations, session management, and application integration.

### Recorded Development Test Results

| Test Suite | Recorded Result |
|---|---|
| Automated integration tests | 68/68 passed in a development run |
| Security regression tests | 12/12 passed |
| Import lock tests | 3/3 passed |
| Module loading verification | 5/5 passed |
| Offline resources | 23/23 valid |
| Final manual integration tests | Pending |

These results describe recorded development test runs and are not an independent security certification.

### Password History Stress Testing

| Metric | Recorded Result |
|---|---|
| Generated passwords | 10,000 |
| Observed duplicates | 0 |
| Password length | 24 characters |
| History algorithm | HMAC-SHA256 |

The stress test was performed in an earlier development build. Zero observed duplicates does not establish a universal uniqueness guarantee.

### Integration Testing

Run the local server on port 8005:

```bash
python -m http.server 8005 --bind 127.0.0.1
```

Initialize the application and allow its Service Worker to become ready.

Close the application tab and open:

```text
http://127.0.0.1:8005/tests/integration.html
```

Use an isolated browser origin and fictional data only.

The integration suite requires an empty test database. Do not clear the database of an origin containing valuable vault records.

---

## Privacy

Password Wall is designed around local processing.

The application does not require:

- Cloud storage.
- External APIs.
- User registration.
- Remote authentication.
- Analytics services.
- A backend server.

Application data is managed locally within the browser.

Browser storage is isolated by origin. Data stored on one origin is not automatically available on another origin or device.

The GitHub documentation badges are external images and are not application runtime dependencies.

## Security Limitations

Password Wall is an educational and portfolio project, not an independently audited password manager.

Known limitations include:

- Browser storage deletion may cause permanent data loss.
- Forgotten master passwords cannot be recovered through a recovery service.
- Compromised devices and malicious browser extensions may expose sensitive information.
- Clipboard contents may remain accessible after copying a password.
- Unauthorized application code modification may compromise security.
- Local duplicate detection depends on the integrity of its stored HMAC key and history.
- Backup operations have implementation-specific limits.
- Session locking cannot reverse database transactions that have already committed.

See [SECURITY.md](SECURITY.md) for additional information.

---

## Roadmap

### Version 1.0.0

- [x] Offline password security tools.
- [x] Password strength analysis.
- [x] Secure password generation.
- [x] Persistent duplicate detection.
- [x] Encrypted password vault.
- [x] Encrypted backup and restoration.
- [x] Automatic session locking.
- [x] Progressive Web Application.
- [x] Automated integration test suite.
- [x] GitHub release.

### Future Development

- [ ] Native Android application.
- [ ] Native Windows application.
- [ ] Hardware-backed key storage.
- [ ] Additional cryptographic hardening.
- [ ] Improved backup and recovery mechanisms.
- [ ] Expanded security testing.

## Releases

| Version | Edition | Status |
|---|---|---|
| v1.0.0 | Offline PWA | Released |
| v2.0.0 | Native applications | Planned |

[View Password Wall Releases](https://github.com/Anas962ai/password-wall/releases)

---

## Developer

**Anas Muhammad**

Artificial Intelligence Graduate | Python Developer | Full-Stack Developer

[GitHub Profile](https://github.com/Anas962ai)

## License

This project is licensed under the MIT License.

See [LICENSE](LICENSE) for details.

## Disclaimer

This software is provided for educational, research, and portfolio purposes.

It should not be relied upon as the sole storage solution for sensitive credentials.

Use fictional test passwords and accounts.

---

<div align="center">

**PASSWORD WALL**

Analyze. Generate. Protect.

Built with a focus on privacy, security, and offline-first architecture.

</div>
