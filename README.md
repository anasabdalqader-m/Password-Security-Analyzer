# 🛡️ Password Wall

### Offline-First Password Security & Management System

![Version](https://img.shields.io/badge/version-1.0.0-red)
![Platform](https://img.shields.io/badge/platform-PWA-blue)
![Encryption](https://img.shields.io/badge/encryption-AES--256--GCM-green)
![Tests](https://img.shields.io/badge/integration_tests-68%2F68-passing)
![License](https://img.shields.io/badge/license-MIT-yellow)

## Overview

Password Wall is an offline-first password security application designed to analyze, generate, and manage passwords locally without requiring a backend server or cloud storage.

The project demonstrates secure software development, browser-based cryptography, database management, asynchronous programming, and Progressive Web Application architecture.

## Features

- Password strength analysis and security recommendations.
- Cryptographically secure password generation.
- Custom password lengths from 8 to 24 characters.
- Maximum security generation mode.
- Persistent duplicate password detection.
- Encrypted password vault.
- Account creation, editing, searching, and deletion.
- Encrypted backup and restoration.
- Automatic session locking.
- Privacy protection when switching tabs.
- Offline functionality.
- Installable Progressive Web Application.
- Responsive dark-mode interface.
- No external runtime libraries.

## Security Architecture

| Component | Technology |
|---|---|
| Vault encryption | AES-256-GCM |
| Key derivation | PBKDF2-SHA256 |
| PBKDF2 iterations | 600,000 |
| Duplicate detection | HMAC-SHA256 |
| Random generation | Web Crypto API |
| Local database | IndexedDB |
| Import concurrency | Web Locks API |
| Offline architecture | Service Worker |
| Content protection | Content Security Policy |

Vault records are encrypted before being stored in IndexedDB. Generated password history uses keyed fingerprints rather than storing generated passwords directly.

## System Architecture

```text
Password Wall
├── User Interface
│   ├── Password Analyzer
│   ├── Password Generator
│   ├── Encrypted Vault
│   └── Settings
├── Security Layer
│   ├── Cryptography
│   ├── Authentication
│   └── Session Management
├── Storage Layer
│   ├── IndexedDB
│   ├── Vault Storage
│   ├── Password History
│   └── Encrypted Backup
└── PWA Layer
    ├── Service Worker
    ├── Offline Cache
    └── Web App Manifest
```

## Technologies

- HTML5
- CSS3
- JavaScript ES Modules
- Web Crypto API
- IndexedDB
- Service Workers
- Web Locks API
- Progressive Web Apps
- Python HTTP Server for local development
- Git and GitHub

## Project Structure

```text
password-wall/
├── css/
├── icons/
├── js/
│   ├── core/
│   ├── security/
│   ├── storage/
│   ├── ui/
│   └── pwa/
├── tests/
├── index.html
├── manifest.json
├── service-worker.js
├── README.md
├── SECURITY.md
└── LICENSE
```

## Getting Started

### Requirements

- A modern browser supporting Web Crypto and IndexedDB.
- Python 3 for the local development server.
- Git for cloning the repository.

### Run Locally

```bash
python -m http.server 8000 --bind 127.0.0.1
```

Open:

```text
http://127.0.0.1:8000/index.html
```

Wait until the application reports that offline resources are ready.

No package installation or backend configuration is required.

## Testing

| Test Suite | Verified Result |
|---|---|
| Automated integration tests | 68/68 passed |
| Security regression tests | 12/12 passed |
| Import lock tests | 3/3 passed |
| Module loading verification | 5/5 passed |
| Offline resources | 23/23 valid |
| Final manual integration tests | Pending |

The password history engine was also tested with 10,000 generated passwords in an earlier development build, with zero duplicates observed during that test.

### Integration Testing

Run the local server on port 8005:

```bash
python -m http.server 8005 --bind 127.0.0.1
```

Initialize the application and allow its Service Worker to become ready. Close the application tab and open:

```text
http://127.0.0.1:8005/tests/integration.html
```

Use an isolated browser origin and fictional data only. The integration suite requires an empty test database.

## Privacy

The application does not require:

- Cloud storage
- External APIs
- User registration
- Remote authentication
- Analytics services
- A backend server

Application data is managed locally within the browser.

## Security Limitations

Password Wall is an educational and portfolio project, not an independently audited password manager.

Browser storage deletion may cause permanent data loss. A forgotten master password cannot be recovered through a recovery service.

The application cannot guarantee protection against compromised devices, malicious browser extensions, clipboard exposure, or unauthorized modification of application code.

See SECURITY.md for additional limitations.

## Roadmap

### V1.0.0

- Offline password security tools
- Encrypted vault
- Persistent duplicate detection
- Encrypted backup and restoration
- Automated integration testing

### Future Development

- Native Android application
- Native Windows application
- Hardware-backed key storage
- Additional cryptographic hardening
- Improved backup and recovery mechanisms

## Developer

**Anas Muhammad**

Artificial Intelligence Graduate | Python Developer | Full-Stack Developer

## License

This project is licensed under the MIT License.

## Disclaimer

This software is provided for educational, research, and portfolio purposes. It should not be relied upon as the sole storage solution for sensitive credentials.