# Security Policy

## Supported Versions

| Version | Status |
|---|---|
| 1.0.0 | Experimental portfolio release |

## Security Design

Password Wall implements:

- AES-256-GCM authenticated encryption.
- PBKDF2-SHA256 with 600,000 iterations.
- Cryptographically secure random generation.
- Non-extractable session keys.
- HMAC-SHA256 password history fingerprints.
- Automatic vault locking.
- Encrypted backup files.
- Session-aware transaction protection.
- Web Locks-based backup import coordination.
- Restrictive Content Security Policy.
- Local-first data storage.

## Known Limitations

- The application has not undergone an independent security audit.
- Replacement of the password history HMAC key with another valid key may compromise duplicate detection continuity.
- Duplicate detection is local to the browser origin and is not synchronized across devices.
- Completed database transactions cannot be reversed by locking the vault.
- Transaction cancellation during session changes requires further adversarial testing.
- Backup import locking does not coordinate every possible vault write operation.
- Account and backup file size limits may restrict export or restoration.
- Browser storage may be deleted or evicted.
- Clipboard contents may remain accessible after the application locks.
- JavaScript cannot guarantee complete memory zeroization.
- Compromised devices, browsers, extensions, or application files may defeat security protections.
- Offline operation does not guarantee physical air-gap isolation.
- Forgotten master passwords cannot be recovered.
- Final manual integration verification remains pending.

## Reporting Vulnerabilities

Report suspected vulnerabilities privately to the repository maintainer.

Include the affected version, reproduction steps, expected behavior, and observed behavior.

Never include real passwords, master passwords, private keys, or personal vault contents.

## Responsible Usage

Use fictional credentials when testing the application.

Password Wall is an experimental educational project and is not recommended as the sole storage mechanism for sensitive credentials.