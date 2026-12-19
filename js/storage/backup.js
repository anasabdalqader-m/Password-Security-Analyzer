
/* ==========================================
   Password Wall - Offline Edition
   Encrypted Backup Engine
   Stage 13.8.1
========================================== */

import {
    generateSalt,
    bytesToBase64,
    base64ToBytes,

    encryptJSON,
    decryptJSON
} from "../security/crypto.js";

import {
    validateMasterPassword
} from "../security/auth.js";

import {
    getSessionStatus,
    getSessionKey,
    assertSessionRevision,
    subscribeSession
} from "../security/session.js";

import {
    VAULT_CONFIG,
    validateAccount,
    getAllAccounts
} from "./vault.js";

import {
    DB_CONFIG,
    openDatabase
} from "./database.js";


/* ==========================================
   Configuration
========================================== */

export const BACKUP_CONFIG = Object.freeze({
    format: "PasswordWallBackup",
    version: 1,
    extension: ".pwb",
    iterations: 600000,
    maximumFileBytes: 1500000,
    maximumAccounts: 1000,
    context: "password-wall-backup-v1"
});

let busy = false;


/* ==========================================
   Backup Error
========================================== */

export class BackupError extends Error {

    constructor(code, message) {
        super(message);
        this.name = "BackupError";
        this.code = code;
    }

}


/* ==========================================
   Session Protection
========================================== */

function captureSession() {

    const status = getSessionStatus();

    if (!status.unlocked) {
        throw new BackupError(
            "VAULT_LOCKED",
            "Unlock your vault first."
        );
    }

    const session = {
        revision: status.revision,
        key: getSessionKey()
    };

    verifySession(session);

    return session;

}


function verifySession(session) {

    if (document.hidden) {
        throw new BackupError(
            "PAGE_HIDDEN",
            "Backup operation cancelled."
        );
    }

    assertSessionRevision(session.revision);

}


/* ==========================================
   Operation Protection
========================================== */

async function runOperation(callback) {

    if (busy) {
        throw new BackupError(
            "BACKUP_BUSY",
            "Another backup operation is running."
        );
    }

    busy = true;

    try {
        return await callback();
    } finally {
        busy = false;
    }

}


export function isBackupBusy() {
    return busy;
}


/* ==========================================
   Backup Password
========================================== */

function validateBackupPassword(password) {

    validateMasterPassword(password);

}


/* ==========================================
   Account Validation
========================================== */


/* ==========================================
   Independent Backup Encryption Key
========================================== */

async function deriveBackupKey(password, salt) {

    validateBackupPassword(password);

    if (
        !(salt instanceof Uint8Array) ||
        salt.length !== 32
    ) {
        throw new BackupError(
            "INVALID_SALT",
            "Invalid backup salt."
        );
    }

    const passwordBytes =
        new TextEncoder().encode(password);

    try {

        const keyMaterial =
            await globalThis.crypto.subtle.importKey(
                "raw",
                passwordBytes,
                "PBKDF2",
                false,
                ["deriveKey"]
            );

        return await globalThis.crypto.subtle.deriveKey(
            {
                name: "PBKDF2",
                salt,
                iterations: BACKUP_CONFIG.iterations,
                hash: "SHA-256"
            },
            keyMaterial,
            {
                name: "AES-GCM",
                length: 256
            },
            false,
            ["encrypt", "decrypt"]
        );

    } finally {

        passwordBytes.fill(0);

    }

}


function validateAccounts(accounts) {

    if (
        !Array.isArray(accounts) ||
        accounts.length > BACKUP_CONFIG.maximumAccounts
    ) {
        throw new BackupError(
            "INVALID_ACCOUNTS",
            "Invalid backup account collection."
        );
    }

    return accounts.map(account => {

        const validated = validateAccount(account);

        return {
            ...validated
        };

    });

}


/* ==========================================
   Backup Envelope Validation
========================================== */

function validateEnvelope(envelope) {

    if (
        !envelope ||
        typeof envelope !== "object" ||
        Array.isArray(envelope) ||
        envelope.format !== BACKUP_CONFIG.format ||
        envelope.version !== BACKUP_CONFIG.version ||
        envelope.iterations !== BACKUP_CONFIG.iterations ||
        typeof envelope.salt !== "string" ||
        !envelope.encrypted ||
        envelope.encrypted.version !== 1 ||
        typeof envelope.encrypted.iv !== "string" ||
        typeof envelope.encrypted.ciphertext !== "string"
    ) {
        throw new BackupError(
            "INVALID_BACKUP",
            "Invalid or unsupported backup file."
        );
    }

    const salt = base64ToBytes(envelope.salt);

    if (salt.length !== 32) {
        throw new BackupError(
            "INVALID_SALT",
            "Invalid backup salt."
        );
    }

    return salt;

}


/* ==========================================
   File Size Validation
========================================== */

function validateFileSize(text) {

    if (
        typeof text !== "string" ||
        text.length === 0 ||
        new TextEncoder().encode(text).length >
            BACKUP_CONFIG.maximumFileBytes
    ) {
        throw new BackupError(
            "INVALID_FILE_SIZE",
            "Backup file exceeds the allowed size."
        );
    }

}


/* ==========================================
   Export Encrypted Backup
========================================== */

export async function exportBackup(password) {

    return runOperation(async () => {

        const session = captureSession();

        validateBackupPassword(password);

        const accounts = validateAccounts(
            await getAllAccounts()
        );

        verifySession(session);

        const salt = generateSalt();

        const backupKey =
            await deriveBackupKey(
                password,
                salt
            );

        verifySession(session);

        const payload = {
            format: BACKUP_CONFIG.format,
            version: BACKUP_CONFIG.version,
            createdAt: new Date().toISOString(),
            accounts
        };

        const encrypted = await encryptJSON(
            payload,
            backupKey,
            BACKUP_CONFIG.context
        );

        verifySession(session);

        const envelope = {
            format: BACKUP_CONFIG.format,
            version: BACKUP_CONFIG.version,
            iterations: BACKUP_CONFIG.iterations,
            salt: bytesToBase64(salt),
            encrypted
        };

        const text = JSON.stringify(envelope);

        validateFileSize(text);

        return text;

    });

}


/* ==========================================
   Decode Encrypted Backup
========================================== */

async function decodeBackup(text, password, session) {

    validateBackupPassword(password);

    validateFileSize(text);

    let envelope;

    try {
        envelope = JSON.parse(text);
    } catch {
        throw new BackupError(
            "INVALID_JSON",
            "Invalid backup file."
        );
    }

    const salt = validateEnvelope(envelope);

    verifySession(session);

    const backupKey =
        await deriveBackupKey(
            password,
            salt
        );

    verifySession(session);

    let payload;

    try {

        payload = await decryptJSON(
            envelope.encrypted,
            backupKey,
            BACKUP_CONFIG.context
        );

    } catch {

        throw new BackupError(
            "DECRYPTION_FAILED",
            "Incorrect password or damaged backup."
        );

    }

    verifySession(session);

    if (
        !payload ||
        payload.format !== BACKUP_CONFIG.format ||
        payload.version !== BACKUP_CONFIG.version ||
        typeof payload.createdAt !== "string" ||
        !Number.isFinite(Date.parse(payload.createdAt))
    ) {
        throw new BackupError(
            "INVALID_PAYLOAD",
            "Invalid backup content."
        );
    }

    return {
        createdAt: payload.createdAt,
        accounts: validateAccounts(payload.accounts)
    };

}


/* ==========================================
   Preview Backup
   No Database Changes
========================================== */

export async function inspectBackup(text, password) {

    return runOperation(async () => {

        const session = captureSession();

        const payload = await decodeBackup(
            text,
            password,
            session
        );

        verifySession(session);

        return Object.freeze({
            valid: true,
            createdAt: payload.createdAt,
            accountCount: payload.accounts.length,
            version: BACKUP_CONFIG.version
        });

    });

}


/* ==========================================
   Duplicate Detection
========================================== */

function accountIdentity(account) {

    return JSON.stringify([
        account.accountName,
        account.username,
        account.password,
        account.website,
        account.category,
        account.notes
    ]);

}


/* ==========================================
   Atomic Database Import
========================================== */

async function commitRecords(records, session) {

    verifySession(session);

    if (records.length === 0) {
        return;
    }

    const database = await openDatabase();

    verifySession(session);

    await new Promise((resolve, reject) => {

        const transaction = database.transaction(
            DB_CONFIG.stores.vault,
            "readwrite"
        );

        const store = transaction.objectStore(
            DB_CONFIG.stores.vault
        );

        const abortIfInvalid = () => {

            try {
                verifySession(session);
            } catch {
                try {
                    transaction.abort();
                } catch {
                    // Transaction already finished.
                }
            }

        };

        const unsubscribe = subscribeSession(
            abortIfInvalid
        );

        const cleanup = () => {
            unsubscribe();
            document.removeEventListener(
                "visibilitychange",
                abortIfInvalid
            );
        };

        transaction.oncomplete = () => {
            cleanup();
            resolve();
        };

        transaction.onabort = () => {
            cleanup();
            reject(new BackupError(
                "IMPORT_ABORTED",
                "Backup import was cancelled."
            ));
        };

        document.addEventListener(
            "visibilitychange",
            abortIfInvalid
        );

        try {

            for (const record of records) {

                verifySession(session);

                const request = store.add(record);

                request.onsuccess = abortIfInvalid;

            }

        } catch {

            try {
                transaction.abort();
            } catch {
                cleanup();
                reject(new BackupError(
                    "IMPORT_FAILED",
                    "Backup import failed."
                ));
            }

        }

    });

}


/* ==========================================
   Import Encrypted Backup
   Merge Without Overwriting
========================================== */

export async function importBackup(text, password) {

    return runOperation(async () => {

        if (!navigator.locks) {
            throw new BackupError(
                "LOCKS_UNAVAILABLE",
                "Safe backup import is unavailable."
            );
        }

        const requestedSession = captureSession();

        return navigator.locks.request(
            "password-wall-backup-import",
            { mode: "exclusive", ifAvailable: true },
            async lock => {

        if (!lock) {
            throw new BackupError(
                "BACKUP_BUSY",
                "Another import is running."
            );
        }

        verifySession(requestedSession);

        const session = captureSession();

        const payload = await decodeBackup(
            text,
            password,
            session
        );

        const existingAccounts = validateAccounts(
            await getAllAccounts()
        );

        verifySession(session);

        const identities = new Set(
            existingAccounts.map(accountIdentity)
        );

        const records = [];

        let skipped = 0;

        for (const account of payload.accounts) {

            verifySession(session);

            const identity = accountIdentity(account);

            if (identities.has(identity)) {
                skipped++;
                continue;
            }

            const id = crypto.randomUUID();

            const now = new Date().toISOString();

            const encrypted = await encryptJSON(
                {
                    ...account,
                    createdAt: now,
                    updatedAt: now
                },
                session.key,
                id
            );

            verifySession(session);

            records.push({
                id,
                version: VAULT_CONFIG.version,
                encrypted
            });

            identities.add(identity);

        }

        verifySession(session);

        if (
            existingAccounts.length + records.length
            > BACKUP_CONFIG.maximumAccounts
        ) {
            throw new BackupError(
                "ACCOUNT_LIMIT",
                "Import exceeds the backup account limit."
            );
        }

        await commitRecords(records, session);

        return Object.freeze({
            imported: records.length,
            skipped,
            total: payload.accounts.length
        });

            }
        );

    });

}


/* ==========================================
   Download Encrypted Backup
========================================== */

export function downloadBackup(text) {

    validateFileSize(text);

    const envelope = JSON.parse(text);

    validateEnvelope(envelope);

    const blob = new Blob(
        [text],
        { type: "application/octet-stream" }
    );

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");

    const date = new Date()
        .toISOString()
        .slice(0, 10);

    link.href = url;

    link.download =
        `password-wall-${date}${BACKUP_CONFIG.extension}`;

    try {

        document.body.appendChild(link);

        link.click();

    } finally {

        link.remove();

        setTimeout(() => {
            URL.revokeObjectURL(url);
        }, 1000);

    }

}


/* ==========================================
   Read Backup File
========================================== */

export async function readBackupFile(file) {

    if (
        !(file instanceof File) ||
        file.size === 0 ||
        file.size > BACKUP_CONFIG.maximumFileBytes
    ) {
        throw new BackupError(
            "INVALID_FILE",
            "Invalid backup file or file size."
        );
    }

    const text = await file.text();

    validateFileSize(text);

    return text;

}
