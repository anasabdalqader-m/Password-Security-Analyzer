
/* ==========================================
   Password Wall - Persistent History
   Stage 13.9
========================================== */

import {
    DB_CONFIG,
    openDatabase,
    countRecords
} from "./database.js";

import {
    generatePassword
} from "../core/generator.js";


export const HISTORY_CONFIG = Object.freeze({
    version: 1,
    keyName: "passwordHistoryKey",
    algorithm: "HMAC",
    hash: "SHA-256",
    keyLength: 256,
    maximumAttempts: 100
});


export class HistoryError extends Error {

    constructor(code, message) {
        super(message);
        this.name = "HistoryError";
        this.code = code;
    }

}


function validateEnvironment() {

    if (
        !globalThis.isSecureContext ||
        !globalThis.crypto?.subtle ||
        !globalThis.indexedDB
    ) {
        throw new HistoryError(
            "UNSUPPORTED_ENVIRONMENT",
            "Secure password history is unavailable."
        );
    }

}


function validateKey(key) {

    if (
        !(key instanceof CryptoKey) ||
        key.type !== "secret" ||
        key.extractable !== false ||
        key.algorithm.name !== "HMAC" ||
        key.algorithm.hash?.name !== "SHA-256" ||
        key.algorithm.length !== 256 ||
        !key.usages.includes("sign")
    ) {
        throw new HistoryError(
            "INVALID_HISTORY_KEY",
            "Invalid password history key."
        );
    }

    return key;

}


/* ==========================================
   Persistent HMAC Key
========================================== */

export async function initializeHistory() {

    validateEnvironment();

    const candidate = await crypto.subtle.generateKey(
        {
            name: "HMAC",
            hash: "SHA-256",
            length: 256
        },
        false,
        ["sign"]
    );

    const database = await openDatabase();

    return new Promise((resolve, reject) => {

        const transaction = database.transaction(
            [
                DB_CONFIG.stores.metadata,
                DB_CONFIG.stores.history
            ],
            "readwrite"
        );

        const metadata = transaction.objectStore(
            DB_CONFIG.stores.metadata
        );

        const history = transaction.objectStore(
            DB_CONFIG.stores.history
        );

        let selectedKey = null;
        let failure = null;

        function abort(error) {
            failure = error;
            transaction.abort();
        }

        transaction.oncomplete = () => {
            resolve(selectedKey);
        };

        transaction.onabort = () => {
            reject(
                failure ||
                transaction.error ||
                new HistoryError(
                    "INITIALIZATION_FAILED",
                    "History initialization failed."
                )
            );
        };

        const request = metadata.get(
            HISTORY_CONFIG.keyName
        );

        request.onsuccess = () => {

            const record = request.result;

            if (record !== undefined) {

                try {

                    if (
                        record.version !==
                        HISTORY_CONFIG.version
                    ) {
                        throw new HistoryError(
                            "INVALID_KEY_VERSION",
                            "Unsupported history key."
                        );
                    }

                    selectedKey = validateKey(
                        record.cryptoKey
                    );

                } catch (error) {
                    abort(error);
                }

                return;
            }

            const count = history.count();

            count.onsuccess = () => {

                if (count.result !== 0) {

                    abort(new HistoryError(
                        "HISTORY_KEY_MISSING",
                        "Existing history has no matching key."
                    ));

                    return;
                }

                selectedKey = candidate;

                metadata.add({
                    key: HISTORY_CONFIG.keyName,
                    version: HISTORY_CONFIG.version,
                    cryptoKey: candidate,
                    createdAt: new Date().toISOString()
                });

            };

        };

    });

}


/* ==========================================
   Password Fingerprint
========================================== */

async function createFingerprint(password, key) {

    if (
        typeof password !== "string" ||
        Array.from(password).length < 8 ||
        Array.from(password).length > 24
    ) {
        throw new HistoryError(
            "INVALID_PASSWORD",
            "Invalid generated password."
        );
    }

    validateKey(key);

    const bytes = new TextEncoder().encode(
        password
    );

    try {

        const signature = await crypto.subtle.sign(
            "HMAC",
            key,
            bytes
        );

        return Array.from(
            new Uint8Array(signature),
            byte => byte.toString(16).padStart(2, "0")
        ).join("");

    } finally {
        bytes.fill(0);
    }

}


/* ==========================================
   Atomic Fingerprint Reservation
========================================== */

async function reserveFingerprint(
    fingerprint,
    passwordLength
) {

    const database = await openDatabase();

    return new Promise((resolve, reject) => {

        const transaction = database.transaction(
            DB_CONFIG.stores.history,
            "readwrite"
        );

        const store = transaction.objectStore(
            DB_CONFIG.stores.history
        );

        let duplicate = false;

        transaction.oncomplete = () => {
            resolve(!duplicate);
        };

        transaction.onabort = () => {
            reject(
                transaction.error ||
                new HistoryError(
                    "HISTORY_WRITE_FAILED",
                    "Unable to save password history."
                )
            );
        };

        const request = store.add({
            fingerprint,
            passwordLength,
            createdAt: new Date().toISOString(),
            version: HISTORY_CONFIG.version
        });

        request.onerror = event => {

            if (
                request.error?.name ===
                "ConstraintError"
            ) {
                event.preventDefault();
                event.stopPropagation();

                duplicate = true;
            }

        };

    });

}


/* ==========================================
   Reserve Generated Password
========================================== */

export async function registerGeneratedPassword(
    password
) {

    const key = await initializeHistory();

    const fingerprint = await createFingerprint(
        password,
        key
    );

    return reserveFingerprint(
        fingerprint,
        Array.from(password).length
    );

}


/* ==========================================
   Unique Password Generator
========================================== */

export async function generateUniquePassword(
    options = {}
) {

    const key = await initializeHistory();

    for (
        let attempt = 0;
        attempt < HISTORY_CONFIG.maximumAttempts;
        attempt++
    ) {

        if (document.hidden) {
            throw new HistoryError(
                "PAGE_HIDDEN",
                "Password generation cancelled."
            );
        }

        const result = generatePassword({
            ...options,
            returnDetails: true
        });

        const fingerprint =
            await createFingerprint(
                result.password,
                key
            );

        const accepted =
            await reserveFingerprint(
                fingerprint,
                Array.from(result.password).length
            );

        if (document.hidden) {
            throw new HistoryError(
                "PAGE_HIDDEN",
                "Password generation cancelled."
            );
        }

        if (accepted) {

            return options.returnDetails
                ? result
                : result.password;

        }

    }

    throw new HistoryError(
        "UNIQUE_GENERATION_FAILED",
        "Unable to generate a new unique password."
    );

}


/* ==========================================
   History Statistics
========================================== */

export async function getHistoryStatistics() {

    await initializeHistory();

    const total = await countRecords(
        DB_CONFIG.stores.history
    );

    return Object.freeze({
        enabled: true,
        totalGenerated: total,
        algorithm: "HMAC-SHA256",
        persistent: true,
        plaintextStored: false,
        version: HISTORY_CONFIG.version
    });

}
