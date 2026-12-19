
/* ==========================================
   Password Wall - Offline Edition
   Authentication Test Suite
========================================== */

import {
    AUTH_CONFIG,
    AuthenticationError,
    validateMasterPassword,
    validatePasswordConfirmation,
    isVaultInitialized,
    createVault,
    unlockVault
} from "../js/security/auth.js?test=true";

import {
    DB_CONFIG,
    closeDatabase,
    getRecord,
    putRecord,
    countRecords
} from "../js/storage/database.js?test=true";

import {
    encryptJSON,
    decryptJSON,
    base64ToBytes,
    bytesToBase64
} from "../js/security/crypto.js";


/* ==========================================
   Test Configuration
========================================== */

const MASTER_PASSWORD =
    "Test-Only-Master-Password-2026!";

const WRONG_PASSWORD =
    "Incorrect-Test-Password-2026!";

const RECORD_ID = "auth-test-account";

const TEST_ACCOUNT = {

    accountName: "Example Account",

    username: "test@example.com",

    password: "Fake-Password-123!",

    notes: "بيانات تجريبية فقط"

};

const METADATA_STORE =
    DB_CONFIG.stores.metadata;

const METADATA_KEY =
    AUTH_CONFIG.metadataKey;


/* ==========================================
   DOM Elements
========================================== */

const results = document.getElementById("results");

const summary = document.getElementById("summary");

const progress = document.getElementById("progress");

const duration = document.getElementById("duration");


/* ==========================================
   Test State
========================================== */

const tests = [];

let passed = 0;

let failed = 0;

let sessionKey = null;

let unlockedKey = null;

let encryptedAccount = null;

let originalMetadata = null;

let creationTime = 0;

let unlockTime = 0;


/* ==========================================
   Test Helpers
========================================== */

function assert(condition, message) {

    if (!condition) {

        throw new Error(message);

    }

}


function test(name, callback) {

    tests.push({ name, callback });

}


async function expectAuthError(
    callback,
    expectedCode
) {

    try {

        await callback();

    } catch (error) {

        assert(

            error instanceof AuthenticationError,

            "Unexpected error type."

        );

        assert(

            error.code === expectedCode,

            `Expected ${expectedCode}, got ${error.code}`

        );

        return;

    }

    throw new Error(
        "Operation should have been rejected."
    );

}


function renderResult(name, success, message) {

    const row = document.createElement("div");

    row.className =
        success ? "test pass" : "test fail";

    row.textContent =
        `${success ? "PASS" : "FAIL"} | ${name}`
        + (message ? ` | ${message}` : "");

    results.appendChild(row);

}


/* ==========================================
   Isolated Database Cleanup
========================================== */

async function resetTestDatabase() {

    if (DB_CONFIG.name !== "PasswordWallDB_Test") {

        throw new Error(
            "Unsafe database name. Test aborted."
        );

    }

    await closeDatabase();

    return new Promise((resolve, reject) => {

        const request = indexedDB.deleteDatabase(
            DB_CONFIG.name
        );

        request.onsuccess = () => resolve();

        request.onerror = () => reject(
            request.error
        );

        request.onblocked = () => reject(
            new Error(
                "Close other database test tabs."
            )
        );

    });

}


/* ==========================================
   Configuration Tests
========================================== */

test("Isolated authentication database", () => {

    assert(

        DB_CONFIG.name === "PasswordWallDB_Test",

        "Database is not isolated."

    );

});


test("Authentication configuration", () => {

    assert(

        AUTH_CONFIG.version === 1

        && AUTH_CONFIG.minimumPasswordLength === 15

        && AUTH_CONFIG.maximumPasswordLength === 1024,

        "Invalid authentication configuration."

    );

});


/* ==========================================
   Password Validation Tests
========================================== */

test("Accept valid master password", () => {

    assert(

        validateMasterPassword(MASTER_PASSWORD),

        "Valid password rejected."

    );

});


test("Reject short master password", async () => {

    await expectAuthError(

        () => validateMasterPassword("short"),

        "PASSWORD_TOO_SHORT"

    );

});


test("Reject excessively long password", async () => {

    await expectAuthError(

        () => validateMasterPassword("A".repeat(1025)),

        "PASSWORD_TOO_LONG"

    );

});


test("Reject non-string password", async () => {

    await expectAuthError(

        () => validateMasterPassword(123456789),

        "INVALID_PASSWORD"

    );

});


test("Reject blank master password", async () => {

    await expectAuthError(

        () => validateMasterPassword(" ".repeat(20)),

        "INVALID_PASSWORD"

    );

});


test("Accept minimum password length", () => {

    assert(

        validateMasterPassword("A".repeat(15)),

        "Minimum length rejected."

    );

});


test("Accept maximum password length", () => {

    assert(

        validateMasterPassword("A".repeat(1024)),

        "Maximum length rejected."

    );

});


test("Accept Arabic master password", () => {

    assert(

        validateMasterPassword(
            "كلمة مرور تجريبية طويلة وآمنة"
        ),

        "Arabic password rejected."

    );

});


/* ==========================================
   Password Confirmation Tests
========================================== */

test("Accept matching confirmation", () => {

    assert(

        validatePasswordConfirmation(

            MASTER_PASSWORD,

            MASTER_PASSWORD

        ),

        "Matching passwords rejected."

    );

});


test("Reject mismatched confirmation", async () => {

    await expectAuthError(

        () => validatePasswordConfirmation(

            MASTER_PASSWORD,

            WRONG_PASSWORD

        ),

        "PASSWORD_MISMATCH"

    );

});


/* ==========================================
   Vault Initialization Tests
========================================== */

test("New vault is not initialized", async () => {

    assert(

        await isVaultInitialized() === false,

        "Unexpected existing vault."

    );

});


test("Reject unlock before creation", async () => {

    await expectAuthError(

        () => unlockVault(MASTER_PASSWORD),

        "VAULT_NOT_INITIALIZED"

    );

});


test("Reject invalid vault creation", async () => {

    await expectAuthError(

        () => createVault("short", "short"),

        "PASSWORD_TOO_SHORT"

    );

    assert(

        await isVaultInitialized() === false,

        "Invalid creation modified database."

    );

});


test("Create secure vault", async () => {

    const start = performance.now();

    sessionKey = await createVault(

        MASTER_PASSWORD,

        MASTER_PASSWORD

    );

    creationTime = performance.now() - start;

    assert(

        sessionKey.algorithm.name === "AES-GCM"

        && sessionKey.algorithm.length === 256,

        "Invalid session key."

    );

});


test("Vault initialization status", async () => {

    assert(

        await isVaultInitialized() === true,

        "Vault was not initialized."

    );

});


test("Created session key is non-extractable", () => {

    assert(

        sessionKey?.extractable === false,

        "Session key is extractable."

    );

});


/* ==========================================
   Metadata Security Tests
========================================== */

test("Authentication metadata exists", async () => {

    originalMetadata = await getRecord(

        METADATA_STORE,

        METADATA_KEY

    );

    assert(

        originalMetadata?.value,

        "Authentication metadata missing."

    );

});


test("Validate stored metadata structure", () => {

    const metadata = originalMetadata.value;

    assert(

        metadata.version === 1

        && metadata.kdf === "PBKDF2"

        && metadata.hash === "SHA-256"

        && metadata.iterations === 600000

        && base64ToBytes(metadata.salt).length === 32

        && base64ToBytes(
            metadata.wrappedVaultKey.iv
        ).length === 12

        && base64ToBytes(
            metadata.wrappedVaultKey.wrappedKey
        ).length === 48,

        "Invalid stored metadata."

    );

});


test("Master password is not stored", () => {

    const serialized =
        JSON.stringify(originalMetadata);

    assert(

        !serialized.includes(MASTER_PASSWORD)

        && !serialized.includes(
            bytesToBase64(
                new TextEncoder().encode(MASTER_PASSWORD)
            )
        ),

        "Master password found in metadata."

    );

});


test("Only expected metadata fields are stored", () => {

    const expected = [

        "hash",

        "iterations",

        "kdf",

        "salt",

        "version",

        "wrappedVaultKey"

    ];

    assert(

        JSON.stringify(
            Object.keys(originalMetadata.value).sort()
        ) === JSON.stringify(expected),

        "Unexpected metadata fields."

    );

});


test("Reject duplicate vault creation", async () => {

    await expectAuthError(

        () => createVault(

            MASTER_PASSWORD,

            MASTER_PASSWORD

        ),

        "VAULT_ALREADY_EXISTS"

    );

});


test("Duplicate creation preserves metadata", async () => {

    const record = await getRecord(

        METADATA_STORE,

        METADATA_KEY

    );

    assert(

        JSON.stringify(record)
        === JSON.stringify(originalMetadata),

        "Existing vault metadata changed."

    );

});


/* ==========================================
   Vault Unlock Tests
========================================== */

test("Unlock with correct master password", async () => {

    const start = performance.now();

    unlockedKey = await unlockVault(
        MASTER_PASSWORD
    );

    unlockTime = performance.now() - start;

    assert(

        unlockedKey.algorithm.length === 256

        && unlockedKey.extractable === false,

        "Invalid unlocked key."

    );

});


test("Reject incorrect master password", async () => {

    await expectAuthError(

        () => unlockVault(WRONG_PASSWORD),

        "UNLOCK_FAILED"

    );

});


test("Encrypt account using created key", async () => {

    encryptedAccount = await encryptJSON(

        TEST_ACCOUNT,

        sessionKey,

        RECORD_ID

    );

    assert(

        typeof encryptedAccount.ciphertext === "string",

        "Account encryption failed."

    );

});


test("Decrypt account using unlocked key", async () => {

    const account = await decryptJSON(

        encryptedAccount,

        unlockedKey,

        RECORD_ID

    );

    assert(

        JSON.stringify(account)
        === JSON.stringify(TEST_ACCOUNT),

        "Unlocked key does not match vault key."

    );

});


/* ==========================================
   Persistence Tests
========================================== */

test("Vault survives database reconnection", async () => {

    sessionKey = null;

    unlockedKey = null;

    await closeDatabase();

    assert(

        await isVaultInitialized() === true,

        "Vault initialization was lost."

    );

});


test("Unlock after database reconnection", async () => {

    unlockedKey = await unlockVault(
        MASTER_PASSWORD
    );

    const account = await decryptJSON(

        encryptedAccount,

        unlockedKey,

        RECORD_ID

    );

    assert(

        JSON.stringify(account)
        === JSON.stringify(TEST_ACCOUNT),

        "Vault key was not recovered."

    );

});


/* ==========================================
   Metadata Tampering Tests
========================================== */

test("Reject unsupported metadata version", async () => {

    const modified = structuredClone(
        originalMetadata
    );

    modified.value.version = 999;

    try {

        await putRecord(METADATA_STORE, modified);

        await expectAuthError(

            () => unlockVault(MASTER_PASSWORD),

            "INVALID_METADATA"

        );

    } finally {

        await putRecord(
            METADATA_STORE,
            originalMetadata
        );

    }

});


test("Reject modified KDF iterations", async () => {

    const modified = structuredClone(
        originalMetadata
    );

    modified.value.iterations = 1;

    try {

        await putRecord(METADATA_STORE, modified);

        await expectAuthError(

            () => unlockVault(MASTER_PASSWORD),

            "INVALID_METADATA"

        );

    } finally {

        await putRecord(
            METADATA_STORE,
            originalMetadata
        );

    }

});


test("Reject invalid salt", async () => {

    const modified = structuredClone(
        originalMetadata
    );

    modified.value.salt = "invalid";

    try {

        await putRecord(METADATA_STORE, modified);

        await expectAuthError(

            () => unlockVault(MASTER_PASSWORD),

            "INVALID_METADATA"

        );

    } finally {

        await putRecord(
            METADATA_STORE,
            originalMetadata
        );

    }

});


test("Reject tampered wrapped vault key", async () => {

    const modified = structuredClone(
        originalMetadata
    );

    const bytes = base64ToBytes(
        modified.value.wrappedVaultKey.wrappedKey
    );

    bytes[0] ^= 1;

    modified.value.wrappedVaultKey.wrappedKey =
        bytesToBase64(bytes);

    try {

        await putRecord(METADATA_STORE, modified);

        await expectAuthError(

            () => unlockVault(MASTER_PASSWORD),

            "UNLOCK_FAILED"

        );

    } finally {

        await putRecord(
            METADATA_STORE,
            originalMetadata
        );

    }

});


test("Unlock after metadata restoration", async () => {

    unlockedKey = await unlockVault(
        MASTER_PASSWORD
    );

    const account = await decryptJSON(

        encryptedAccount,

        unlockedKey,

        RECORD_ID

    );

    assert(

        account.password === TEST_ACCOUNT.password,

        "Restored vault unlock failed."

    );

});


test("Only one authentication record exists", async () => {

    const count = await countRecords(
        METADATA_STORE
    );

    assert(

        count === 1,

        "Unexpected authentication records."

    );

});


/* ==========================================
   Test Runner
========================================== */

async function runTests() {

    const start = performance.now();

    progress.max = tests.length;

    try {

        await resetTestDatabase();

        for (const item of tests) {

            try {

                await item.callback();

                passed++;

                renderResult(item.name, true);

            } catch (error) {

                failed++;

                renderResult(

                    item.name,

                    false,

                    error.message

                );

            }

            progress.value = passed + failed;

            summary.textContent =
                `${passed}/${tests.length} passed`
                + ` | ${failed} failed`;

        }

    } catch (error) {

        summary.textContent = "Test setup failed";

        renderResult(

            "Authentication test setup",

            false,

            error.message

        );

    } finally {

        sessionKey = null;

        unlockedKey = null;

        encryptedAccount = null;

        originalMetadata = null;

        try {

            await resetTestDatabase();

        } catch (error) {

            renderResult(

                "Test database cleanup",

                false,

                error.message

            );

            summary.textContent += " | Cleanup failed";

        }

        duration.textContent =

            `Total duration: ${
                (performance.now() - start).toFixed(2)
            } ms`

            + ` | Create: ${creationTime.toFixed(2)} ms`

            + ` | Unlock: ${unlockTime.toFixed(2)} ms`;

    }

}


void runTests();
