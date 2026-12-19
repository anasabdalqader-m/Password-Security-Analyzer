
/* ==========================================
   Password Wall - Offline Edition
   IndexedDB Test Suite
========================================== */

import {
    DB_CONFIG,
    isDatabaseSupported,
    openDatabase,
    closeDatabase,
    addRecord,
    putRecord,
    getRecord,
    getAllRecords,
    deleteRecord,
    countRecords,
    getDatabaseInfo
} from "../js/storage/database.js?test=true";

import {
    generateVaultKey,
    encryptJSON,
    decryptJSON
} from "../js/security/crypto.js";


/* ==========================================
   Test Configuration
========================================== */

const STORES = DB_CONFIG.stores;

const TEST_ID = "test-account-001";

const TEST_ACCOUNT = {

    accountName: "Example Account",

    username: "test@example.com",

    password: "Fake-Password-2026!",

    website: "https://example.com",

    category: "Testing",

    notes: "بيانات تجريبية فقط"

};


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

let vaultKey;

let encryptedRecord;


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


async function expectRejection(
    callback,
    expectedName
) {

    try {

        await callback();

    } catch (error) {

        if (
            expectedName
            && error.name !== expectedName
        ) {

            throw error;

        }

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
   Reset Isolated Test Database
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
   Environment Tests
========================================== */

test("IndexedDB environment", () => {

    assert(
        isDatabaseSupported(),
        "IndexedDB unavailable."
    );

});


test("Isolated test database", () => {

    assert(
        DB_CONFIG.name === "PasswordWallDB_Test",
        "Test database is not isolated."
    );

});


/* ==========================================
   Database Initialization
========================================== */

test("Open database connection", async () => {

    const db = await openDatabase();

    assert(
        db instanceof IDBDatabase,
        "Invalid database connection."
    );

});


test("Database name validation", async () => {

    const info = await getDatabaseInfo();

    assert(
        info.name === "PasswordWallDB_Test",
        "Unexpected database name."
    );

});


test("Database schema version", async () => {

    const info = await getDatabaseInfo();

    assert(
        info.version === 1,
        "Invalid schema version."
    );

});


test("All four object stores exist", async () => {

    const info = await getDatabaseInfo();

    const expected = Object.values(STORES);

    assert(
        info.stores.length === expected.length
        && expected.every(
            name => info.stores.includes(name)
        ),
        "Missing database stores."
    );

});


test("Concurrent database connections", async () => {

    await closeDatabase();

    const connections = await Promise.all([
        openDatabase(),
        openDatabase(),
        openDatabase()
    ]);

    assert(
        connections.every(
            db => db === connections[0]
        ),
        "Multiple connections created."
    );

});


test("New vault is empty", async () => {

    const count = await countRecords(STORES.vault);

    assert(
        count === 0,
        "Vault should be empty."
    );

});


/* ==========================================
   Metadata Tests
========================================== */

test("Add metadata record", async () => {

    await addRecord(STORES.metadata, {

        key: "testVersion",

        value: 1

    });

    const record = await getRecord(
        STORES.metadata,
        "testVersion"
    );

    assert(
        record?.value === 1,
        "Metadata was not saved."
    );

});


test("Reject duplicate metadata key", async () => {

    await expectRejection(

        () => addRecord(STORES.metadata, {

            key: "testVersion",

            value: 2

        }),

        "ConstraintError"

    );

});


test("Update metadata record", async () => {

    await putRecord(STORES.metadata, {

        key: "testVersion",

        value: 2

    });

    const record = await getRecord(
        STORES.metadata,
        "testVersion"
    );

    assert(
        record?.value === 2,
        "Metadata update failed."
    );

});


test("Missing record returns undefined", async () => {

    const record = await getRecord(
        STORES.metadata,
        "missing-key"
    );

    assert(
        record === undefined,
        "Unexpected record returned."
    );

});


/* ==========================================
   Settings Tests
========================================== */

test("Save application setting", async () => {

    await putRecord(STORES.settings, {

        key: "autoLockMinutes",

        value: 5

    });

    const setting = await getRecord(
        STORES.settings,
        "autoLockMinutes"
    );

    assert(
        setting?.value === 5,
        "Setting was not saved."
    );

});


test("Update application setting", async () => {

    await putRecord(STORES.settings, {

        key: "autoLockMinutes",

        value: 10

    });

    const setting = await getRecord(
        STORES.settings,
        "autoLockMinutes"
    );

    assert(
        setting?.value === 10,
        "Setting update failed."
    );

});


/* ==========================================
   Encrypted Vault Tests
========================================== */

test("Encrypt test account", async () => {

    vaultKey = await generateVaultKey();

    const envelope = await encryptJSON(
        TEST_ACCOUNT,
        vaultKey,
        TEST_ID
    );

    encryptedRecord = {

        id: TEST_ID,

        ...envelope

    };

    assert(
        typeof encryptedRecord.ciphertext === "string",
        "Account encryption failed."
    );

});


test("Save encrypted account", async () => {

    assert(
        encryptedRecord,
        "Missing encrypted record."
    );

    await addRecord(
        STORES.vault,
        encryptedRecord
    );

    const record = await getRecord(
        STORES.vault,
        TEST_ID
    );

    assert(
        record?.ciphertext ===
            encryptedRecord.ciphertext,
        "Encrypted account was not saved."
    );

});


test("Stored account has no plaintext fields", async () => {

    const record = await getRecord(
        STORES.vault,
        TEST_ID
    );

    assert(
        record,
        "Missing stored account."
    );

    const expectedFields = [
        "ciphertext",
        "id",
        "iv",
        "version"
    ];

    assert(
        JSON.stringify(
            Object.keys(record).sort()
        ) === JSON.stringify(expectedFields),
        "Unexpected plaintext fields."
    );

    const serialized = JSON.stringify(record);

    for (const value of Object.values(TEST_ACCOUNT)) {

        assert(
            !serialized.includes(value),
            "Plaintext value found in stored record."
        );

    }

});


test("Decrypt account from database", async () => {

    const record = await getRecord(
        STORES.vault,
        TEST_ID
    );

    const account = await decryptJSON(
        record,
        vaultKey,
        TEST_ID
    );

    assert(
        JSON.stringify(account)
        === JSON.stringify(TEST_ACCOUNT),
        "Stored account decryption failed."
    );

});


test("Reject duplicate vault record", async () => {

    await expectRejection(

        () => addRecord(
            STORES.vault,
            encryptedRecord
        ),

        "ConstraintError"

    );

});


test("Update encrypted account", async () => {

    const updatedAccount = {

        ...TEST_ACCOUNT,

        notes: "Updated encrypted notes"

    };

    const envelope = await encryptJSON(
        updatedAccount,
        vaultKey,
        TEST_ID
    );

    await putRecord(STORES.vault, {

        id: TEST_ID,

        ...envelope

    });

    const record = await getRecord(
        STORES.vault,
        TEST_ID
    );

    const account = await decryptJSON(
        record,
        vaultKey,
        TEST_ID
    );

    assert(
        account.notes === updatedAccount.notes,
        "Encrypted account update failed."
    );

    assert(
        record.iv !== encryptedRecord.iv,
        "Encryption IV was reused."
    );

});


test("Get all vault records", async () => {

    const records = await getAllRecords(
        STORES.vault
    );

    assert(
        Array.isArray(records)
        && records.length === 1
        && records[0].id === TEST_ID,
        "Unexpected vault records."
    );

});


test("Count vault records", async () => {

    const count = await countRecords(
        STORES.vault
    );

    assert(
        count === 1,
        "Incorrect vault record count."
    );

});


/* ==========================================
   Persistence Tests
========================================== */

test("Close and reopen database", async () => {

    await closeDatabase();

    const db = await openDatabase();

    assert(
        db instanceof IDBDatabase,
        "Database reopening failed."
    );

});


test("Encrypted record survives reconnection", async () => {

    const record = await getRecord(
        STORES.vault,
        TEST_ID
    );

    assert(
        record?.id === TEST_ID,
        "Stored record was lost."
    );

    const account = await decryptJSON(
        record,
        vaultKey,
        TEST_ID
    );

    assert(
        account.password === TEST_ACCOUNT.password
        && account.notes === "Updated encrypted notes",
        "Persisted account mismatch."
    );

});


/* ==========================================
   History Store Tests
========================================== */

test("Save test fingerprint", async () => {

    await addRecord(STORES.history, {

        fingerprint: "synthetic-test-fingerprint"

    });

    const count = await countRecords(
        STORES.history
    );

    assert(
        count === 1,
        "Fingerprint storage failed."
    );

});


test("Reject duplicate fingerprint", async () => {

    await expectRejection(

        () => addRecord(STORES.history, {

            fingerprint: "synthetic-test-fingerprint"

        }),

        "ConstraintError"

    );

});


/* ==========================================
   Validation Tests
========================================== */

test("Reject invalid object store", async () => {

    await expectRejection(

        () => getAllRecords("invalid-store")

    );

});


test("Reject record without primary key", async () => {

    await expectRejection(

        () => addRecord(STORES.vault, {

            version: 1

        }),

        "DataError"

    );

});


test("Failed writes preserve existing records", async () => {

    const count = await countRecords(
        STORES.vault
    );

    assert(
        count === 1,
        "Existing records were affected."
    );

});


/* ==========================================
   Deletion Tests
========================================== */

test("Delete encrypted account", async () => {

    await deleteRecord(
        STORES.vault,
        TEST_ID
    );

    const record = await getRecord(
        STORES.vault,
        TEST_ID
    );

    assert(
        record === undefined,
        "Record deletion failed."
    );

});


test("Vault empty after deletion", async () => {

    const count = await countRecords(
        STORES.vault
    );

    assert(
        count === 0,
        "Vault is not empty."
    );

});


test("Delete missing record safely", async () => {

    await deleteRecord(
        STORES.vault,
        "missing-record"
    );

    const count = await countRecords(
        STORES.vault
    );

    assert(
        count === 0,
        "Unexpected database state."
    );

});


test("Object stores remain independent", async () => {

    const metadata = await countRecords(
        STORES.metadata
    );

    const settings = await countRecords(
        STORES.settings
    );

    const history = await countRecords(
        STORES.history
    );

    assert(
        metadata === 1
        && settings === 1
        && history === 1,
        "Other stores were affected."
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

                renderResult(
                    item.name,
                    true
                );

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
            "Database initialization",
            false,
            error.message
        );

    } finally {

        vaultKey = null;

        try {

            await resetTestDatabase();

        } catch (error) {

            renderResult(
                "Test database cleanup",
                false,
                error.message
            );

            summary.textContent +=
                " | Cleanup failed";

        }

        duration.textContent =
            `Total duration: ${
                (performance.now() - start).toFixed(2)
            } ms`;

    }

}


void runTests();
