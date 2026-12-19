
/* ==========================================
   Password Wall - Offline Edition
   Encrypted Vault Test Suite
========================================== */

import {
    VAULT_CONFIG,
    VaultError,
    validateAccount,
    createAccount,
    getAccount,
    getAllAccounts,
    updateAccount,
    deleteAccount,
    searchAccounts,
    countAccounts
} from "../js/storage/vault.js?test=true";

import {
    DB_CONFIG,
    openDatabase,
    closeDatabase,
    getRecord,
    putRecord,
    deleteRecord,
    getAllRecords
} from "../js/storage/database.js?test=true";

import {
    startSession,
    lockSession,
    isSessionUnlocked,
    initializeSessionManagement,
    destroySessionManagement
} from "../js/security/session.js";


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

let testKey = null;
let firstAccount = null;
let secondAccount = null;
let originalRecord = null;

const ownedIds = new Set();

const STORE = DB_CONFIG.stores.vault;


/* ==========================================
   Fictional Test Data
========================================== */

const sampleAccount = Object.freeze({
    accountName: "Vault Test Instagram",
    username: "vault-test@example.invalid",
    password: "Fake-Test-Password!2026",
    website: "https://example.invalid",
    category: "Social Media",
    notes: "Fictional account for testing only."
});

const arabicAccount = Object.freeze({
    accountName: "حساب تجريبي",
    username: "arabic@example.invalid",
    password: "كلمة-مرور-تجريبية!123",
    website: "",
    category: "شخصي",
    notes: "ملاحظات تجريبية باللغة العربية"
});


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

async function expectRejected(callback, code) {

    try {

        await callback();

    } catch (error) {

        if (code !== undefined) {

            assert(
                error.code === code,
                `Expected ${code}, got ${error.code}`
            );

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

async function createTestAccount(data) {

    const account = await createAccount(data);

    ownedIds.add(account.id);

    return account;

}

async function generateTestKey() {

    return crypto.subtle.generateKey(
        {
            name: "AES-GCM",
            length: 256
        },
        false,
        ["encrypt", "decrypt"]
    );

}


/* ==========================================
   Configuration Tests
========================================== */

test("Isolated vault test database", () => {

    assert(
        DB_CONFIG.name === "PasswordWallDB_Test",
        "Unsafe database configuration."
    );

});

test("Vault configuration", () => {

    assert(
        VAULT_CONFIG.version === 1
        && VAULT_CONFIG.maximumPasswordLength === 1024,
        "Invalid vault configuration."
    );

});

test("Vault configuration is immutable", () => {

    assert(
        Object.isFrozen(VAULT_CONFIG),
        "Vault configuration is mutable."
    );

});


/* ==========================================
   Validation Tests
========================================== */

test("Accept valid account", () => {

    const account = validateAccount(sampleAccount);

    assert(
        account.accountName === sampleAccount.accountName
        && account.password === sampleAccount.password,
        "Valid account rejected."
    );

});

test("Reject null account", async () => {

    await expectRejected(
        () => validateAccount(null),
        "INVALID_ACCOUNT"
    );

});

test("Reject array account", async () => {

    await expectRejected(
        () => validateAccount([]),
        "INVALID_ACCOUNT"
    );

});

test("Reject empty account name", async () => {

    await expectRejected(
        () => validateAccount({
            ...sampleAccount,
            accountName: ""
        }),
        "REQUIRED_FIELD"
    );

});

test("Reject blank account name", async () => {

    await expectRejected(
        () => validateAccount({
            ...sampleAccount,
            accountName: "   "
        }),
        "REQUIRED_FIELD"
    );

});

test("Reject empty password", async () => {

    await expectRejected(
        () => validateAccount({
            ...sampleAccount,
            password: ""
        }),
        "REQUIRED_FIELD"
    );

});

test("Reject non-string password", async () => {

    await expectRejected(
        () => validateAccount({
            ...sampleAccount,
            password: 123456
        }),
        "INVALID_FIELD"
    );

});

test("Reject excessive account name", async () => {

    await expectRejected(
        () => validateAccount({
            ...sampleAccount,
            accountName: "A".repeat(121)
        }),
        "FIELD_TOO_LONG"
    );

});

test("Reject excessive password length", async () => {

    await expectRejected(
        () => validateAccount({
            ...sampleAccount,
            password: "A".repeat(1025)
        }),
        "FIELD_TOO_LONG"
    );

});

test("Reject excessive notes length", async () => {

    await expectRejected(
        () => validateAccount({
            ...sampleAccount,
            notes: "A".repeat(5001)
        }),
        "FIELD_TOO_LONG"
    );

});

test("Accept optional empty fields", () => {

    const account = validateAccount({
        accountName: "Test",
        password: "Example!"
    });

    assert(
        account.username === ""
        && account.website === ""
        && account.category === ""
        && account.notes === "",
        "Optional fields failed."
    );

});

test("Preserve password whitespace", () => {

    const account = validateAccount({
        ...sampleAccount,
        password: "  Test Password  "
    });

    assert(
        account.password === "  Test Password  ",
        "Password was modified."
    );

});

test("Trim account name", () => {

    const account = validateAccount({
        ...sampleAccount,
        accountName: "  Example  "
    });

    assert(
        account.accountName === "Example",
        "Account name was not normalized."
    );

});

test("Accept existing short password", () => {

    const account = validateAccount({
        ...sampleAccount,
        password: "abc"
    });

    assert(
        account.password === "abc",
        "Existing short password rejected."
    );

});

test("Accept Arabic account information", () => {

    const account = validateAccount(arabicAccount);

    assert(
        account.accountName === arabicAccount.accountName
        && account.notes === arabicAccount.notes,
        "Arabic validation failed."
    );

});


/* ==========================================
   Locked Vault Tests
========================================== */

test("Vault starts locked", () => {

    assert(
        !isSessionUnlocked(),
        "Vault should start locked."
    );

});

test("Reject creation while locked", async () => {

    await expectRejected(
        () => createAccount(sampleAccount),
        "SESSION_LOCKED"
    );

});

test("Reject account list while locked", async () => {

    await expectRejected(
        () => getAllAccounts(),
        "SESSION_LOCKED"
    );

});

test("Reject search while locked", async () => {

    await expectRejected(
        () => searchAccounts("test"),
        "SESSION_LOCKED"
    );

});

test("Reject count while locked", async () => {

    await expectRejected(
        () => countAccounts(),
        "SESSION_LOCKED"
    );

});


/* ==========================================
   Session and Database Setup
========================================== */

test("Start isolated vault session", async () => {

    initializeSessionManagement();

    testKey = await generateTestKey();

    startSession(testKey);

    assert(
        isSessionUnlocked(),
        "Session did not unlock."
    );

});

test("Open isolated vault database", async () => {

    const db = await openDatabase();

    assert(
        db.name === "PasswordWallDB_Test",
        "Incorrect database opened."
    );

});

test("Test vault is empty", async () => {

    assert(
        await countAccounts() === 0,
        "Test vault contains existing records."
    );

});


/* ==========================================
   Account Creation Tests
========================================== */

test("Create encrypted account", async () => {

    firstAccount = await createTestAccount(sampleAccount);

    assert(
        firstAccount.accountName === sampleAccount.accountName
        && typeof firstAccount.id === "string",
        "Account creation failed."
    );

});

test("Account ID is a random UUID", () => {

    assert(
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
            .test(firstAccount.id),
        "Invalid account UUID."
    );

});

test("Account timestamps are valid", () => {

    assert(
        Number.isFinite(Date.parse(firstAccount.createdAt))
        && firstAccount.createdAt === firstAccount.updatedAt,
        "Invalid account timestamps."
    );

});

test("Encrypted account exists in database", async () => {

    originalRecord = await getRecord(
        STORE,
        firstAccount.id
    );

    assert(
        originalRecord.id === firstAccount.id
        && originalRecord.version === VAULT_CONFIG.version
        && originalRecord.encrypted,
        "Encrypted record missing."
    );

});

test("Stored record has no plaintext fields", () => {

    const serialized = JSON.stringify(originalRecord);

    for (const value of Object.values(sampleAccount)) {

        assert(
            !serialized.includes(value),
            "Plaintext account information detected."
        );

    }

});

test("Only expected record fields are stored", () => {

    const fields = Object.keys(originalRecord).sort();

    assert(
        JSON.stringify(fields)
        === JSON.stringify(["encrypted", "id", "version"]),
        "Unexpected plaintext metadata."
    );

});

test("Retrieve and decrypt account", async () => {

    const account = await getAccount(firstAccount.id);

    for (const field of Object.keys(sampleAccount)) {

        assert(
            account[field] === sampleAccount[field],
            `Account field mismatch: ${field}`
        );

    }

});

test("Create and retrieve Arabic account", async () => {

    secondAccount = await createTestAccount(arabicAccount);

    const account = await getAccount(secondAccount.id);

    assert(
        account.accountName === arabicAccount.accountName
        && account.password === arabicAccount.password
        && account.notes === arabicAccount.notes,
        "Arabic encryption round trip failed."
    );

});

test("Account identifiers are unique", () => {

    assert(
        firstAccount.id !== secondAccount.id,
        "Duplicate account identifier."
    );

});

test("Count saved accounts", async () => {

    assert(
        await countAccounts() === 2,
        "Incorrect account count."
    );

});

test("Retrieve all accounts", async () => {

    const accounts = await getAllAccounts();

    assert(
        accounts.length === 2
        && accounts.some(a => a.id === firstAccount.id)
        && accounts.some(a => a.id === secondAccount.id),
        "Account list is incomplete."
    );

});

test("Reject invalid account ID", async () => {

    await expectRejected(
        () => getAccount("invalid-id"),
        "INVALID_ACCOUNT_ID"
    );

});

test("Reject missing account", async () => {

    await expectRejected(
        () => getAccount(crypto.randomUUID()),
        "ACCOUNT_NOT_FOUND"
    );

});


/* ==========================================
   Search Tests
========================================== */

test("Search by account name", async () => {

    const accounts = await searchAccounts("Instagram");

    assert(
        accounts.length === 1
        && accounts[0].id === firstAccount.id,
        "Account name search failed."
    );

});

test("Case-insensitive search", async () => {

    const accounts = await searchAccounts("INSTAGRAM");

    assert(
        accounts.length === 1,
        "Case-insensitive search failed."
    );

});

test("Search by username", async () => {

    const accounts = await searchAccounts("vault-test@");

    assert(
        accounts.length === 1,
        "Username search failed."
    );

});

test("Search by website", async () => {

    const accounts = await searchAccounts(
        "https://example.invalid"
    );

    assert(
        accounts.length === 1,
        "Website search failed."
    );

});

test("Search by category", async () => {

    const accounts = await searchAccounts("Social Media");

    assert(
        accounts.length === 1,
        "Category search failed."
    );

});

test("Search Arabic notes", async () => {

    const accounts = await searchAccounts("ملاحظات");

    assert(
        accounts.length === 1
        && accounts[0].id === secondAccount.id,
        "Arabic notes search failed."
    );

});

test("Passwords are excluded from search", async () => {

    const accounts = await searchAccounts(
        sampleAccount.password
    );

    assert(
        accounts.length === 0,
        "Password search should be disabled."
    );

});

test("Empty search returns all accounts", async () => {

    assert(
        (await searchAccounts("")).length === 2,
        "Empty search failed."
    );

});

test("Unmatched search returns empty list", async () => {

    assert(
        (await searchAccounts("nonexistent-query")).length === 0,
        "Unexpected search result."
    );

});

test("Reject excessive search length", async () => {

    await expectRejected(
        () => searchAccounts("A".repeat(321)),
        "FIELD_TOO_LONG"
    );

});


/* ==========================================
   Account Update Tests
========================================== */

test("Update encrypted account notes", async () => {

    const account = await updateAccount(
        firstAccount.id,
        {
            notes: "Updated fictional notes"
        }
    );

    assert(
        account.notes === "Updated fictional notes"
        && account.id === firstAccount.id,
        "Account update failed."
    );

});

test("Update preserves existing fields", async () => {

    const account = await getAccount(firstAccount.id);

    assert(
        account.password === sampleAccount.password
        && account.username === sampleAccount.username
        && account.createdAt === firstAccount.createdAt,
        "Existing account fields were lost."
    );

});

test("Update changes encrypted record", async () => {

    const record = await getRecord(
        STORE,
        firstAccount.id
    );

    assert(
        JSON.stringify(record.encrypted)
        !== JSON.stringify(originalRecord.encrypted),
        "Encrypted record did not change."
    );

});

test("Reject empty update", async () => {

    await expectRejected(
        () => updateAccount(firstAccount.id, {}),
        "INVALID_UPDATE"
    );

});

test("Reject account ID modification", async () => {

    await expectRejected(
        () => updateAccount(firstAccount.id, {
            id: crypto.randomUUID()
        }),
        "INVALID_UPDATE"
    );

});

test("Reject invalid password update", async () => {

    await expectRejected(
        () => updateAccount(firstAccount.id, {
            password: ""
        }),
        "REQUIRED_FIELD"
    );

});

test("Failed update preserves saved account", async () => {

    const account = await getAccount(firstAccount.id);

    assert(
        account.password === sampleAccount.password
        && account.notes === "Updated fictional notes",
        "Failed update damaged the account."
    );

});

test("Concurrent updates preserve valid record", async () => {

    const outcomes = await Promise.allSettled([

        updateAccount(firstAccount.id, {
            notes: "Concurrent update A"
        }),

        updateAccount(firstAccount.id, {
            notes: "Concurrent update B"
        })

    ]);

    const successful = outcomes.filter(
        item => item.status === "fulfilled"
    );

    const rejected = outcomes.filter(
        item => item.status === "rejected"
    );

    assert(
        successful.length >= 1,
        "Both updates failed."
    );

    for (const item of rejected) {

        assert(
            item.reason.code === "ACCOUNT_CHANGED",
            "Unexpected concurrent update error."
        );

    }

    const account = await getAccount(firstAccount.id);

    assert(
        ["Concurrent update A", "Concurrent update B"]
            .includes(account.notes),
        "Concurrent update damaged record."
    );

});


/* ==========================================
   Tampering Tests
========================================== */

test("Reject unsupported record version", async () => {

    const record = await getRecord(
        STORE,
        firstAccount.id
    );

    try {

        await putRecord(STORE, {
            ...record,
            version: 999
        });

        await expectRejected(
            () => getAccount(firstAccount.id),
            "INVALID_RECORD"
        );

    } finally {

        await putRecord(STORE, record);

    }

});

test("Reject encrypted record under different ID", async () => {

    const record = await getRecord(
        STORE,
        firstAccount.id
    );

    const fakeId = crypto.randomUUID();

    ownedIds.add(fakeId);

    try {

        await putRecord(STORE, {
            ...record,
            id: fakeId
        });

        await expectRejected(
            () => getAccount(fakeId)
        );

    } finally {

        await deleteRecord(STORE, fakeId);

        ownedIds.delete(fakeId);

    }

});

test("Reject corrupted encrypted payload", async () => {

    const record = await getRecord(
        STORE,
        firstAccount.id
    );

    try {

        await putRecord(STORE, {
            ...record,
            encrypted: {}
        });

        await expectRejected(
            () => getAccount(firstAccount.id)
        );

    } finally {

        await putRecord(STORE, record);

    }

});

test("Restored encrypted record remains readable", async () => {

    const account = await getAccount(firstAccount.id);

    assert(
        account.password === sampleAccount.password,
        "Record restoration failed."
    );

});


/* ==========================================
   Persistence Tests
========================================== */

test("Close and reopen vault database", async () => {

    await closeDatabase();

    await openDatabase();

    assert(
        await countAccounts() === 2,
        "Account count changed after reconnection."
    );

});

test("Encrypted account survives reconnection", async () => {

    const account = await getAccount(firstAccount.id);

    assert(
        account.password === sampleAccount.password,
        "Stored account was lost."
    );

});


/* ==========================================
   Session Security Tests
========================================== */

test("Lock vault session", () => {

    lockSession("vault-test");

    assert(
        !isSessionUnlocked(),
        "Vault session remained unlocked."
    );

});

test("Reject account retrieval after lock", async () => {

    await expectRejected(
        () => getAccount(firstAccount.id),
        "SESSION_LOCKED"
    );

});

test("Reject update after lock", async () => {

    await expectRejected(
        () => updateAccount(firstAccount.id, {
            notes: "Unauthorized update"
        }),
        "SESSION_LOCKED"
    );

});

test("Reject deletion after lock", async () => {

    await expectRejected(
        () => deleteAccount(firstAccount.id),
        "SESSION_LOCKED"
    );

});

test("Reject wrong encryption key", async () => {

    const wrongKey = await generateTestKey();

    startSession(wrongKey);

    try {

        await expectRejected(
            () => getAccount(firstAccount.id)
        );

    } finally {

        lockSession("wrong-key-test");

    }

});

test("Reopen vault with correct key", async () => {

    startSession(testKey);

    const account = await getAccount(firstAccount.id);

    assert(
        account.password === sampleAccount.password,
        "Correct key could not reopen account."
    );

});


/* ==========================================
   Corrected Session Revision Test
========================================== */

test("Reject pending read after session lock", async () => {

    const pendingRead = getAccount(firstAccount.id);

    lockSession("pending-read-test");

    try {

        await expectRejected(
            () => pendingRead,
            "SESSION_CHANGED"
        );

    } finally {

        if (!isSessionUnlocked()) {

            startSession(testKey);

        }

    }

});


/* ==========================================
   Deletion Tests
========================================== */

test("Delete encrypted account", async () => {

    const deleted = await deleteAccount(firstAccount.id);

    assert(
        deleted === true,
        "Account deletion failed."
    );

    ownedIds.delete(firstAccount.id);

});

test("Deleted account cannot be retrieved", async () => {

    await expectRejected(
        () => getAccount(firstAccount.id),
        "ACCOUNT_NOT_FOUND"
    );

});

test("Deleted account removed from database", async () => {

    assert(
        await getRecord(STORE, firstAccount.id) === undefined,
        "Deleted record remains in database."
    );

});

test("Remaining account is unaffected", async () => {

    const account = await getAccount(secondAccount.id);

    assert(
        account.password === arabicAccount.password,
        "Deletion affected another account."
    );

});

test("Delete remaining account", async () => {

    await deleteAccount(secondAccount.id);

    ownedIds.delete(secondAccount.id);

    assert(
        await countAccounts() === 0,
        "Vault is not empty."
    );

});

test("Database vault store is empty", async () => {

    const records = await getAllRecords(STORE);

    assert(
        records.length === 0,
        "Unexpected records remain."
    );

});

test("Final vault session is locked", () => {

    lockSession("test-completed");

    assert(
        !isSessionUnlocked(),
        "Final session remained unlocked."
    );

});


/* ==========================================
   Safe Test Runner
========================================== */

async function runTests() {

    const start = performance.now();

    progress.max = tests.length;

    if (DB_CONFIG.name !== "PasswordWallDB_Test") {

        summary.textContent =
            "ABORTED: Unsafe database configuration.";

        return;

    }

    try {

        const existing = await getAllRecords(STORE);

        if (existing.length !== 0) {

            summary.textContent =
                "ABORTED: Test vault is not empty.";

            return;

        }

        for (const item of tests) {

            summary.textContent =
                `${passed}/${tests.length} passed`
                + ` | ${failed} failed`
                + ` | Running: ${item.name}`;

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

        summary.textContent =
            `Test runner error: ${error.message}`;

    } finally {

        destroySessionManagement();

        try {

            for (const id of ownedIds) {

                await deleteRecord(STORE, id);

            }

        } catch {

            renderResult(
                "Test record cleanup",
                false,
                "Cleanup could not be completed."
            );

        } finally {

            await closeDatabase();

            testKey = null;
            firstAccount = null;
            secondAccount = null;
            originalRecord = null;

            ownedIds.clear();

        }

        duration.textContent =
            `Total duration: ${
                (performance.now() - start).toFixed(2)
            } ms`;

    }

}


/* ==========================================
   Start Tests
========================================== */

void runTests();
