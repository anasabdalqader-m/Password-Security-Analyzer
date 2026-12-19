
/* ==========================================
   Password Wall - Offline Edition
   Integration Test Engine
   Stage 1.0.0
========================================== */

"use strict";

import {
    MANUAL_TESTS,
    initializeManualTesting,
    setManualTestingEnabled,
    resetManualResults,
    getManualResults,
    getManualStatistics,
    getManualReport
} from "./integration-manual.js";


const CONFIG = Object.freeze({
    origin: "http://127.0.0.1:8005",
    database: "PasswordWallDB",
    lockName: "password-wall-integration-v1",
    cacheVersion: "1.0.1",
    cacheFiles: 23,
    plannedTests: 80
});

const MASTER = "Integration-Test-Master-2026!";

const $ = id => document.getElementById(id);

const tests = [];
const results = [];
const ownedIds = new Set();

let running = false;

let automatedReady = false;
let manualCleanupPassed = false;
let manualCleanupBusy = false;
let manualStarted = false;
let testApplication = null;

let cleanupPassed = false;
let cachePassed = false;
let isolationPassed = false;
let ownsMetadata = false;

let analyzer;
let generator;
let auth;
let cryptoEngine;
let session;
let database;
let vault;
let pwa;

let generated = null;
let account = null;
let sessionKey = null;


/* ==========================================
   Assertions
========================================== */

function assert(condition, message = "Assertion failed.") {

    if (!condition) {
        throw new Error(message);
    }

}

function equal(actual, expected) {

    assert(
        Object.is(actual, expected),
        "Unexpected result."
    );

}

async function rejects(callback, code = null) {

    let error = null;

    try {
        await callback();
    } catch (caught) {
        error = caught;
    }

    assert(error !== null, "Expected rejection.");

    if (code !== null) {
        equal(error.code, code);
    }

}

function test(category, name, callback) {

    tests.push({
        category,
        name,
        callback
    });

}


/* ==========================================
   Environment
========================================== */

function verifyEnvironment() {

    return (
        location.origin === CONFIG.origin
        && window.isSecureContext === true
        && Boolean(window.crypto?.subtle)
        && Boolean(window.indexedDB)
        && "serviceWorker" in navigator
        && "caches" in window
        && Boolean(navigator.locks)
    );

}

function setStatus(id, message, status = "pending") {

    const element = $(id);

    element.textContent = message;

    element.classList.remove(
        "status-pass",
        "status-fail",
        "status-pending",
        "status-running"
    );

    element.classList.add(`status-${status}`);

}


/* ==========================================
   Module Loading
========================================== */

async function loadModules() {

    assert(
        verifyEnvironment(),
        "Unsafe test environment."
    );

    analyzer = await import("../js/core/analyzer.js");

    generator = await import("../js/core/generator.js");

    cryptoEngine = await import("../js/security/crypto.js");

    auth = await import("../js/security/auth.js");

    session = await import("../js/security/session.js");

    database = await import("../js/storage/database.js");

    vault = await import("../js/storage/vault.js");

    pwa = await import("../js/pwa/registration.js");

    equal(
        database.DB_CONFIG.name,
        CONFIG.database
    );

}


/* ==========================================
   Database Safety
========================================== */

async function verifyEmptyDatabase() {

    assert(verifyEnvironment());

    for (const store of Object.values(
        database.DB_CONFIG.stores
    )) {

        equal(
            await database.countRecords(store),
            0
        );

    }

    isolationPassed = true;

    setStatus(
        "databaseIsolation",
        "Isolated origin - empty database",
        "pass"
    );

}

async function cleanup() {

    assert(verifyEnvironment());

    session.lockSession("integration-cleanup");

    session.destroySessionManagement();

    const stores = database.DB_CONFIG.stores;

    for (const id of ownedIds) {

        await database.deleteRecord(
            stores.vault,
            id
        );

    }

    if (ownsMetadata) {

        await database.deleteRecord(
            stores.metadata,
            auth.AUTH_CONFIG.metadataKey
        );

    }

    for (const store of Object.values(stores)) {

        equal(
            await database.countRecords(store),
            0
        );

    }

    ownedIds.clear();

    ownsMetadata = false;

    generated = null;
    account = null;
    sessionKey = null;

    cleanupPassed = true;

}


/* ==========================================
   Environment Tests
========================================== */

function registerEnvironmentTests() {

    test("environment", "Isolated origin", () => {

        equal(location.origin, CONFIG.origin);

    });

    test("environment", "Secure browser context", () => {

        assert(window.isSecureContext);

    });

    test("environment", "Web Crypto available", () => {

        assert(cryptoEngine.isCryptoSupported());

    });

    test("environment", "IndexedDB available", () => {

        assert(window.indexedDB);

    });

    test("environment", "Web Locks available", () => {

        assert(navigator.locks);

    });

    test("environment", "Database isolation verified", () => {

        assert(isolationPassed);

    });

}


/* ==========================================
   Analyzer Tests
========================================== */

function registerAnalyzerTests() {

    const analyze = analyzer.analyzePassword;

    test("password", "Analyzer: empty input", () => {

        equal(analyze("").length, 0);

    });

    test("password", "Analyzer: reject non-string", async () => {

        await rejects(() => analyze(123));

    });

    test("password", "Analyzer: minimum length", () => {

        equal(
            analyze("Ab1!").checks.length,
            false
        );

    });

    test("password", "Analyzer: uppercase detection", () => {

        equal(
            analyze("Abcd!789").checks.uppercase,
            true
        );

    });

    test("password", "Analyzer: lowercase detection", () => {

        equal(
            analyze("Abcd!789").checks.lowercase,
            true
        );

    });

    test("password", "Analyzer: digit detection", () => {

        equal(
            analyze("Abcd!789").checks.digit,
            true
        );

    });

    test("password", "Analyzer: symbol detection", () => {

        equal(
            analyze("Abcd!789").checks.special,
            true
        );

    });

    test("password", "Analyzer: common password", () => {

        equal(
            analyze("password").checks.not_common,
            false
        );

    });

    test("password", "Analyzer: Unicode length", () => {

        equal(
            analyze("A🔒ب").length,
            3
        );

    });

    test("password", "Analyzer: reject oversized input", async () => {

        await rejects(
            () => analyze("A".repeat(1025))
        );

    });

}


/* ==========================================
   Generator Tests
========================================== */

function registerGeneratorTests() {

    const generate = generator.generatePassword;

    test("password", "Generator: minimum length", () => {

        equal(
            generate({ length: 8 }).length,
            8
        );

    });

    test("password", "Generator: maximum length", () => {

        equal(
            generate({ length: 24 }).length,
            24
        );

    });

    test("password", "Generator: reject short length", async () => {

        await rejects(
            () => generate({ length: 7 })
        );

    });

    test("password", "Generator: reject excessive length", async () => {

        await rejects(
            () => generate({ length: 25 })
        );

    });

    test("password", "Generator: numbers only", () => {

        const value = generate({
            length: 16,
            mode: generator.MODE_CUSTOM,
            uppercase: false,
            lowercase: false,
            numbers: true,
            symbols: false
        });

        assert(/^[0-9]+$/.test(value));

    });

    test("password", "Generator: reject empty character pool", async () => {

        await rejects(() => generate({
            length: 16,
            mode: generator.MODE_CUSTOM,
            uppercase: false,
            lowercase: false,
            numbers: false,
            symbols: false
        }));

    });

    test("password", "Generator: maximum security mode", () => {

        generated = generate({
            length: 24,
            mode: generator.MODE_MAXIMUM,
            returnDetails: true
        });

        equal(generated.score, 100);

        equal(generated.length, 24);

    });

    test("password", "Generator: analyzer integration", () => {

        const analysis = analyzer.analyzePassword(
            generated.password
        );

        equal(
            analysis.score,
            generated.score
        );

        equal(
            JSON.stringify(analysis.checks),
            JSON.stringify(generated.checks)
        );

    });

    test("password", "Generator: all security checks", () => {

        assert(
            Object.values(generated.checks).every(Boolean)
        );

    });

    test("password", "Generator: sample uniqueness", () => {

        const sample = new Set();

        for (let i = 0; i < 100; i++) {

            sample.add(generate({
                length: 24,
                mode: generator.MODE_MAXIMUM
            }));

        }

        equal(sample.size, 100);

    });

}


/* ==========================================
   Authentication Tests
========================================== */

function registerAuthenticationTests() {

    test("authentication", "Auth: vault initially absent", async () => {

        equal(
            await auth.isVaultInitialized(),
            false
        );

    });

    test("authentication", "Auth: reject short master password", async () => {

        await rejects(
            () => auth.createVault("a", "a")
        );

    });

    test("authentication", "Auth: reject mismatched confirmation", async () => {

        await rejects(
            () => auth.createVault(
                MASTER,
                MASTER + "x"
            )
        );

    });

    test("authentication", "Auth: create encrypted vault", async () => {

        sessionKey = await auth.createVault(
            MASTER,
            MASTER
        );

        ownsMetadata = true;

        assert(sessionKey instanceof CryptoKey);

    });

    test("authentication", "Auth: initialization persisted", async () => {

        equal(
            await auth.isVaultInitialized(),
            true
        );

    });

    test("authentication", "Auth: non-extractable session key", () => {

        equal(sessionKey.extractable, false);

    });

    test("authentication", "Auth: AES-256-GCM key", () => {

        equal(
            sessionKey.algorithm.name,
            "AES-GCM"
        );

        equal(
            sessionKey.algorithm.length,
            256
        );

    });

    test("authentication", "Auth: reject duplicate vault", async () => {

        await rejects(
            () => auth.createVault(MASTER, MASTER),
            "VAULT_ALREADY_EXISTS"
        );

    });

    test("authentication", "Auth: reject wrong master password", async () => {

        await rejects(
            () => auth.unlockVault(
                "Incorrect-Test-Master-2026!"
            )
        );

    });

    test("authentication", "Auth: unlock existing vault", async () => {

        sessionKey = await auth.unlockVault(MASTER);

        assert(sessionKey instanceof CryptoKey);

        session.startSession(sessionKey);

    });

}


/* ==========================================
   Vault Tests
========================================== */

function registerVaultTests() {

    const store = database.DB_CONFIG.stores.vault;

    test("vault", "Vault: initial account count", async () => {

        equal(
            await vault.countAccounts(),
            0
        );

    });

    test("vault", "Vault: save generated password", async () => {

        account = await vault.createAccount({

            accountName: "Integration Test Account",

            username: "test@example.invalid",

            password: generated.password,

            website: "https://example.invalid",

            category: "Testing",

            notes: "Fictional test account"

        });

        ownedIds.add(account.id);

        assert(typeof account.id === "string");

    });

    test("vault", "Vault: account count increased", async () => {

        equal(
            await vault.countAccounts(),
            1
        );

    });

    test("vault", "Vault: retrieve saved account", async () => {

        const saved = await vault.getAccount(account.id);

        equal(saved.id, account.id);

        equal(
            saved.accountName,
            account.accountName
        );

    });

    test("vault", "Vault: password round trip", async () => {

        const saved = await vault.getAccount(account.id);

        equal(
            saved.password,
            generated.password
        );

    });

    test("vault", "Vault: encrypted database record", async () => {

        const record = await database.getRecord(
            store,
            account.id
        );

        assert(record.encrypted);

        assert(!("password" in record));

        assert(!("username" in record));

        assert(!("accountName" in record));

    });

    test("vault", "Vault: plaintext absent from stored record", async () => {

        const record = await database.getRecord(
            store,
            account.id
        );

        const serialized = JSON.stringify(record);

        assert(
            !serialized.includes(generated.password)
        );

        assert(
            !serialized.includes(account.username)
        );

        assert(
            !serialized.includes(account.accountName)
        );

    });

    test("vault", "Vault: search by account name", async () => {

        const found = await vault.searchAccounts(
            "integration"
        );

        equal(found.length, 1);

        equal(found[0].id, account.id);

    });

    test("vault", "Vault: password excluded from search", async () => {

        const found = await vault.searchAccounts(
            generated.password
        );

        equal(found.length, 0);

    });

    test("vault", "Vault: update account", async () => {

        await vault.updateAccount(account.id, {

            accountName: "Updated Test Account"

        });

        const updated = await vault.getAccount(
            account.id
        );

        equal(
            updated.accountName,
            "Updated Test Account"
        );

        equal(
            updated.password,
            generated.password
        );

    });

    test("vault", "Vault: reject empty account name", async () => {

        await rejects(() => vault.createAccount({

            accountName: "",

            password: "Fake-Test-Password"

        }));

    });

    test("vault", "Vault: persistence after database reconnect", async () => {

        await database.closeDatabase();

        const saved = await vault.getAccount(
            account.id
        );

        equal(
            saved.password,
            generated.password
        );

    });

}


/* ==========================================
   Session Tests
========================================== */

function registerSessionTests() {

    test("session", "Session: unlocked state", () => {

        equal(
            session.isSessionUnlocked(),
            true
        );

    });

    test("session", "Session: valid revision", () => {

        const revision = session.getSessionStatus().revision;

        session.assertSessionRevision(revision);

    });

    test("session", "Session: manual lock", () => {

        session.lockSession("integration-test");

        equal(
            session.isSessionUnlocked(),
            false
        );

    });

    test("session", "Session: key inaccessible after lock", async () => {

        await rejects(
            () => session.getSessionKey()
        );

    });

    test("session", "Session: locked vault rejects reads", async () => {

        await rejects(
            () => vault.getAccount(account.id)
        );

    });

    test("session", "Session: locked vault rejects writes", async () => {

        await rejects(() => vault.updateAccount(

            account.id,

            {
                notes: "Must not be saved"
            }

        ));

    });

    test("session", "Session: reopen with master password", async () => {

        sessionKey = await auth.unlockVault(MASTER);

        session.startSession(sessionKey);

        equal(
            session.isSessionUnlocked(),
            true
        );

    });

    test("session", "Session: encrypted account survives lock", async () => {

        const saved = await vault.getAccount(
            account.id
        );

        equal(
            saved.password,
            generated.password
        );

    });

    test("session", "Session: stale revision rejected", async () => {

        const revision = session.getSessionStatus().revision;

        session.lockSession("revision-test");

        await rejects(
            () => session.assertSessionRevision(revision)
        );

        session.startSession(
            await auth.unlockVault(MASTER)
        );

    });

    test("session", "Vault: delete test account", async () => {

        equal(
            await vault.deleteAccount(account.id),
            true
        );

        equal(
            await vault.countAccounts(),
            0
        );

    });

}


/* ==========================================
   Offline Cache Tests
========================================== */

function registerOfflineTests() {

    let state = null;

    test("offline", "PWA: browser support", () => {

        assert(pwa.isPWASupported());

    });

    test("offline", "PWA: active controller", () => {

        assert(navigator.serviceWorker.controller);

    });

    test("offline", "PWA: verify offline readiness", async () => {

        await pwa.verifyOfflineReadiness();

        state = pwa.getPWAState();

        equal(state.offlineReady, true);

    });

    test("offline", "PWA: correct cache version", () => {

        equal(
            state.version,
            CONFIG.cacheVersion
        );

    });

    test("offline", "PWA: required file count", () => {

        equal(
            state.requiredFiles,
            CONFIG.cacheFiles
        );

    });

    test("offline", "PWA: all cached files valid", () => {

        equal(
            state.validFiles,
            CONFIG.cacheFiles
        );

    });

    test("offline", "PWA: no missing files", () => {

        equal(state.missingFiles, 0);

    });

    test("offline", "PWA: no invalid files", () => {

        equal(state.invalidFiles, 0);

    });

    test("offline", "PWA: no unexpected files", () => {

        equal(state.unexpectedFiles, 0);

    });

    test("offline", "PWA: complete cache", () => {

        equal(
            state.totalCacheEntries,
            CONFIG.cacheFiles
        );

        equal(
            state.cachedFiles,
            CONFIG.cacheFiles
        );

        equal(state.offlineReady, true);

    });

}


/* ==========================================
   Test Registration
========================================== */

function registerTests() {

    tests.length = 0;

    registerEnvironmentTests();

    registerAnalyzerTests();

    registerGeneratorTests();

    registerAuthenticationTests();

    registerVaultTests();

    registerSessionTests();

    registerOfflineTests();

}


/* ==========================================
   Dashboard
========================================== */

function updateDashboard() {

    const combinedResults = [
        ...results,
        ...getManualResults()
    ];

    const manualStats = getManualStatistics();

    $("automatedTestCount").textContent =
        `${results.filter(
            item => item.status === "PASS"
        ).length} / 68`;

    $("manualTestCount").textContent =
        `${manualStats.passed} / 12`;


    const passed = combinedResults.filter(
        item => item.status === "PASS"
    ).length;

    const failed = combinedResults.filter(
        item => item.status === "FAIL"
    ).length;

    const total = CONFIG.plannedTests;

    const pending = total - passed - failed;

    $("totalTests").textContent = total;

    $("passedTests").textContent = passed;

    $("failedTests").textContent = failed;

    $("pendingTests").textContent = pending;

    $("progress").max = total;

    $("progress").value = passed + failed;

    $("progressPercentage").textContent =
        `${Math.round((passed + failed) / total * 100)}%`;

    $("resultCount").textContent =
        `${results.length} automated results`;

    $("summary").textContent =
        `${passed}/${total} passed | `
        + `${failed} failed | ${pending} pending`;

    for (const row of document.querySelectorAll(
        ".category-row"
    )) {

        const category = row.dataset.category;

        const expected = [...tests, ...MANUAL_TESTS].filter(
            item => item.category === category
        ).length;

        const completed = combinedResults.filter(
            item => item.category === category
        );

        const failures = completed.filter(
            item => item.status === "FAIL"
        ).length;

        const status = row.querySelector(
            ".category-status"
        );

        row.classList.remove(
            "running",
            "passed",
            "failed"
        );

        status.className = "category-status";

        if (failures > 0) {

            status.textContent = `${failures} Failed`;

            status.classList.add("status-fail");

            row.classList.add("failed");

        } else if (
            expected > 0
            && completed.length === expected
        ) {

            status.textContent =
                `${expected}/${expected} Passed`;

            status.classList.add("status-pass");

            row.classList.add("passed");

        } else if (completed.length > 0) {

            status.textContent =
                `${completed.length}/${expected}`;

            row.classList.add("running");

        } else {

            status.textContent = "Pending";

        }

    }

}

function createTextElement(tag, className, value) {

    const element = document.createElement(tag);

    element.className = className;

    element.textContent = value;

    return element;

}

function renderResult(result) {

    const passed = result.status === "PASS";

    const row = document.createElement("article");

    row.className =
        `result-row ${passed ? "passed" : "failed"}`;

    const info = document.createElement("div");

    info.className = "result-info";

    info.append(

        createTextElement(
            "div",
            "result-name",
            result.name
        ),

        createTextElement(
            "div",
            "result-category",
            result.category
        )

    );

    if (!passed) {

        info.append(

            createTextElement(
                "div",
                "result-detail",
                result.detail
            )

        );

    }

    row.append(

        info,

        createTextElement(

            "span",

            `result-status ${
                passed ? "status-pass" : "status-fail"
            }`,

            result.status

        ),

        createTextElement(

            "span",

            "result-duration",

            `${result.duration.toFixed(2)} ms`

        )

    );

    $("results").append(row);

}


/* ==========================================
   Reset Dashboard
========================================== */

function resetDashboard() {

    automatedReady = false;
    manualCleanupPassed = false;
    manualStarted = false;

    resetManualResults();

    setStatus("manualCleanupStatus", "Pending");
    setStatus("manualVerificationStatus", "Pending");

    $("manualCleanupMessage").textContent =
        "Manual cleanup verification pending.";

    $("openTestApplication").disabled = true;
    $("verifyManualCleanup").disabled = true;


    results.length = 0;

    cleanupPassed = false;

    cachePassed = false;

    isolationPassed = false;

    $("results").replaceChildren();

    $("duration").textContent =
        "Total duration: 0 ms";

    $("progress").classList.remove(
        "completed",
        "failed"
    );

    setStatus("databaseIsolation", "Pending");

    setStatus("cleanupStatus", "Pending");

    setStatus("cacheVerification", "Pending");

    setStatus("finalStatus", "Not Started");

    $("copyReport").disabled = true;

    updateDashboard();

}


/* ==========================================
   Execute Tests
========================================== */

async function executeTests() {

    resetDashboard();

    const started = performance.now();

    let setupComplete = false;

    let executionError = false;

    try {

        await loadModules();

        registerTests();

        await verifyEmptyDatabase();

        setupComplete = true;

        session.initializeSessionManagement();

        setStatus(
            "finalStatus",
            "Running",
            "running"
        );

        for (const item of tests) {

            assert(
                !document.hidden,
                "Test page hidden."
            );

            $("controlMessage").textContent =
                `Running: ${item.name}`;

            const start = performance.now();

            let status = "PASS";

            let detail = "";

            try {

                await item.callback();

            } catch (error) {

                status = "FAIL";

                detail = error instanceof Error
                    ? error.name
                    : "Test error";

                if (
                    typeof error?.code === "string"
                    && /^[A-Z0-9_]{1,80}$/.test(error.code)
                ) {

                    detail += `: ${error.code}`;

                }

            }

            const result = {

                name: item.name,

                category: item.category,

                status,

                detail,

                duration: performance.now() - start

            };

            results.push(result);

            renderResult(result);

            updateDashboard();

            await new Promise(resolve => {

                setTimeout(resolve, 0);

            });

        }

        const offlineResults = results.filter(
            item => item.category === "offline"
        );

        cachePassed = (

            offlineResults.length === 10

            && offlineResults.every(
                item => item.status === "PASS"
            )

        );

        setStatus(

            "cacheVerification",

            cachePassed ? "Passed" : "Failed",

            cachePassed ? "pass" : "fail"

        );

    } catch (error) {

        executionError = true;

        console.warn(
            "Integration setup or execution blocked:",
            error?.name || "Unknown error"
        );

        $("controlMessage").textContent =
            "Execution aborted. Check environment "
            + "and ensure the test database is empty.";

        if (!setupComplete) {

            setStatus(
                "databaseIsolation",
                "Setup blocked",
                "fail"
            );

        }

    } finally {

        if (setupComplete) {

            try {

                await cleanup();

                setStatus(

                    "cleanupStatus",

                    "Passed - all stores empty",

                    "pass"

                );

            } catch {

                cleanupPassed = false;

                setStatus(

                    "cleanupStatus",

                    "Cleanup failed",

                    "fail"

                );

            }

        }

        if (session) {

            session.lockSession("integration-finished");

            session.destroySessionManagement();

        }

        if (database) {

            try {

                await database.closeDatabase();

            } catch {

                executionError = true;

            }

        }

        generated = null;

        account = null;

        sessionKey = null;

        $("duration").textContent =
            `Total duration: ${
                (performance.now() - started).toFixed(2)
            } ms`;

        const failed = results.some(
            item => item.status === "FAIL"
        );

        automatedReady = (
            !executionError
            && !failed
            && cleanupPassed
            && cachePassed
            && isolationPassed
            && results.length === 68
        );

        if (

            executionError

            || failed

            || !cleanupPassed

            || !cachePassed

        ) {

            setStatus(

                "finalStatus",

                "Review Required",

                "fail"

            );

            $("progress").classList.add("failed");

        } else if (

            results.length === CONFIG.plannedTests

        ) {

            setStatus(

                "finalStatus",

                "All Tests Passed",

                "pass"

            );

            $("progress").classList.add("completed");

        } else {

            setStatus(

                "finalStatus",

                "Partial Suite Passed",

                "pending"

            );

        }

        updateDashboard();

    }

}


/* ==========================================
   Concurrent Execution Protection
========================================== */

async function runTests() {

    if (
        running
        || manualCleanupBusy
        || !verifyEnvironment()
        || (manualStarted && !manualCleanupPassed)
    ) {

        return;

    }

    running = true;

    $("runTests").disabled = true;

    $("resetTests").disabled = true;

    $("copyReport").disabled = true;

    try {

        await navigator.locks.request(

            CONFIG.lockName,

            {

                mode: "exclusive",

                ifAvailable: true

            },

            async lock => {

                if (!lock) {

                    $("controlMessage").textContent =
                        "Another integration test is running.";

                    return;

                }

                await executeTests();

                $("controlMessage").textContent =
                    "Execution finished. Review final verification.";

            }

        );

    } catch {

        setStatus(

            "finalStatus",

            "Execution Error",

            "fail"

        );

    } finally {

        running = false;

        $("runTests").disabled = false;

        $("resetTests").disabled = false;

        if (automatedReady) {

            setManualTestingEnabled(true);

            $("openTestApplication").disabled = false;

            $("controlMessage").textContent =
                "68 automated tests passed. "
                + "Manual verification is ready.";

        }

        updateFinalVerification();

        $("copyReport").disabled =
            results.length === 0;

    }

}


/* ==========================================
   Report
========================================== */

async function copyReport() {

    if (running || results.length === 0) {

        return;

    }

    const report = [

        "PASSWORD WALL - INTEGRATION REPORT",

        "Stage: 1.0.0",

        `Date: ${new Date().toISOString()}`,

        `Origin: ${location.origin}`,

        `Planned: ${CONFIG.plannedTests}`,

        `Executed: ${
            results.length
            + getManualStatistics().executed
        }`,

        `Automated: ${results.length}/68`,

        `Manual: ${
            getManualStatistics().executed
        }/12`,

        `Manual cleanup: ${manualCleanupPassed}`,

        $("summary").textContent,

        $("duration").textContent,

        `Isolation: ${isolationPassed}`,

        `Cleanup: ${cleanupPassed}`,

        `Cache: ${cachePassed}`,

        `Final: ${$("finalStatus").textContent}`,

        "",

        ...results.map(item =>

            `[${item.status}] ${item.name}`

            + ` (${item.duration.toFixed(2)} ms)`

            + (item.detail ? ` - ${item.detail}` : "")

        )

        , ""
        , getManualReport()

    ].join("\n");

    try {

        await navigator.clipboard.writeText(report);

        $("controlMessage").textContent =
            "Test report copied.";

    } catch {

        $("controlMessage").textContent =
            "Clipboard access unavailable.";

    }

}


/* ==========================================
   Initialization
========================================== */


/* ==========================================
   Manual Integration Controller
========================================== */

function updateFinalVerification() {

    if (running) {
        return;
    }

    const stats = getManualStatistics();

    const progress = $("progress");

    progress.classList.remove(
        "completed",
        "failed"
    );

    if (stats.failed > 0) {

        setStatus(
            "manualVerificationStatus",
            `${stats.failed} Failed`,
            "fail"
        );

    } else if (stats.allPassed) {

        setStatus(
            "manualVerificationStatus",
            "12/12 Manually Verified",
            "pass"
        );

    } else {

        setStatus(
            "manualVerificationStatus",
            `${stats.passed}/12 Passed`,
            "pending"
        );

    }

    if (!automatedReady) {

        if (results.length > 0) {

            setStatus(
                "finalStatus",
                "Review Required",
                "fail"
            );

            progress.classList.add("failed");

        }

    } else if (stats.failed > 0) {

        setStatus(
            "finalStatus",
            "Manual Review Required",
            "fail"
        );

        progress.classList.add("failed");

    } else if (
        stats.allPassed
        && manualCleanupPassed
    ) {

        setStatus(
            "finalStatus",
            "All Tests Passed",
            "pass"
        );

        progress.classList.add("completed");

    } else if (stats.completed) {

        setStatus(
            "finalStatus",
            "Awaiting Manual Cleanup",
            "pending"
        );

    } else {

        setStatus(
            "finalStatus",
            "Manual Verification Pending",
            "pending"
        );

    }

    $("verifyManualCleanup").disabled = (
        !automatedReady
        || !stats.completed
        || !manualStarted
        || manualCleanupBusy
    );

    $("runTests").disabled = (
        manualCleanupBusy
        || (manualStarted && !manualCleanupPassed)
    );

    $("resetTests").disabled = (
        manualCleanupBusy
        || (manualStarted && !manualCleanupPassed)
    );

    $("openTestApplication").disabled = (
        !automatedReady
        || manualCleanupBusy
    );

    $("copyReport").disabled = (
        results.length === 0
        || manualCleanupBusy
    );

    updateDashboard();

}


function invalidateManualCleanup() {

    manualCleanupPassed = false;

    setStatus(
        "manualCleanupStatus",
        "Pending",
        "pending"
    );

    $("manualCleanupMessage").textContent =
        "Manual cleanup must be verified.";

}


function handleManualChange() {

    if (!automatedReady || running) {
        return;
    }

    manualStarted = true;

    invalidateManualCleanup();

    updateFinalVerification();

}


function openIsolatedApplication() {

    if (
        !verifyEnvironment()
        || !automatedReady
        || running
        || manualCleanupBusy
    ) {
        return;
    }

    if (
        testApplication
        && !testApplication.closed
    ) {

        testApplication.focus();

        return;

    }

    const url = new URL(
        "../index.html",
        location.href
    );

    assert(url.origin === CONFIG.origin);

    testApplication = window.open(
        url.href,
        "_blank"
    );

    if (!testApplication) {

        $("controlMessage").textContent =
            "Application tab blocked. "
            + "Allow popups for the test origin.";

        return;

    }

    manualStarted = true;

    invalidateManualCleanup();

    updateFinalVerification();

}


async function verifyManualCleanup() {

    if (
        !verifyEnvironment()
        || !automatedReady
        || running
        || manualCleanupBusy
        || !manualStarted
        || !getManualStatistics().completed
    ) {
        return;
    }

    if (
        testApplication
        && !testApplication.closed
    ) {

        $("manualCleanupMessage").textContent =
            "Close the isolated application tab first.";

        return;

    }

    manualCleanupBusy = true;

    invalidateManualCleanup();

    setManualTestingEnabled(false);

    updateFinalVerification();

    setStatus(
        "manualCleanupStatus",
        "Checking",
        "running"
    );

    try {

        await navigator.locks.request(

            CONFIG.lockName,

            {
                mode: "exclusive",
                ifAvailable: true
            },

            async lock => {

                assert(
                    lock,
                    "Another test is running."
                );

                assert(verifyEnvironment());

                equal(
                    database.DB_CONFIG.name,
                    CONFIG.database
                );

                const stores = Object.values(
                    database.DB_CONFIG.stores
                );

                try {

                    for (const store of stores) {

                        const count =
                            await database.countRecords(
                                store
                            );

                        equal(count, 0);

                    }

                    manualCleanupPassed = true;

                } finally {

                    await database.closeDatabase();

                }

            }

        );

        assert(manualCleanupPassed);

        setStatus(
            "manualCleanupStatus",
            "Passed - all stores empty",
            "pass"
        );

        $("manualCleanupMessage").textContent =
            "Manual test database is empty.";

    } catch {

        manualCleanupPassed = false;

        setStatus(
            "manualCleanupStatus",
            "Review Required",
            "fail"
        );

        $("manualCleanupMessage").textContent =
            "Cleanup not verified. "
            + "Check the isolated test database. "
            + "No records were deleted automatically.";

    } finally {

        manualCleanupBusy = false;

        setManualTestingEnabled(automatedReady);

        updateFinalVerification();

    }

}


function initialize() {

    $("totalTests").textContent =
        CONFIG.plannedTests;

    $("pendingTests").textContent =
        CONFIG.plannedTests;

    if (!verifyEnvironment()) {

        setStatus(

            "environmentStatus",

            "BLOCKED: Use the isolated test origin on port 8005.",

            "fail"

        );

        return;

    }

    setStatus(

        "environmentStatus",

        "Environment verified. Isolated origin ready.",

        "pass"

    );

    $("runTests").disabled = false;

    $("resetTests").disabled = false;

    initializeManualTesting({

        container: $("manualTestsContainer"),

        onChange: handleManualChange

    });

    $("openTestApplication").addEventListener(
        "click",
        openIsolatedApplication
    );

    $("verifyManualCleanup").addEventListener(
        "click",
        verifyManualCleanup
    );

    $("runTests").addEventListener(

        "click",

        runTests

    );

    $("resetTests").addEventListener("click", () => {

        if (
            !running
            && !manualCleanupBusy
            && (!manualStarted || manualCleanupPassed)
        ) {

            resetDashboard();

            $("controlMessage").textContent =
                "Results reset.";

        }

    });

    $("copyReport").addEventListener(

        "click",

        copyReport

    );

    $("controlMessage").textContent =
        "Test engine initialized. Ready to run.";

    updateDashboard();

    console.info(
        "[Password Wall] Integration engine initialized."
    );

}

initialize();
