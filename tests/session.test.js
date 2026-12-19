
/* ==========================================
   Password Wall - Offline Edition
   Session Management Test Suite
========================================== */

import {
    SESSION_CONFIG,
    SessionError,
    getSessionStatus,
    subscribeSession,
    isSessionUnlocked,
    startSession,
    getSessionKey,
    assertSessionRevision,
    touchSession,
    setSessionTimeout,
    lockSession,
    initializeSessionManagement,
    destroySessionManagement
} from "../js/security/session.js";

import {
    encryptText,
    decryptText
} from "../js/security/crypto.js";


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


function sleep(milliseconds) {

    return new Promise(resolve => {

        setTimeout(resolve, milliseconds);

    });

}


async function expectSessionError(
    callback,
    expectedCode
) {

    try {

        await callback();

    } catch (error) {

        assert(
            error instanceof SessionError,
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


async function expectRangeError(callback) {

    try {

        await callback();

    } catch (error) {

        assert(
            error instanceof RangeError,
            "Expected RangeError."
        );

        return;

    }

    throw new Error(
        "Invalid timeout was accepted."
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
   Configuration Tests
========================================== */

test("Session configuration", () => {

    assert(

        SESSION_CONFIG.defaultTimeoutMinutes === 5

        && SESSION_CONFIG.minimumTimeoutMinutes === 1

        && SESSION_CONFIG.maximumTimeoutMinutes === 30,

        "Invalid timeout configuration."

    );

});


test("Privacy configuration", () => {

    assert(

        SESSION_CONFIG.lockOnHidden === true

        && SESSION_CONFIG.lockOnPageHide === true,

        "Invalid privacy configuration."

    );

});


test("Default session is locked", () => {

    assert(
        !isSessionUnlocked(),
        "Session should be locked."
    );

});


test("Locked session status", () => {

    const status = getSessionStatus();

    assert(

        status.locked === true

        && status.unlocked === false

        && status.remainingMilliseconds === 0,

        "Invalid locked status."

    );

});


test("Session status is immutable", () => {

    assert(
        Object.isFrozen(getSessionStatus()),
        "Session status is mutable."
    );

});


/* ==========================================
   Initialization Tests
========================================== */

test("Initialize session management", () => {

    assert(

        initializeSessionManagement() === true,

        "Initialization failed."

    );

});


test("Prevent duplicate initialization", () => {

    assert(

        initializeSessionManagement() === false,

        "Duplicate initialization accepted."

    );

});


/* ==========================================
   Session Key Tests
========================================== */

test("Reject key access while locked", async () => {

    await expectSessionError(

        () => getSessionKey(),

        "SESSION_LOCKED"

    );

});


test("Reject null session key", async () => {

    await expectSessionError(

        () => startSession(null),

        "INVALID_SESSION_KEY"

    );

});


test("Reject invalid key object", async () => {

    await expectSessionError(

        () => startSession({}),

        "INVALID_SESSION_KEY"

    );

});


test("Reject extractable encryption key", async () => {

    const key = await crypto.subtle.generateKey(

        {
            name: "AES-GCM",
            length: 256
        },

        true,

        ["encrypt", "decrypt"]

    );

    await expectSessionError(

        () => startSession(key),

        "INVALID_SESSION_KEY"

    );

});


test("Reject AES-128 key", async () => {

    const key = await crypto.subtle.generateKey(

        {
            name: "AES-GCM",
            length: 128
        },

        false,

        ["encrypt", "decrypt"]

    );

    await expectSessionError(

        () => startSession(key),

        "INVALID_SESSION_KEY"

    );

});


test("Reject incorrect encryption algorithm", async () => {

    const key = await crypto.subtle.generateKey(

        {
            name: "AES-CBC",
            length: 256
        },

        false,

        ["encrypt", "decrypt"]

    );

    await expectSessionError(

        () => startSession(key),

        "INVALID_SESSION_KEY"

    );

});


test("Reject key with missing permissions", async () => {

    const key = await crypto.subtle.generateKey(

        {
            name: "AES-GCM",
            length: 256
        },

        false,

        ["encrypt"]

    );

    await expectSessionError(

        () => startSession(key),

        "INVALID_SESSION_KEY"

    );

});


test("Generate valid non-extractable key", async () => {

    testKey = await crypto.subtle.generateKey(

        {
            name: "AES-GCM",
            length: 256
        },

        false,

        ["encrypt", "decrypt"]

    );

    assert(

        testKey.extractable === false

        && testKey.algorithm.length === 256,

        "Invalid test key."

    );

});


/* ==========================================
   Session Unlock Tests
========================================== */

test("Start secure session", () => {

    const status = startSession(testKey);

    assert(
        status.unlocked === true,
        "Session did not unlock."
    );

});


test("Unlocked session status", () => {

    const status = getSessionStatus();

    assert(

        status.unlocked === true

        && status.locked === false

        && status.unlockedAt !== null,

        "Invalid unlocked status."

    );

});


test("Retrieve active session key", () => {

    assert(
        getSessionKey() === testKey,
        "Session key mismatch."
    );

});


test("Session key excluded from status", () => {

    const status = getSessionStatus();

    assert(

        !Object.values(status).includes(testKey)

        && !("sessionKey" in status),

        "Session key exposed in status."

    );

});


test("Reject duplicate session start", async () => {

    await expectSessionError(

        () => startSession(testKey),

        "SESSION_ALREADY_UNLOCKED"

    );

});


test("Encrypt and decrypt using session key", async () => {

    const message = "Session test - بيانات تجريبية";

    const encrypted = await encryptText(

        message,

        getSessionKey(),

        "session-test"

    );

    const decrypted = await decryptText(

        encrypted,

        getSessionKey(),

        "session-test"

    );

    assert(
        decrypted === message,
        "Session encryption failed."
    );

});


/* ==========================================
   Activity Tests
========================================== */

test("Update session activity", async () => {

    const previous =
        getSessionStatus().lastActivity;

    await sleep(30);

    assert(
        touchSession() === true,
        "Activity update failed."
    );

    assert(

        getSessionStatus().lastActivity > previous,

        "Activity timestamp did not update."

    );

});


test("Session remaining time is valid", () => {

    const remaining =
        getSessionStatus().remainingMilliseconds;

    assert(

        remaining > 0

        && remaining <= 300000,

        "Invalid remaining time."

    );

});


/* ==========================================
   Timeout Configuration Tests
========================================== */

test("Set minimum timeout", () => {

    setSessionTimeout(1);

    assert(

        getSessionStatus().timeoutMinutes === 1,

        "Minimum timeout failed."

    );

});


test("Set maximum timeout", () => {

    setSessionTimeout(30);

    assert(

        getSessionStatus().timeoutMinutes === 30,

        "Maximum timeout failed."

    );

});


test("Reject zero timeout", async () => {

    await expectRangeError(
        () => setSessionTimeout(0)
    );

});


test("Reject excessive timeout", async () => {

    await expectRangeError(
        () => setSessionTimeout(31)
    );

});


test("Reject decimal timeout", async () => {

    await expectRangeError(
        () => setSessionTimeout(2.5)
    );

});


test("Reject string timeout", async () => {

    await expectRangeError(
        () => setSessionTimeout("5")
    );

});


test("Restore default timeout", () => {

    setSessionTimeout(5);

    assert(

        getSessionStatus().timeoutMinutes === 5,

        "Default timeout restoration failed."

    );

});


/* ==========================================
   Session Revision Tests
========================================== */

test("Accept current session revision", () => {

    const revision =
        getSessionStatus().revision;

    assert(

        assertSessionRevision(revision),

        "Current revision rejected."

    );

});


test("Reject incorrect session revision", async () => {

    await expectSessionError(

        () => assertSessionRevision(-1),

        "SESSION_CHANGED"

    );

});


/* ==========================================
   Session Listener Tests
========================================== */

test("Notify listener when session locks", () => {

    let notification = null;

    const unsubscribe = subscribeSession(status => {

        notification = status;

    });

    try {

        lockSession("manual-test");

        assert(

            notification?.locked === true,

            "Lock notification missing."

        );

    } finally {

        unsubscribe();

    }

});


test("Manual lock removes active session", () => {

    assert(

        isSessionUnlocked() === false,

        "Session remains unlocked."

    );

});


test("Manual lock reason", () => {

    assert(

        getSessionStatus().lastLockReason
            === "manual-test",

        "Incorrect lock reason."

    );

});


test("Reject key access after lock", async () => {

    await expectSessionError(

        () => getSessionKey(),

        "SESSION_LOCKED"

    );

});


test("Activity cannot unlock session", () => {

    assert(

        touchSession() === false

        && !isSessionUnlocked(),

        "Locked session accepted activity."

    );

});


test("Reopen session after manual lock", () => {

    startSession(testKey);

    assert(
        isSessionUnlocked(),
        "Session reopening failed."
    );

});


test("Old revision rejected after reopening", async () => {

    const oldRevision =
        getSessionStatus().revision;

    lockSession("revision-test");

    startSession(testKey);

    await expectSessionError(

        () => assertSessionRevision(oldRevision),

        "SESSION_CHANGED"

    );

});


test("Unsubscribe session listener", () => {

    let calls = 0;

    const unsubscribe = subscribeSession(() => {

        calls++;

    });

    unsubscribe();

    lockSession("unsubscribe-test");

    assert(
        calls === 0,
        "Removed listener was called."
    );

});


/* ==========================================
   Page Lifecycle Tests
========================================== */

test("Page hide locks session", () => {

    startSession(testKey);

    window.dispatchEvent(

        new Event("pagehide")

    );

    assert(

        !isSessionUnlocked()

        && getSessionStatus().lastLockReason
            === "page-hide",

        "Page hide did not lock session."

    );

});


test("Restored page remains locked", () => {

    startSession(testKey);

    window.dispatchEvent(

        new PageTransitionEvent(

            "pageshow",

            { persisted: true }

        )

    );

    assert(

        !isSessionUnlocked()

        && getSessionStatus().lastLockReason
            === "page-restored",

        "Restored page remained unlocked."

    );

});


/* ==========================================
   Automatic Lock Test
========================================== */

test("Automatic lock after one minute", async () => {

    setSessionTimeout(1);

    startSession(testKey);

    const start = performance.now();

    try {

        while (

            isSessionUnlocked()

            && performance.now() - start < 65000

        ) {

            const remaining = Math.ceil(

                getSessionStatus()
                    .remainingMilliseconds / 1000

            );

            duration.textContent =
                `Automatic lock test: ${remaining}s remaining`;

            await sleep(250);

        }

        assert(

            !isSessionUnlocked()

            && getSessionStatus().lastLockReason
                === "timeout",

            "Automatic timeout lock failed."

        );

    } finally {

        lockSession("test-cleanup");

        setSessionTimeout(5);

    }

});


/* ==========================================
   Cleanup Tests
========================================== */

test("Destroy session management", () => {

    startSession(testKey);

    destroySessionManagement();

    assert(

        !isSessionUnlocked(),

        "Destroy did not lock session."

    );

});


test("Reinitialize session management", () => {

    assert(

        initializeSessionManagement() === true,

        "Reinitialization failed."

    );

});


test("Final session is locked", () => {

    assert(

        getSessionStatus().locked === true,

        "Final session remains unlocked."

    );

});


/* ==========================================
   Test Runner
========================================== */

async function runTests() {

    const start = performance.now();

    progress.max = tests.length;

    try {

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

    } finally {

        destroySessionManagement();

        testKey = null;

        duration.textContent =
            `Total duration: ${
                (performance.now() - start).toFixed(2)
            } ms`;

    }

}


void runTests();
