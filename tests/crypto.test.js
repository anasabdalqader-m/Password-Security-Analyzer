
import {
    CRYPTO_CONFIG,
    isCryptoSupported,
    randomBytes,
    generateSalt,
    generateIV,
    encodeText,
    decodeText,
    bytesToBase64,
    base64ToBytes,
    deriveKeyEncryptionKey,
    generateVaultKey,
    wrapVaultKey,
    unwrapVaultKey,
    encryptText,
    decryptText,
    encryptJSON,
    decryptJSON
} from "../js/security/crypto.js";


/* ==========================================
   Test Configuration
========================================== */

const MASTER_PASSWORD =
    "Test-Only-Master-Password-2026!";

const WRONG_PASSWORD =
    "Wrong-Test-Password-2026!";

const RECORD_ID = "test-account-001";

const TEST_TEXT = "Password Wall - مرحبا";

const TEST_ACCOUNT = {
    accountName: "Example Account",
    username: "test@example.com",
    password: "Fake-Password-123!",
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

let salt;

let kek;

let vaultKey;

let wrappedKey;

let sessionKey;

let encryptedText;

let encryptedAccount;

let derivationTime = 0;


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


function requireValue(value, name) {

    assert(
        value !== undefined && value !== null,
        `Missing prerequisite: ${name}`
    );

    return value;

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
   Environment Tests
========================================== */

test("Secure cryptography environment", () => {

    assert(
        isCryptoSupported(),
        "Web Crypto unavailable."
    );

});


test("Cryptography configuration", () => {

    assert(
        CRYPTO_CONFIG.keyLength === 256
        && CRYPTO_CONFIG.iterations === 600000
        && CRYPTO_CONFIG.ivLength === 12
        && CRYPTO_CONFIG.tagLength === 128,
        "Invalid cryptography configuration."
    );

});


/* ==========================================
   Randomness Tests
========================================== */

test("Secure random bytes", () => {

    const bytes = randomBytes(32);

    assert(
        bytes instanceof Uint8Array
        && bytes.length === 32,
        "Invalid random bytes."
    );

});


test("Reject invalid random length", async () => {

    await expectRejection(
        () => randomBytes(0),
        "RangeError"
    );

});


test("Random salt generation", () => {

    salt = generateSalt();

    assert(
        salt.length === 32,
        "Invalid salt length."
    );

    assert(
        bytesToBase64(salt)
        !== bytesToBase64(generateSalt()),
        "Repeated salt in test sample."
    );

});


test("Random IV generation", () => {

    const iv = generateIV();

    assert(
        iv.length === 12,
        "Invalid IV length."
    );

});


test("IV uniqueness sample - 1000 values", () => {

    const values = new Set();

    for (let i = 0; i < 1000; i++) {

        values.add(
            bytesToBase64(generateIV())
        );

    }

    assert(
        values.size === 1000,
        "Duplicate IV detected."
    );

});


/* ==========================================
   Encoding Tests
========================================== */

test("UTF-8 Arabic round trip", () => {

    assert(
        decodeText(encodeText(TEST_TEXT))
        === TEST_TEXT,
        "UTF-8 mismatch."
    );

});


test("Base64 round trip", () => {

    const original = randomBytes(64);

    const decoded = base64ToBytes(
        bytesToBase64(original)
    );

    assert(
        original.length === decoded.length
        && original.every(
            (byte, i) => byte === decoded[i]
        ),
        "Base64 mismatch."
    );

});


/* ==========================================
   Key Derivation Tests
========================================== */

test("PBKDF2 key derivation", async () => {

    requireValue(salt, "salt");

    const start = performance.now();

    kek = await deriveKeyEncryptionKey(
        MASTER_PASSWORD,
        salt
    );

    derivationTime =
        performance.now() - start;

    assert(
        kek.algorithm.name === "AES-GCM"
        && kek.algorithm.length === 256,
        "Invalid derived key."
    );

});


test("KEK is non-extractable", () => {

    requireValue(kek, "KEK");

    assert(
        kek.extractable === false,
        "KEK is extractable."
    );

});


test("Reject short master password", async () => {

    requireValue(salt, "salt");

    await expectRejection(
        () => deriveKeyEncryptionKey(
            "short",
            salt
        ),
        "RangeError"
    );

});


test("Reject invalid salt length", async () => {

    await expectRejection(
        () => deriveKeyEncryptionKey(
            MASTER_PASSWORD,
            new Uint8Array(8)
        ),
        "RangeError"
    );

});


/* ==========================================
   Vault Key Tests
========================================== */

test("Generate AES-256 vault key", async () => {

    vaultKey = await generateVaultKey();

    assert(
        vaultKey.algorithm.name === "AES-GCM"
        && vaultKey.algorithm.length === 256,
        "Invalid vault key."
    );

});


test("Wrap vault key", async () => {

    requireValue(vaultKey, "vault key");

    requireValue(kek, "KEK");

    wrappedKey = await wrapVaultKey(
        vaultKey,
        kek
    );

    assert(
        base64ToBytes(
            wrappedKey.wrappedKey
        ).length === 48,
        "Invalid wrapped key."
    );

});


test("Unwrap vault key", async () => {

    requireValue(wrappedKey, "wrapped key");

    requireValue(kek, "KEK");

    sessionKey = await unwrapVaultKey(
        wrappedKey,
        kek
    );

    assert(
        sessionKey.algorithm.length === 256,
        "Invalid session key."
    );

});


test("Session key is non-extractable", async () => {

    requireValue(sessionKey, "session key");

    assert(
        sessionKey.extractable === false,
        "Session key is extractable."
    );

    await expectRejection(
        () => crypto.subtle.exportKey(
            "raw",
            sessionKey
        ),
        "InvalidAccessError"
    );

});


/* ==========================================
   Encryption Tests
========================================== */

test("AES-GCM text encryption", async () => {

    requireValue(vaultKey, "vault key");

    encryptedText = await encryptText(
        TEST_TEXT,
        vaultKey,
        RECORD_ID
    );

    assert(
        typeof encryptedText.ciphertext === "string"
        && encryptedText.ciphertext !== TEST_TEXT
        && base64ToBytes(
            encryptedText.iv
        ).length === 12,
        "Invalid encrypted envelope."
    );

});


test("AES-GCM text decryption", async () => {

    requireValue(encryptedText, "encrypted text");

    requireValue(sessionKey, "session key");

    const decrypted = await decryptText(
        encryptedText,
        sessionKey,
        RECORD_ID
    );

    assert(
        decrypted === TEST_TEXT,
        "Decryption mismatch."
    );

});


test("JSON account encryption", async () => {

    requireValue(sessionKey, "session key");

    encryptedAccount = await encryptJSON(
        TEST_ACCOUNT,
        sessionKey,
        RECORD_ID
    );

    assert(
        typeof encryptedAccount.ciphertext
        === "string",
        "Invalid encrypted account."
    );

});


test("JSON account decryption", async () => {

    requireValue(encryptedAccount, "account");

    requireValue(sessionKey, "session key");

    const account = await decryptJSON(
        encryptedAccount,
        sessionKey,
        RECORD_ID
    );

    assert(
        JSON.stringify(account)
        === JSON.stringify(TEST_ACCOUNT),
        "Account data mismatch."
    );

});


test("Different IV for repeated encryption", async () => {

    requireValue(sessionKey, "session key");

    const first = await encryptText(
        TEST_TEXT,
        sessionKey,
        RECORD_ID
    );

    const second = await encryptText(
        TEST_TEXT,
        sessionKey,
        RECORD_ID
    );

    assert(
        first.iv !== second.iv
        && first.ciphertext !== second.ciphertext,
        "Repeated encryption output."
    );

});


/* ==========================================
   Security Rejection Tests
========================================== */

test("Wrong master password rejected", async () => {

    requireValue(salt, "salt");

    requireValue(wrappedKey, "wrapped key");

    const wrongKey =
        await deriveKeyEncryptionKey(
            WRONG_PASSWORD,
            salt
        );

    await expectRejection(
        () => unwrapVaultKey(
            wrappedKey,
            wrongKey
        ),
        "OperationError"
    );

});


test("Tampered ciphertext rejected", async () => {

    requireValue(encryptedText, "encrypted text");

    requireValue(sessionKey, "session key");

    const bytes = base64ToBytes(
        encryptedText.ciphertext
    );

    bytes[0] ^= 1;

    const tampered = {
        ...encryptedText,
        ciphertext: bytesToBase64(bytes)
    };

    await expectRejection(
        () => decryptText(
            tampered,
            sessionKey,
            RECORD_ID
        ),
        "OperationError"
    );

});


test("Wrong record ID rejected", async () => {

    requireValue(encryptedText, "encrypted text");

    requireValue(sessionKey, "session key");

    await expectRejection(
        () => decryptText(
            encryptedText,
            sessionKey,
            "different-record-id"
        ),
        "OperationError"
    );

});


test("Wrong encryption key rejected", async () => {

    requireValue(encryptedText, "encrypted text");

    const wrongKey = await generateVaultKey();

    await expectRejection(
        () => decryptText(
            encryptedText,
            wrongKey,
            RECORD_ID
        ),
        "OperationError"
    );

});


test("Tampered IV rejected", async () => {

    requireValue(encryptedText, "encrypted text");

    requireValue(sessionKey, "session key");

    const bytes = base64ToBytes(
        encryptedText.iv
    );

    bytes[0] ^= 1;

    const tampered = {
        ...encryptedText,
        iv: bytesToBase64(bytes)
    };

    await expectRejection(
        () => decryptText(
            tampered,
            sessionKey,
            RECORD_ID
        ),
        "OperationError"
    );

});


test("Unsupported encryption version rejected", async () => {

    requireValue(encryptedText, "encrypted text");

    requireValue(sessionKey, "session key");

    await expectRejection(
        () => decryptText(
            {
                ...encryptedText,
                version: 999
            },
            sessionKey,
            RECORD_ID
        )
    );

});


/* ==========================================
   Test Runner
========================================== */

async function runTests() {

    const start = performance.now();

    progress.max = tests.length;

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

    const elapsed = performance.now() - start;

    duration.textContent =
        `Total duration: ${elapsed.toFixed(2)} ms`
        + ` | PBKDF2: ${derivationTime.toFixed(2)} ms`;

    vaultKey = null;

    sessionKey = null;

    kek = null;

}

void runTests();
