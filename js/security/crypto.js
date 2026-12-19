
/* ==========================================
   Password Wall - Offline Edition
   Cryptography Engine
========================================== */


/* ==========================================
   Cryptography Configuration
========================================== */

export const CRYPTO_CONFIG = Object.freeze({

    version: 1,

    algorithm: "AES-GCM",

    keyLength: 256,

    kdf: "PBKDF2",

    hash: "SHA-256",

    iterations: 600000,

    saltLength: 32,

    ivLength: 12,

    tagLength: 128,

    minimumMasterPasswordLength: 15,

    maximumMasterPasswordLength: 1024,

    maximumPlaintextBytes: 1048576

});


/* ==========================================
   Environment Validation
========================================== */

export function isCryptoSupported() {

    return (

        globalThis.isSecureContext === true

        && typeof globalThis.crypto
            ?.getRandomValues === "function"

        && typeof globalThis.crypto
            ?.subtle !== "undefined"

        && typeof TextEncoder === "function"

        && typeof TextDecoder === "function"

    );

}


function requireCrypto() {

    if (!isCryptoSupported()) {

        throw new Error(
            "Secure cryptography is unavailable."
        );

    }

    return globalThis.crypto;

}


/* ==========================================
   Input Validation
========================================== */

function validateBytes(value, length, name) {

    if (!(value instanceof Uint8Array)) {

        throw new TypeError(
            `${name} must be a Uint8Array.`
        );

    }

    if (
        length !== null
        && value.length !== length
    ) {

        throw new RangeError(
            `Invalid ${name} length.`
        );

    }

}


function validateMasterPassword(password) {

    if (typeof password !== "string") {

        throw new TypeError(
            "Master password must be a string."
        );

    }

    const length = [...password].length;

    if (
        length <
        CRYPTO_CONFIG.minimumMasterPasswordLength
    ) {

        throw new RangeError(
            "Master password is too short."
        );

    }

    if (
        length >
        CRYPTO_CONFIG.maximumMasterPasswordLength
    ) {

        throw new RangeError(
            "Master password is too long."
        );

    }

}


/* ==========================================
   Secure Random Bytes
========================================== */

export function randomBytes(length) {

    const crypto = requireCrypto();

    if (

        !Number.isInteger(length)

        || length < 1

        || length > 65536

    ) {

        throw new RangeError(
            "Invalid random byte length."
        );

    }

    return crypto.getRandomValues(
        new Uint8Array(length)
    );

}


/* ==========================================
   Generate Salt
========================================== */

export function generateSalt() {

    return randomBytes(
        CRYPTO_CONFIG.saltLength
    );

}


/* ==========================================
   Generate Initialization Vector
========================================== */

export function generateIV() {

    return randomBytes(
        CRYPTO_CONFIG.ivLength
    );

}


/* ==========================================
   UTF-8 Encoding
========================================== */

export function encodeText(text) {

    if (typeof text !== "string") {

        throw new TypeError(
            "Expected a string."
        );

    }

    return new TextEncoder().encode(text);

}


export function decodeText(bytes) {

    validateBytes(bytes, null, "Text bytes");

    return new TextDecoder(
        "utf-8",
        { fatal: true }
    ).decode(bytes);

}


/* ==========================================
   Base64 Encoding
========================================== */

export function bytesToBase64(bytes) {

    validateBytes(bytes, null, "Base64 input");

    let binary = "";

    for (const byte of bytes) {

        binary += String.fromCharCode(byte);

    }

    return btoa(binary);

}


export function base64ToBytes(value) {

    if (typeof value !== "string") {

        throw new TypeError(
            "Expected a Base64 string."
        );

    }

    const binary = atob(value);

    const bytes = new Uint8Array(
        binary.length
    );

    for (let i = 0; i < binary.length; i++) {

        bytes[i] = binary.charCodeAt(i);

    }

    return bytes;

}


/* ==========================================
   Derive Key Encryption Key
========================================== */

export async function deriveKeyEncryptionKey(
    masterPassword,
    salt
) {

    const crypto = requireCrypto();

    validateMasterPassword(masterPassword);

    validateBytes(
        salt,
        CRYPTO_CONFIG.saltLength,
        "Salt"
    );

    const passwordBytes =
        encodeText(masterPassword);

    try {

        const keyMaterial =
            await crypto.subtle.importKey(

                "raw",

                passwordBytes,

                CRYPTO_CONFIG.kdf,

                false,

                ["deriveKey"]

            );

        return await crypto.subtle.deriveKey(

            {

                name: CRYPTO_CONFIG.kdf,

                salt,

                iterations:
                    CRYPTO_CONFIG.iterations,

                hash: CRYPTO_CONFIG.hash

            },

            keyMaterial,

            {

                name: CRYPTO_CONFIG.algorithm,

                length: CRYPTO_CONFIG.keyLength

            },

            false,

            ["wrapKey", "unwrapKey"]

        );

    } finally {

        passwordBytes.fill(0);

    }

}


/* ==========================================
   Generate Random Vault Key
========================================== */

export async function generateVaultKey() {

    const crypto = requireCrypto();

    return await crypto.subtle.generateKey(

        {

            name: CRYPTO_CONFIG.algorithm,

            length: CRYPTO_CONFIG.keyLength

        },

        true,

        ["encrypt", "decrypt"]

    );

}


/* ==========================================
   Wrap Vault Key
========================================== */

export async function wrapVaultKey(
    vaultKey,
    keyEncryptionKey
) {

    const crypto = requireCrypto();

    const iv = generateIV();

    const wrappedKey =
        await crypto.subtle.wrapKey(

            "raw",

            vaultKey,

            keyEncryptionKey,

            {

                name: CRYPTO_CONFIG.algorithm,

                iv,

                additionalData:
                    encodeText(
                        "PasswordWall:VaultKey:v1"
                    ),

                tagLength:
                    CRYPTO_CONFIG.tagLength

            }

        );

    return Object.freeze({

        version: CRYPTO_CONFIG.version,

        iv: bytesToBase64(iv),

        wrappedKey: bytesToBase64(
            new Uint8Array(wrappedKey)
        )

    });

}


/* ==========================================
   Unwrap Vault Key
========================================== */

export async function unwrapVaultKey(
    envelope,
    keyEncryptionKey
) {

    const crypto = requireCrypto();

    if (
        !envelope
        || envelope.version !==
            CRYPTO_CONFIG.version
    ) {

        throw new Error(
            "Unsupported vault key version."
        );

    }

    const iv =
        base64ToBytes(envelope.iv);

    const wrappedKey =
        base64ToBytes(envelope.wrappedKey);

    validateBytes(
        iv,
        CRYPTO_CONFIG.ivLength,
        "IV"
    );

    validateBytes(
        wrappedKey,
        48,
        "Wrapped key"
    );

    return await crypto.subtle.unwrapKey(

        "raw",

        wrappedKey,

        keyEncryptionKey,

        {

            name: CRYPTO_CONFIG.algorithm,

            iv,

            additionalData:
                encodeText(
                    "PasswordWall:VaultKey:v1"
                ),

            tagLength:
                CRYPTO_CONFIG.tagLength

        },

        {

            name: CRYPTO_CONFIG.algorithm,

            length: CRYPTO_CONFIG.keyLength

        },

        false,

        ["encrypt", "decrypt"]

    );

}


/* ==========================================
   Record Context
========================================== */

function createRecordContext(recordId) {

    if (

        typeof recordId !== "string"

        || recordId.length < 1

        || recordId.length > 128

    ) {

        throw new TypeError(
            "Invalid record identifier."
        );

    }

    return encodeText(
        `PasswordWall:Record:v1:${recordId}`
    );

}


/* ==========================================
   Encrypt Text
========================================== */

export async function encryptText(
    plaintext,
    vaultKey,
    recordId
) {

    const crypto = requireCrypto();

    const context =
        createRecordContext(recordId);

    const iv = generateIV();

    const plaintextBytes =
        encodeText(plaintext);

    try {

        if (

            plaintextBytes.length >
            CRYPTO_CONFIG.maximumPlaintextBytes

        ) {

            throw new RangeError(
                "Plaintext exceeds size limit."
            );

        }

        const encrypted =
            await crypto.subtle.encrypt(

                {

                    name: CRYPTO_CONFIG.algorithm,

                    iv,

                    additionalData: context,

                    tagLength:
                        CRYPTO_CONFIG.tagLength

                },

                vaultKey,

                plaintextBytes

            );

        return Object.freeze({

            version: CRYPTO_CONFIG.version,

            iv: bytesToBase64(iv),

            ciphertext: bytesToBase64(
                new Uint8Array(encrypted)
            )

        });

    } finally {

        plaintextBytes.fill(0);

    }

}


/* ==========================================
   Decrypt Text
========================================== */

export async function decryptText(
    envelope,
    vaultKey,
    recordId
) {

    const crypto = requireCrypto();

    if (

        !envelope

        || envelope.version !==
            CRYPTO_CONFIG.version

    ) {

        throw new Error(
            "Unsupported encryption version."
        );

    }

    const context =
        createRecordContext(recordId);

    const iv =
        base64ToBytes(envelope.iv);

    const ciphertext =
        base64ToBytes(envelope.ciphertext);

    validateBytes(
        iv,
        CRYPTO_CONFIG.ivLength,
        "IV"
    );

    if (

        ciphertext.length < 16

        || ciphertext.length >
            CRYPTO_CONFIG.maximumPlaintextBytes + 16

    ) {

        throw new RangeError(
            "Invalid ciphertext length."
        );

    }

    const decrypted =
        await crypto.subtle.decrypt(

            {

                name: CRYPTO_CONFIG.algorithm,

                iv,

                additionalData: context,

                tagLength:
                    CRYPTO_CONFIG.tagLength

            },

            vaultKey,

            ciphertext

        );

    const plaintextBytes =
        new Uint8Array(decrypted);

    try {

        return decodeText(plaintextBytes);

    } finally {

        plaintextBytes.fill(0);

    }

}


/* ==========================================
   Encrypt JSON Object
========================================== */

export async function encryptJSON(
    value,
    vaultKey,
    recordId
) {

    const serialized = JSON.stringify(value);

    if (typeof serialized !== "string") {

        throw new TypeError(
            "Invalid JSON value."
        );

    }

    return await encryptText(

        serialized,

        vaultKey,

        recordId

    );

}


/* ==========================================
   Decrypt JSON Object
========================================== */

export async function decryptJSON(
    envelope,
    vaultKey,
    recordId
) {

    const plaintext = await decryptText(

        envelope,

        vaultKey,

        recordId

    );

    return JSON.parse(plaintext);

}
