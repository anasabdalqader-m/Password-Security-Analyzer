
/* ==========================================
   Password Wall - Offline Edition
   Master Password Authentication
========================================== */

import {
    CRYPTO_CONFIG,
    isCryptoSupported,
    generateSalt,
    bytesToBase64,
    base64ToBytes,
    deriveKeyEncryptionKey,
    generateVaultKey,
    wrapVaultKey,
    unwrapVaultKey
} from "./crypto.js";

const databaseURL = new URL(
    "../storage/database.js",
    import.meta.url
);

const testMode = new URL(import.meta.url)
    .searchParams.get("test") === "true";

if (testMode) {
    databaseURL.searchParams.set("test", "true");
}

const {
    DB_CONFIG,
    isDatabaseSupported,
    getRecord,
    addRecord
} = await import(databaseURL.href);


/* ==========================================
   Authentication Configuration
========================================== */

export const AUTH_CONFIG = Object.freeze({

    version: 1,

    metadataKey: "vaultAuthentication",

    minimumPasswordLength:
        CRYPTO_CONFIG.minimumMasterPasswordLength,

    maximumPasswordLength:
        CRYPTO_CONFIG.maximumMasterPasswordLength

});


/* ==========================================
   Authentication Error
========================================== */

export class AuthenticationError extends Error {

    constructor(code, message) {

        super(message);

        this.name = "AuthenticationError";

        this.code = code;

    }

}


/* ==========================================
   Environment Validation
========================================== */

function requireEnvironment() {

    if (
        !isCryptoSupported()
        || !isDatabaseSupported()
    ) {

        throw new AuthenticationError(

            "UNSUPPORTED_ENVIRONMENT",

            "Secure vault environment is unavailable."

        );

    }

}


/* ==========================================
   Master Password Validation
========================================== */

export function validateMasterPassword(password) {

    if (typeof password !== "string") {

        throw new AuthenticationError(

            "INVALID_PASSWORD",

            "Master password must be a string."

        );

    }

    const length = [...password].length;

    if (
        length < AUTH_CONFIG.minimumPasswordLength
    ) {

        throw new AuthenticationError(

            "PASSWORD_TOO_SHORT",

            `Master password must contain at least ${
                AUTH_CONFIG.minimumPasswordLength
            } characters.`

        );

    }

    if (
        length > AUTH_CONFIG.maximumPasswordLength
    ) {

        throw new AuthenticationError(

            "PASSWORD_TOO_LONG",

            "Master password exceeds the size limit."

        );

    }

    if (password.trim().length === 0) {

        throw new AuthenticationError(

            "INVALID_PASSWORD",

            "Master password cannot be blank."

        );

    }

    return true;

}


/* ==========================================
   Password Confirmation
========================================== */

export function validatePasswordConfirmation(
    password,
    confirmation
) {

    validateMasterPassword(password);

    if (
        typeof confirmation !== "string"
        || password !== confirmation
    ) {

        throw new AuthenticationError(

            "PASSWORD_MISMATCH",

            "Master passwords do not match."

        );

    }

    return true;

}


/* ==========================================
   Read Authentication Metadata
========================================== */

async function readAuthenticationMetadata() {

    requireEnvironment();

    return await getRecord(

        DB_CONFIG.stores.metadata,

        AUTH_CONFIG.metadataKey

    );

}


/* ==========================================
   Check Vault Initialization
========================================== */

export async function isVaultInitialized() {

    const record =
        await readAuthenticationMetadata();

    return record !== undefined;

}


/* ==========================================
   Validate Authentication Metadata
========================================== */

function validateMetadata(record) {

    const metadata = record?.value;

    if (

        !metadata

        || metadata.version !== AUTH_CONFIG.version

        || metadata.kdf !== CRYPTO_CONFIG.kdf

        || metadata.hash !== CRYPTO_CONFIG.hash

        || metadata.iterations !==
            CRYPTO_CONFIG.iterations

        || typeof metadata.salt !== "string"

        || metadata.salt.length !== 44

        || !metadata.wrappedVaultKey

        || metadata.wrappedVaultKey.version !==
            CRYPTO_CONFIG.version

        || typeof metadata.wrappedVaultKey.iv
            !== "string"

        || metadata.wrappedVaultKey.iv.length !== 16

        || typeof metadata.wrappedVaultKey.wrappedKey
            !== "string"

        || metadata.wrappedVaultKey.wrappedKey.length
            !== 64

    ) {

        throw new AuthenticationError(

            "INVALID_METADATA",

            "Vault authentication data is invalid."

        );

    }

    try {

        const salt = base64ToBytes(metadata.salt);

        const iv = base64ToBytes(
            metadata.wrappedVaultKey.iv
        );

        const wrapped = base64ToBytes(
            metadata.wrappedVaultKey.wrappedKey
        );

        if (

            salt.length !== CRYPTO_CONFIG.saltLength

            || iv.length !== CRYPTO_CONFIG.ivLength

            || wrapped.length !== 48

        ) {

            throw new Error("Invalid metadata length.");

        }

    } catch {

        throw new AuthenticationError(

            "INVALID_METADATA",

            "Vault authentication data is corrupted."

        );

    }

    return metadata;

}


/* ==========================================
   Create Secure Vault
========================================== */

export async function createVault(
    masterPassword,
    confirmation
) {

    requireEnvironment();

    validatePasswordConfirmation(
        masterPassword,
        confirmation
    );

    if (await isVaultInitialized()) {

        throw new AuthenticationError(

            "VAULT_ALREADY_EXISTS",

            "A secure vault already exists."

        );

    }

    let kek = null;

    let vaultKey = null;

    try {

        const salt = generateSalt();

        kek = await deriveKeyEncryptionKey(

            masterPassword,

            salt

        );

        vaultKey = await generateVaultKey();

        const wrappedVaultKey =
            await wrapVaultKey(

                vaultKey,

                kek

            );

        const sessionKey =
            await unwrapVaultKey(

                wrappedVaultKey,

                kek

            );

        const metadata = {

            version: AUTH_CONFIG.version,

            kdf: CRYPTO_CONFIG.kdf,

            hash: CRYPTO_CONFIG.hash,

            iterations: CRYPTO_CONFIG.iterations,

            salt: bytesToBase64(salt),

            wrappedVaultKey

        };

        try {

            await addRecord(

                DB_CONFIG.stores.metadata,

                {

                    key: AUTH_CONFIG.metadataKey,

                    value: metadata

                }

            );

        } catch (error) {

            if (error.name === "ConstraintError") {

                throw new AuthenticationError(

                    "VAULT_ALREADY_EXISTS",

                    "A secure vault already exists."

                );

            }

            throw error;

        }

        return sessionKey;

    } finally {

        kek = null;

        vaultKey = null;

    }

}


/* ==========================================
   Unlock Secure Vault
========================================== */

export async function unlockVault(
    masterPassword
) {

    requireEnvironment();

    validateMasterPassword(masterPassword);

    const record =
        await readAuthenticationMetadata();

    if (record === undefined) {

        throw new AuthenticationError(

            "VAULT_NOT_INITIALIZED",

            "No secure vault has been created."

        );

    }

    const metadata =
        validateMetadata(record);

    const salt =
        base64ToBytes(metadata.salt);

    let kek = null;

    try {

        kek = await deriveKeyEncryptionKey(

            masterPassword,

            salt

        );

        return await unwrapVaultKey(

            metadata.wrappedVaultKey,

            kek

        );

    } catch (error) {

        if (error.name === "OperationError") {

            throw new AuthenticationError(

                "UNLOCK_FAILED",

                "Incorrect master password or damaged vault."

            );

        }

        throw error;

    } finally {

        kek = null;

    }

}
