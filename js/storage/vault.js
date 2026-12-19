
/* ==========================================
   Password Wall - Offline Edition
   Encrypted Vault Engine
========================================== */

import {
    encryptJSON,
    decryptJSON
} from "../security/crypto.js";

import {
    getSessionKey,
    getSessionStatus,
    assertSessionRevision,
    subscribeSession
} from "../security/session.js";


/* ==========================================
   Database Import
   Isolated Test Environment
========================================== */

const databaseURL = new URL(
    "./database.js",
    import.meta.url
);

const testMode = new URL(import.meta.url)
    .searchParams.get("test") === "true";

if (testMode) {

    databaseURL.searchParams.set("test", "true");

}

const {
    DB_CONFIG,
    openDatabase,
    addRecord,
    getRecord,
    getAllRecords,
    countRecords
} = await import(databaseURL.href);


/* ==========================================
   Vault Configuration
========================================== */

export const VAULT_CONFIG = Object.freeze({

    version: 1,

    maximumAccountNameLength: 120,

    maximumUsernameLength: 320,

    maximumPasswordLength: 1024,

    maximumWebsiteLength: 2048,

    maximumCategoryLength: 80,

    maximumNotesLength: 5000,

    maximumSearchLength: 320

});

const STORE = DB_CONFIG.stores.vault;


/* ==========================================
   Vault Error
========================================== */

export class VaultError extends Error {

    constructor(code, message) {

        super(message);

        this.name = "VaultError";

        this.code = code;

    }

}


/* ==========================================
   Validate Text Field
========================================== */

function validateField(
    value,
    fieldName,
    maximumLength,
    required = false,
    trim = true
) {

    if (typeof value !== "string") {

        throw new VaultError(
            "INVALID_FIELD",
            `${fieldName} must be a string.`
        );

    }

    if ([...value].length > maximumLength) {

        throw new VaultError(
            "FIELD_TOO_LONG",
            `${fieldName} exceeds its size limit.`
        );

    }

    const normalized = trim
        ? value.trim()
        : value;

    if (required && normalized.length === 0) {

        throw new VaultError(
            "REQUIRED_FIELD",
            `${fieldName} is required.`
        );

    }

    return normalized;

}


/* ==========================================
   Validate Account ID
========================================== */

function validateAccountId(id) {

    const pattern =
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

    if (

        typeof id !== "string"

        || !pattern.test(id)

    ) {

        throw new VaultError(
            "INVALID_ACCOUNT_ID",
            "Invalid account identifier."
        );

    }

    return id;

}


/* ==========================================
   Validate Account Information
========================================== */

export function validateAccount(account) {

    if (

        !account

        || typeof account !== "object"

        || Array.isArray(account)

    ) {

        throw new VaultError(
            "INVALID_ACCOUNT",
            "Invalid account information."
        );

    }

    return {

        accountName: validateField(

            account.accountName,

            "Account name",

            VAULT_CONFIG.maximumAccountNameLength,

            true

        ),

        username: validateField(

            account.username ?? "",

            "Username",

            VAULT_CONFIG.maximumUsernameLength

        ),

        password: validateField(

            account.password,

            "Password",

            VAULT_CONFIG.maximumPasswordLength,

            true,

            false

        ),

        website: validateField(

            account.website ?? "",

            "Website",

            VAULT_CONFIG.maximumWebsiteLength

        ),

        category: validateField(

            account.category ?? "",

            "Category",

            VAULT_CONFIG.maximumCategoryLength

        ),

        notes: validateField(

            account.notes ?? "",

            "Notes",

            VAULT_CONFIG.maximumNotesLength,

            false,

            false

        )

    };

}


/* ==========================================
   Capture Active Session
========================================== */

function captureSession() {

    const key = getSessionKey();

    const revision =
        getSessionStatus().revision;

    assertSessionRevision(revision);

    return {

        key,

        revision

    };

}


/* ==========================================
   Verify Active Session
========================================== */

function verifySession(session) {

    assertSessionRevision(
        session.revision
    );

}


/* ==========================================
   Encrypt Account
========================================== */

async function encryptAccount(
    account,
    id,
    session
) {

    verifySession(session);

    const encrypted = await encryptJSON(

        account,

        session.key,

        id

    );

    verifySession(session);

    return {

        id,

        version: VAULT_CONFIG.version,

        encrypted

    };

}


/* ==========================================
   Decrypt Account
========================================== */

async function decryptAccount(
    record,
    session
) {

    verifySession(session);

    if (

        !record

        || record.version !== VAULT_CONFIG.version

        || !record.encrypted

    ) {

        throw new VaultError(
            "INVALID_RECORD",
            "Invalid encrypted account."
        );

    }

    validateAccountId(record.id);

    const account = await decryptJSON(

        record.encrypted,

        session.key,

        record.id

    );

    verifySession(session);

    const validated =
        validateAccount(account);

    if (

        typeof account.createdAt !== "string"

        || typeof account.updatedAt !== "string"

        || !Number.isFinite(
            Date.parse(account.createdAt)
        )

        || !Number.isFinite(
            Date.parse(account.updatedAt)
        )

    ) {

        throw new VaultError(
            "INVALID_RECORD",
            "Invalid account timestamps."
        );

    }

    return {

        id: record.id,

        ...validated,

        createdAt: account.createdAt,

        updatedAt: account.updatedAt

    };

}


/* ==========================================
   Read Existing Record
========================================== */

async function readExistingRecord(
    id,
    session
) {

    validateAccountId(id);

    verifySession(session);

    const record = await getRecord(

        STORE,

        id

    );

    verifySession(session);

    if (record === undefined) {

        throw new VaultError(
            "ACCOUNT_NOT_FOUND",
            "Account does not exist."
        );

    }

    return record;

}


/* ==========================================
   Atomic Record Modification
   Prevent stale updates and lost changes
========================================== */


function protectWriteTransaction(transaction, session) {

    const abortIfInvalid = () => {
        try {
            verifySession(session);
        } catch {
            try {
                transaction.abort();
            } catch {
                // Transaction already completed.
            }
        }
    };

    const unsubscribe = subscribeSession(
        abortIfInvalid
    );

    document.addEventListener(
        "visibilitychange",
        abortIfInvalid
    );

    const cleanup = () => {
        unsubscribe();

        document.removeEventListener(
            "visibilitychange",
            abortIfInvalid
        );
    };

    transaction.addEventListener(
        "complete", cleanup, { once: true }
    );

    transaction.addEventListener(
        "abort", cleanup, { once: true }
    );

    abortIfInvalid();
}


async function addProtectedRecord(record, session) {

    const db = await openDatabase();

    verifySession(session);

    return new Promise((resolve, reject) => {

        const transaction = db.transaction(
            STORE,
            "readwrite"
        );

        transaction.oncomplete = () => resolve();

        transaction.onabort = () => reject(
            transaction.error || new VaultError(
                "TRANSACTION_ABORTED",
                "Vault write cancelled."
            )
        );

        protectWriteTransaction(
            transaction, session
        );

        try {
            verifySession(session);

            transaction.objectStore(STORE).add(
                record
            );
        } catch (error) {
            try {
                transaction.abort();
            } catch {
                // Already inactive.
            }

            reject(error);
        }
    });
}


async function modifyExistingRecord(
    id,
    expectedRecord,
    replacement,
    session
) {

    const db = await openDatabase();

    verifySession(session);

    return new Promise((resolve, reject) => {

        const transaction = db.transaction(

            STORE,

            "readwrite"

        );

        const store =
            transaction.objectStore(STORE);

        protectWriteTransaction(
            transaction, session
        );

        let operationError = null;

        transaction.oncomplete = () => {

            resolve(true);

        };

        transaction.onabort = () => {

            reject(

                operationError

                || transaction.error

                || new VaultError(
                    "TRANSACTION_ABORTED",
                    "Vault transaction aborted."
                )

            );

        };

        const request = store.get(id);

        request.onsuccess = () => {

            try {

                verifySession(session);

                const current = request.result;

                if (current === undefined) {

                    throw new VaultError(
                        "ACCOUNT_NOT_FOUND",
                        "Account does not exist."
                    );

                }

                if (

                    JSON.stringify(current)

                    !== JSON.stringify(expectedRecord)

                ) {

                    throw new VaultError(
                        "ACCOUNT_CHANGED",
                        "Account changed. Reload and try again."
                    );

                }

                if (replacement === null) {

                    store.delete(id);

                } else {

                    store.put(replacement);

                }

            } catch (error) {

                operationError = error;

                transaction.abort();

            }

        };

    });

}


/* ==========================================
   Create Encrypted Account
========================================== */

export async function createAccount(account) {

    const session = captureSession();

    const validated =
        validateAccount(account);

    const id = crypto.randomUUID();

    const now = new Date().toISOString();

    const payload = {

        ...validated,

        createdAt: now,

        updatedAt: now

    };

    const record = await encryptAccount(

        payload,

        id,

        session

    );

    verifySession(session);

    await addProtectedRecord(
        record,
        session
    );

    verifySession(session);

    return {

        id,

        ...payload

    };

}


/* ==========================================
   Get Single Account
========================================== */

export async function getAccount(id) {

    const session = captureSession();

    const record = await readExistingRecord(

        id,

        session

    );

    return await decryptAccount(

        record,

        session

    );

}


/* ==========================================
   Read All Accounts
========================================== */

async function readAllAccounts(session) {

    verifySession(session);

    const records = await getAllRecords(STORE);

    verifySession(session);

    const accounts = [];

    for (const record of records) {

        verifySession(session);

        const account = await decryptAccount(

            record,

            session

        );

        accounts.push(account);

    }

    verifySession(session);

    accounts.sort((first, second) => {

        return second.updatedAt.localeCompare(

            first.updatedAt

        );

    });

    return accounts;

}


/* ==========================================
   Get All Accounts
========================================== */

export async function getAllAccounts() {

    const session = captureSession();

    return await readAllAccounts(session);

}


/* ==========================================
   Update Account
========================================== */

export async function updateAccount(
    id,
    changes
) {

    const session = captureSession();

    if (

        !changes

        || typeof changes !== "object"

        || Array.isArray(changes)

    ) {

        throw new VaultError(
            "INVALID_ACCOUNT",
            "Invalid account changes."
        );

    }

    const allowedFields = [

        "accountName",

        "username",

        "password",

        "website",

        "category",

        "notes"

    ];

    const fields = Object.keys(changes);

    if (

        fields.length === 0

        || fields.some(
            field => !allowedFields.includes(field)
        )

    ) {

        throw new VaultError(
            "INVALID_UPDATE",
            "Invalid account update fields."
        );

    }

    const existingRecord =
        await readExistingRecord(

            id,

            session

        );

    const existingAccount =
        await decryptAccount(

            existingRecord,

            session

        );

    const validated = validateAccount({

        ...existingAccount,

        ...changes

    });

    const payload = {

        ...validated,

        createdAt: existingAccount.createdAt,

        updatedAt: new Date().toISOString()

    };

    const replacement = await encryptAccount(

        payload,

        id,

        session

    );

    verifySession(session);

    await modifyExistingRecord(

        id,

        existingRecord,

        replacement,

        session

    );

    verifySession(session);

    return {

        id,

        ...payload

    };

}


/* ==========================================
   Delete Account
========================================== */

export async function deleteAccount(id) {

    const session = captureSession();

    const existingRecord =
        await readExistingRecord(

            id,

            session

        );

    // Verify encrypted record before deletion.

    await decryptAccount(

        existingRecord,

        session

    );

    await modifyExistingRecord(

        id,

        existingRecord,

        null,

        session

    );

    verifySession(session);

    return true;

}


/* ==========================================
   Search Accounts
========================================== */

export async function searchAccounts(query) {

    const session = captureSession();

    const search = validateField(

        query,

        "Search query",

        VAULT_CONFIG.maximumSearchLength

    ).toLowerCase();

    const accounts =
        await readAllAccounts(session);

    verifySession(session);

    if (search.length === 0) {

        return accounts;

    }

    return accounts.filter(account => {

        const fields = [

            account.accountName,

            account.username,

            account.website,

            account.category,

            account.notes

        ];

        return fields.some(field => {

            return field.toLowerCase()
                .includes(search);

        });

    });

}


/* ==========================================
   Count Accounts
========================================== */

export async function countAccounts() {

    const session = captureSession();

    const count = await countRecords(STORE);

    verifySession(session);

    return count;

}
