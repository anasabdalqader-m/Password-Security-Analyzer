
/* ==========================================
   Password Wall - Offline Edition
   IndexedDB Database Engine
========================================== */

export const DB_CONFIG = Object.freeze({

    name: new URL(import.meta.url)
    .searchParams.get("test") === "true"
        ? "PasswordWallDB_Test"
        : "PasswordWallDB",
        
    version: 1,

    stores: Object.freeze({

        metadata: "metadata",

        vault: "vault",

        settings: "settings",

        history: "history"

    })

});


/* ==========================================
   Database State
========================================== */

let database = null;

let openingPromise = null;


/* ==========================================
   Environment Validation
========================================== */

export function isDatabaseSupported() {

    return (

        globalThis.isSecureContext === true

        && typeof globalThis.indexedDB
            !== "undefined"

    );

}


/* ==========================================
   Create Database Schema
========================================== */

function createSchema(db) {

    const definitions = [

        {
            name: DB_CONFIG.stores.metadata,
            keyPath: "key"
        },

        {
            name: DB_CONFIG.stores.vault,
            keyPath: "id"
        },

        {
            name: DB_CONFIG.stores.settings,
            keyPath: "key"
        },

        {
            name: DB_CONFIG.stores.history,
            keyPath: "fingerprint"
        }

    ];

    for (const definition of definitions) {

        if (
            !db.objectStoreNames.contains(
                definition.name
            )
        ) {

            db.createObjectStore(

                definition.name,

                {
                    keyPath: definition.keyPath
                }

            );

        }

    }

}


/* ==========================================
   Open Database
========================================== */

export async function openDatabase() {

    if (!isDatabaseSupported()) {

        throw new Error(
            "IndexedDB is unavailable."
        );

    }

    if (database) {

        return database;

    }

    if (openingPromise) {

        return openingPromise;

    }

    openingPromise = new Promise(
        (resolve, reject) => {

            const request = indexedDB.open(

                DB_CONFIG.name,

                DB_CONFIG.version

            );

            let blocked = false;

            request.onupgradeneeded = () => {

                createSchema(request.result);

            };

            request.onsuccess = () => {

                const connection = request.result;

                if (blocked) {

                    connection.close();

                    return;

                }

                database = connection;

                connection.onversionchange = () => {

                    connection.close();

                    if (database === connection) {

                        database = null;

                    }

                };

                connection.onclose = () => {

                    if (database === connection) {

                        database = null;

                    }

                };

                resolve(connection);

            };

            request.onerror = () => {

                reject(

                    request.error

                    || new Error(
                        "Database connection failed."
                    )

                );

            };

            request.onblocked = () => {

                blocked = true;

                reject(
                    new Error(
                        "Database blocked by another tab."
                    )
                );

            };

        }
    );

    try {

        return await openingPromise;

    } finally {

        openingPromise = null;

    }

}


/* ==========================================
   Close Database
========================================== */

export async function closeDatabase() {

    if (openingPromise) {

        try {

            await openingPromise;

        } catch {

            // No active connection to close.

        }

    }

    if (database) {

        database.close();

        database = null;

    }

}


/* ==========================================
   Store Validation
========================================== */

function validateStore(storeName) {

    if (
        !Object.values(
            DB_CONFIG.stores
        ).includes(storeName)
    ) {

        throw new Error(
            "Invalid database store."
        );

    }

}


/* ==========================================
   Execute Database Transaction
========================================== */

async function executeRequest(
    storeName,
    mode,
    operation
) {

    validateStore(storeName);

    const db = await openDatabase();

    return new Promise(
        (resolve, reject) => {

            const transaction = db.transaction(
                storeName,
                mode
            );

            const store =
                transaction.objectStore(storeName);

            let result;

            let requestError;

            transaction.oncomplete = () => {

                resolve(result);

            };

            transaction.onabort = () => {

                reject(

                    requestError

                    || transaction.error

                    || new Error(
                        "Database transaction aborted."
                    )

                );

            };

            try {

                const request = operation(store);

                request.onsuccess = () => {

                    result = request.result;

                };

                request.onerror = () => {

                    requestError = request.error;

                };

            } catch (error) {

                requestError = error;

                try {

                    transaction.abort();

                } catch {

                    reject(error);

                }

            }

        }
    );

}


/* ==========================================
   Add Record
   Reject duplicate primary keys
========================================== */

export async function addRecord(
    storeName,
    record
) {

    return executeRequest(

        storeName,

        "readwrite",

        store => store.add(record)

    );

}


/* ==========================================
   Insert or Update Record
========================================== */

export async function putRecord(
    storeName,
    record
) {

    return executeRequest(

        storeName,

        "readwrite",

        store => store.put(record)

    );

}


/* ==========================================
   Get Record
========================================== */

export async function getRecord(
    storeName,
    key
) {

    return executeRequest(

        storeName,

        "readonly",

        store => store.get(key)

    );

}


/* ==========================================
   Get All Records
========================================== */

export async function getAllRecords(
    storeName
) {

    return executeRequest(

        storeName,

        "readonly",

        store => store.getAll()

    );

}


/* ==========================================
   Delete Record
========================================== */

export async function deleteRecord(
    storeName,
    key
) {

    return executeRequest(

        storeName,

        "readwrite",

        store => store.delete(key)

    );

}


/* ==========================================
   Count Records
========================================== */

export async function countRecords(
    storeName
) {

    return executeRequest(

        storeName,

        "readonly",

        store => store.count()

    );

}


/* ==========================================
   Database Information
========================================== */

export async function getDatabaseInfo() {

    const db = await openDatabase();

    return Object.freeze({

        name: db.name,

        version: db.version,

        stores: Object.freeze(
            Array.from(db.objectStoreNames)
        ),

        connected: true

    });

}

