
/* ==========================================
   Password Wall - Offline Edition
   PWA Registration Controller
   Stage 13.7.7 - Offline Cache Verification
========================================== */


/* ==========================================
   Configuration
========================================== */

const PWA_CONFIG = Object.freeze({

    workerURL: new URL(
        "../../service-worker.js",
        import.meta.url
    ).href,

    expectedVersion: "1.0.1",

    expectedFiles: 23,

    statusTimeout: 5000

});


/* ==========================================
   PWA State
========================================== */

const pwaState = {

    initialized: false,

    registration: null,

    offlineReady: false,

    cachedFiles: 0,

    validFiles: 0,

    requiredFiles: 0,

    totalCacheEntries: null,

    missingFiles: null,

    invalidFiles: null,

    unexpectedFiles: null,

    version: null,

    verificationOperation: 0

};


/* ==========================================
   Update Installation Status
========================================== */

function updateStatus(message) {

    const element = document.getElementById(
        "installationStatus"
    );

    if (element) {

        element.textContent = message;

    }

}


/* ==========================================
   Installation Mode
========================================== */

export function isStandalone() {

    return (

        window.matchMedia(
            "(display-mode: standalone)"
        ).matches

        || navigator.standalone === true

    );

}


/* ==========================================
   Browser Compatibility
========================================== */

export function isPWASupported() {

    return (

        window.isSecureContext === true

        && "serviceWorker" in navigator

        && "MessageChannel" in window

        && "caches" in window

    );

}


/* ==========================================
   Reset Verification State
========================================== */

function resetVerificationState() {

    pwaState.offlineReady = false;

    pwaState.cachedFiles = 0;

    pwaState.validFiles = 0;

    pwaState.requiredFiles = 0;

    pwaState.totalCacheEntries = null;

    pwaState.missingFiles = null;

    pwaState.invalidFiles = null;

    pwaState.unexpectedFiles = null;

    pwaState.version = null;

}


/* ==========================================
   Request Offline Status
========================================== */

function requestOfflineStatus(worker) {

    return new Promise((resolve, reject) => {

        const channel = new MessageChannel();

        let settled = false;

        let timeout = null;


        function cleanup() {

            if (timeout !== null) {

                window.clearTimeout(timeout);

                timeout = null;

            }

            channel.port1.onmessage = null;

            channel.port1.onmessageerror = null;

            channel.port1.close();

        }


        function fail(message) {

            if (settled) return;

            settled = true;

            cleanup();

            reject(new Error(message));

        }


        function succeed(result) {

            if (settled) return;

            settled = true;

            cleanup();

            resolve(result);

        }


        timeout = window.setTimeout(

            () => {

                fail("Offline status timeout.");

            },

            PWA_CONFIG.statusTimeout

        );


        channel.port1.onmessage = event => {

            const result = event.data;

            if (
                result?.type !== "OFFLINE_STATUS"
            ) {

                fail("Invalid worker response.");

                return;

            }

            succeed(result);

        };


        channel.port1.onmessageerror = () => {

            fail("Worker message error.");

        };


        try {

            worker.postMessage(

                {
                    type: "CHECK_OFFLINE_STATUS"
                },

                [channel.port2]

            );

        } catch {

            channel.port2.close();

            fail("Unable to contact Service Worker.");

        }

    });

}


/* ==========================================
   Validate Verification Response
========================================== */

function isNonNegativeInteger(value) {

    return (

        Number.isSafeInteger(value)

        && value >= 0

    );

}


function isValidOfflineResult(result) {

    if (
        !result
        || result.type !== "OFFLINE_STATUS"
        || typeof result.ready !== "boolean"
        || typeof result.version !== "string"
    ) {

        return false;

    }


    const counts = [

        result.cachedFiles,

        result.validFiles,

        result.requiredFiles,

        result.totalCacheEntries,

        result.missingFiles,

        result.invalidFiles,

        result.unexpectedFiles

    ];


    if (
        !counts.every(isNonNegativeInteger)
    ) {

        return false;

    }


    return (

        result.requiredFiles > 0

        && result.cachedFiles
            <= result.requiredFiles

        && result.validFiles
            <= result.cachedFiles

        && result.cachedFiles
            <= result.totalCacheEntries

        && result.unexpectedFiles
            <= result.totalCacheEntries

        && result.cachedFiles
            + result.missingFiles
            === result.requiredFiles

        && result.validFiles
            + result.invalidFiles
            === result.cachedFiles

    );

}


/* ==========================================
   Verify Offline Readiness
========================================== */

export async function verifyOfflineReadiness() {

    const operation =
        ++pwaState.verificationOperation;

    resetVerificationState();


    if (!isPWASupported()) {

        updateStatus("Unavailable");

        return false;

    }


    const worker =
        navigator.serviceWorker.controller;


    if (!worker) {

        updateStatus("Preparing Offline Mode");

        return false;

    }


    function isCurrent() {

        return (

            operation ===
                pwaState.verificationOperation

            && worker ===
                navigator.serviceWorker.controller

        );

    }


    updateStatus("Verifying Offline Cache");


    try {

        const result =
            await requestOfflineStatus(worker);


        /* Ignore Outdated Verification Results */

        if (!isCurrent()) {

            return false;

        }


        /* Check Worker Version */

        if (
            result.version !==
                PWA_CONFIG.expectedVersion
        ) {

            pwaState.version =

                typeof result.version === "string"

                    ? result.version

                    : null;

            updateStatus("Offline Update Required");

            return false;

        }


        /* Validate Response Structure */

        if (!isValidOfflineResult(result)) {

            updateStatus(
                "Offline Verification Failed"
            );

            return false;

        }


        /* Update Verification State */

        pwaState.cachedFiles =
            result.cachedFiles;

        pwaState.validFiles =
            result.validFiles;

        pwaState.requiredFiles =
            result.requiredFiles;

        pwaState.totalCacheEntries =
            result.totalCacheEntries;

        pwaState.missingFiles =
            result.missingFiles;

        pwaState.invalidFiles =
            result.invalidFiles;

        pwaState.unexpectedFiles =
            result.unexpectedFiles;

        pwaState.version =
            result.version;


        /* Calculate Offline Readiness */

        pwaState.offlineReady = (

            result.ready === true

            && result.requiredFiles
                === PWA_CONFIG.expectedFiles

            && result.cachedFiles
                === result.requiredFiles

            && result.validFiles
                === result.requiredFiles

            && result.totalCacheEntries
                === result.requiredFiles

            && result.missingFiles === 0

            && result.invalidFiles === 0

            && result.unexpectedFiles === 0

        );


        /* Successful Verification */

        if (pwaState.offlineReady) {

            updateStatus(

                isStandalone()

                    ? "Installed - Offline Ready"

                    : "Offline Ready"

            );

            console.info(

                "[Password Wall] Offline verification:",

                {
                    cachedFiles:
                        pwaState.cachedFiles,

                    validFiles:
                        pwaState.validFiles,

                    requiredFiles:
                        pwaState.requiredFiles,

                    totalCacheEntries:
                        pwaState.totalCacheEntries,

                    missingFiles:
                        pwaState.missingFiles,

                    invalidFiles:
                        pwaState.invalidFiles,

                    unexpectedFiles:
                        pwaState.unexpectedFiles,

                    version:
                        pwaState.version
                }

            );

            return true;

        }


        /* Incomplete Cache */

        updateStatus("Offline Cache Incomplete");

        console.warn(

            "[Password Wall] Cache verification incomplete.",

            {
                cachedFiles:
                    pwaState.cachedFiles,

                validFiles:
                    pwaState.validFiles,

                requiredFiles:
                    pwaState.requiredFiles,

                missingFiles:
                    pwaState.missingFiles,

                invalidFiles:
                    pwaState.invalidFiles,

                unexpectedFiles:
                    pwaState.unexpectedFiles
            }

        );

        return false;

    } catch {

        if (!isCurrent()) {

            return false;

        }

        resetVerificationState();

        updateStatus("Offline Verification Failed");

        console.warn(
            "[Password Wall] Offline verification failed."
        );

        return false;

    }

}


/* ==========================================
   Get PWA State
========================================== */

export function getPWAState() {

    return Object.freeze({

        initialized:
            pwaState.initialized,

        offlineReady:
            pwaState.offlineReady,

        cachedFiles:
            pwaState.cachedFiles,

        validFiles:
            pwaState.validFiles,

        requiredFiles:
            pwaState.requiredFiles,

        totalCacheEntries:
            pwaState.totalCacheEntries,

        missingFiles:
            pwaState.missingFiles,

        invalidFiles:
            pwaState.invalidFiles,

        unexpectedFiles:
            pwaState.unexpectedFiles,

        version:
            pwaState.version,

        expectedVersion:
            PWA_CONFIG.expectedVersion,

        expectedFiles:
            PWA_CONFIG.expectedFiles,

        standalone:
            isStandalone()

    });

}


/* ==========================================
   Worker Lifecycle
========================================== */

function observeRegistration(registration) {

    const observedWorkers = new WeakSet();


    function observeWorker(worker) {

        if (
            !worker
            || observedWorkers.has(worker)
        ) {

            return;

        }

        observedWorkers.add(worker);


        function handleStateChange() {

            if (worker.state === "activated") {

                void verifyOfflineReadiness();

            }


            if (
                worker.state === "installed"
                && navigator.serviceWorker.controller
                && !pwaState.offlineReady
            ) {

                updateStatus("Offline Update Available");

            }


            if (
                worker.state === "redundant"
                && !navigator.serviceWorker.controller
            ) {

                updateStatus("Offline Setup Failed");

            }

        }


        worker.addEventListener(

            "statechange",

            handleStateChange

        );

        handleStateChange();

    }


    observeWorker(registration.installing);

    observeWorker(registration.waiting);


    registration.addEventListener(

        "updatefound",

        () => {

            observeWorker(
                registration.installing
            );

        }

    );

}


/* ==========================================
   Offline Lifecycle Events
========================================== */

function initializeLifecycleEvents() {

    navigator.serviceWorker.addEventListener(

        "controllerchange",

        () => {

            void verifyOfflineReadiness();

        }

    );


    window.addEventListener(

        "pageshow",

        () => {

            void verifyOfflineReadiness();

        }

    );


    document.addEventListener(

        "visibilitychange",

        () => {

            if (!document.hidden) {

                void verifyOfflineReadiness();

            }

        }

    );


    window.addEventListener(

        "online",

        () => {

            void verifyOfflineReadiness();

        }

    );


    window.addEventListener(

        "offline",

        () => {

            void verifyOfflineReadiness();

        }

    );

}


/* ==========================================
   Initialize PWA
========================================== */

export async function initializePWA() {

    if (pwaState.initialized) {

        return pwaState.offlineReady;

    }


    pwaState.initialized = true;


    if (!isPWASupported()) {

        updateStatus("Unavailable");

        return false;

    }


    updateStatus("Preparing Offline Mode");


    initializeLifecycleEvents();


    try {

        const registration =

            await navigator.serviceWorker.register(

                PWA_CONFIG.workerURL,

                {
                    updateViaCache: "none"
                }

            );


        pwaState.registration = registration;


        observeRegistration(registration);


        console.info(

            "[Password Wall] Service Worker registered."

        );


        return await verifyOfflineReadiness();

    } catch {

        if (navigator.serviceWorker.controller) {

            return await verifyOfflineReadiness();

        }

        updateStatus("Registration Failed");

        console.warn(

            "[Password Wall] Registration failed."

        );

        return false;

    }

}
