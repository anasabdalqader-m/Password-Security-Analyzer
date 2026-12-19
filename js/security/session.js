
/* ==========================================
   Password Wall - Offline Edition
   Secure Session Management
========================================== */


/* ==========================================
   Session Configuration
========================================== */

export const SESSION_CONFIG = Object.freeze({

    defaultTimeoutMinutes: 5,

    minimumTimeoutMinutes: 1,

    maximumTimeoutMinutes: 30,

    lockOnHidden: true,

    lockOnPageHide: true

});


/* ==========================================
   Session Error
========================================== */

export class SessionError extends Error {

    constructor(code, message) {

        super(message);

        this.name = "SessionError";

        this.code = code;

    }

}


/* ==========================================
   Private Session State
========================================== */

let sessionKey = null;

let unlockedAt = null;

let lastActivity = null;

let lastActivityMonotonic = null;

let lockTimer = null;

let initialized = false;

let sessionRevision = 0;

let timeoutMinutes =
    SESSION_CONFIG.defaultTimeoutMinutes;

let lastLockReason = "initial";

const listeners = new Set();


/* ==========================================
   Validate Session Key
========================================== */

function validateSessionKey(key) {

    if (

        typeof CryptoKey === "undefined"

        || !(key instanceof CryptoKey)

        || key.type !== "secret"

        || key.algorithm.name !== "AES-GCM"

        || key.algorithm.length !== 256

        || key.extractable !== false

        || !key.usages.includes("encrypt")

        || !key.usages.includes("decrypt")

    ) {

        throw new SessionError(

            "INVALID_SESSION_KEY",

            "Invalid secure session key."

        );

    }

}


/* ==========================================
   Clear Lock Timer
========================================== */

function clearLockTimer() {

    if (lockTimer !== null) {

        clearTimeout(lockTimer);

        lockTimer = null;

    }

}


/* ==========================================
   Session Timeout
========================================== */

function getTimeoutMilliseconds() {

    return timeoutMinutes * 60 * 1000;

}


function getIdleMilliseconds() {

    if (lastActivity === null) {

        return 0;

    }

    return Math.max(

        0,

        Date.now() - lastActivity,

        performance.now() - lastActivityMonotonic

    );

}


/* ==========================================
   Check Session Expiration
========================================== */

function checkExpiration() {

    if (

        sessionKey !== null

        && getIdleMilliseconds()
            >= getTimeoutMilliseconds()

    ) {

        lockSession("timeout");

    }

}


/* ==========================================
   Get Session Status
========================================== */

export function getSessionStatus() {

    checkExpiration();

    const unlocked = sessionKey !== null;

    return Object.freeze({

        unlocked,

        locked: !unlocked,

        unlockedAt,

        lastActivity,

        timeoutMinutes,

        lastLockReason,

        revision: sessionRevision,

        remainingMilliseconds: unlocked

            ? Math.max(

                0,

                getTimeoutMilliseconds()
                    - getIdleMilliseconds()

            )

            : 0

    });

}


/* ==========================================
   Session Change Notifications
========================================== */

function notifyListeners() {

    const status = getSessionStatus();

    for (const listener of [...listeners]) {

        try {

            listener(status);

        } catch {

            console.error(
                "[Password Wall] Session listener failed."
            );

        }

    }

}


/* ==========================================
   Subscribe To Session Changes
========================================== */

export function subscribeSession(listener) {

    if (typeof listener !== "function") {

        throw new TypeError(
            "Session listener must be a function."
        );

    }

    listeners.add(listener);

    return () => {

        listeners.delete(listener);

    };

}


/* ==========================================
   Schedule Automatic Lock
========================================== */

function scheduleLock() {

    clearLockTimer();

    if (sessionKey === null) {

        return;

    }

    const remaining =

        getTimeoutMilliseconds()
        - getIdleMilliseconds();

    if (remaining <= 0) {

        lockSession("timeout");

        return;

    }

    lockTimer = setTimeout(() => {

        checkExpiration();

        if (sessionKey !== null) {

            scheduleLock();

        }

    }, remaining);

}


/* ==========================================
   Check Session State
========================================== */

export function isSessionUnlocked() {

    checkExpiration();

    return sessionKey !== null;

}


/* ==========================================
   Start Secure Session
========================================== */

export function startSession(key) {

    validateSessionKey(key);

    initializeSessionManagement();

    if (document.hidden) {

        throw new SessionError(

            "PAGE_HIDDEN",

            "Cannot unlock a hidden application."

        );

    }

    if (isSessionUnlocked()) {

        throw new SessionError(

            "SESSION_ALREADY_UNLOCKED",

            "A session is already active."

        );

    }

    sessionKey = key;

    sessionRevision++;

    unlockedAt = Date.now();

    lastActivity = unlockedAt;

    lastActivityMonotonic = performance.now();

    lastLockReason = null;

    scheduleLock();

    notifyListeners();

    return getSessionStatus();

}


/* ==========================================
   Get Current Session Key
========================================== */

export function getSessionKey() {

    if (!isSessionUnlocked()) {

        throw new SessionError(

            "SESSION_LOCKED",

            "The secure vault is locked."

        );

    }

    return sessionKey;

}


/* ==========================================
   Verify Session Revision
========================================== */

export function assertSessionRevision(revision) {

    if (

        !isSessionUnlocked()

        || revision !== sessionRevision

    ) {

        throw new SessionError(

            "SESSION_CHANGED",

            "The secure session has changed."

        );

    }

    return true;

}


/* ==========================================
   Register User Activity
========================================== */

export function touchSession() {

    if (!isSessionUnlocked()) {

        return false;

    }

    if (document.hidden) {

        lockSession("page-hidden");

        return false;

    }

    lastActivity = Date.now();

    lastActivityMonotonic = performance.now();

    scheduleLock();

    return true;

}


/* ==========================================
   Configure Automatic Lock
========================================== */

export function setSessionTimeout(minutes) {

    if (

        !Number.isInteger(minutes)

        || minutes <
            SESSION_CONFIG.minimumTimeoutMinutes

        || minutes >
            SESSION_CONFIG.maximumTimeoutMinutes

    ) {

        throw new RangeError(
            "Invalid session timeout."
        );

    }

    checkExpiration();

    timeoutMinutes = minutes;

    checkExpiration();

    if (sessionKey !== null) {

        scheduleLock();

    }

    notifyListeners();

    return timeoutMinutes;

}


/* ==========================================
   Lock Secure Session
========================================== */

export function lockSession(reason = "manual") {

    const wasUnlocked = sessionKey !== null;

    clearLockTimer();

    sessionKey = null;

    unlockedAt = null;

    lastActivity = null;

    lastActivityMonotonic = null;

    lastLockReason = reason;

    sessionRevision++;

    if (wasUnlocked) {

        notifyListeners();

    }

    return wasUnlocked;

}


/* ==========================================
   Trusted User Activity Events
========================================== */

function handleActivity(event) {

    if (event.isTrusted) {

        touchSession();

    }

}


/* ==========================================
   Application Visibility Events
========================================== */

function handleVisibilityChange() {

    if (

        document.hidden

        && SESSION_CONFIG.lockOnHidden

    ) {

        lockSession("page-hidden");

    } else {

        checkExpiration();

    }

}


function handlePageHide() {

    if (SESSION_CONFIG.lockOnPageHide) {

        lockSession("page-hide");

    }

}


function handlePageShow(event) {

    if (event.persisted) {

        lockSession("page-restored");

    } else {

        checkExpiration();

    }

}


/* ==========================================
   Initialize Session Management
========================================== */

export function initializeSessionManagement() {

    if (initialized) {

        return false;

    }

    document.addEventListener(

        "pointerdown",

        handleActivity,

        { passive: true }

    );

    document.addEventListener(

        "keydown",

        handleActivity

    );

    document.addEventListener(

        "visibilitychange",

        handleVisibilityChange

    );

    window.addEventListener(

        "pagehide",

        handlePageHide

    );

    window.addEventListener(

        "pageshow",

        handlePageShow

    );

    initialized = true;

    return true;

}


/* ==========================================
   Destroy Session Management
========================================== */

export function destroySessionManagement() {

    lockSession("session-destroyed");

    document.removeEventListener(

        "pointerdown",

        handleActivity

    );

    document.removeEventListener(

        "keydown",

        handleActivity

    );

    document.removeEventListener(

        "visibilitychange",

        handleVisibilityChange

    );

    window.removeEventListener(

        "pagehide",

        handlePageHide

    );

    window.removeEventListener(

        "pageshow",

        handlePageShow

    );

    listeners.clear();

    initialized = false;

}
