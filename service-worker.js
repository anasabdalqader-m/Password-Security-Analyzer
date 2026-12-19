
/* ==========================================
   Password Wall - Offline Edition
   Service Worker
   Stage 13.7.7 - Offline Cache Verification
========================================== */

const CACHE_VERSION = "1.0.1";

const APP_SCOPE = self.registration.scope;

const CACHE_PREFIX =
    `password-wall:${APP_SCOPE}:`;

const CACHE_NAME =
    `${CACHE_PREFIX}${CACHE_VERSION}`;


/* ==========================================
   Application Shell
========================================== */

const APP_FILES = Object.freeze([

    "./index.html",
    "./manifest.json",

    "./css/style.css",
    "./css/vault.css",

    "./js/app.js",

    "./js/core/constants.js",
    "./js/core/analyzer.js",
    "./js/core/generator.js",

    "./js/ui/tool.js",
    "./js/ui/vault.js",

    "./js/security/crypto.js",
    "./js/security/auth.js",
    "./js/security/session.js",

    "./js/storage/database.js",
    "./js/storage/vault.js",
    "./js/storage/backup.js",
    "./js/storage/history.js",
    "./js/ui/settings.js",

    "./js/pwa/registration.js",

    "./icons/icon-192.png",
    "./icons/icon-512.png",
    "./icons/icon-maskable-512.png",
    "./icons/apple-touch-icon.png"

]);


/* ==========================================
   Allowed Resource URLs
========================================== */

const APP_URLS = new Set(

    APP_FILES.map(
        file => new URL(file, APP_SCOPE).href
    )

);

const INDEX_URL = new URL(
    "./index.html",
    APP_SCOPE
).href;


/* ==========================================
   Allowed Content Types
========================================== */

const CONTENT_TYPES = Object.freeze({

    html: Object.freeze([
        "text/html"
    ]),

    css: Object.freeze([
        "text/css"
    ]),

    js: Object.freeze([
        "text/javascript",
        "application/javascript"
    ]),

    json: Object.freeze([
        "application/json",
        "application/manifest+json"
    ]),

    png: Object.freeze([
        "image/png"
    ])

});


/* ==========================================
   Resource Response Validation
========================================== */

function isValidResponse(response, url) {

    if (!response) {
        return false;
    }

    if (
        !response.ok
        || response.status !== 200
        || response.redirected
        || response.type === "opaque"
        || response.type === "opaqueredirect"
        || response.type === "error"
    ) {
        return false;
    }

    if (response.url !== url) {
        return false;
    }

    const pathname =
        new URL(url).pathname;

    const extension =
        pathname.split(".").pop().toLowerCase();

    const allowedTypes =
        CONTENT_TYPES[extension];

    if (!allowedTypes) {
        return false;
    }

    const contentType = (
        response.headers.get("Content-Type")
        || ""
    )
        .split(";")[0]
        .trim()
        .toLowerCase();

    return allowedTypes.includes(contentType);
}


/* ==========================================
   Cache Verification
========================================== */

async function verifyApplicationCache() {

    const cache = await caches.open(
        CACHE_NAME
    );

    const requests = await cache.keys();

    const storedURLs = new Set(

        requests.map(
            request => request.url
        )

    );

    const missingFiles = [];
    const invalidFiles = [];
    const unexpectedFiles = [];

    let cachedFiles = 0;
    let validFiles = 0;


    /* Detect Unexpected Resources */

    for (const request of requests) {

        if (
            request.method !== "GET"
            || !APP_URLS.has(request.url)
        ) {

            unexpectedFiles.push(
                request.url
            );
        }
    }


    /* Verify Required Resources */

    for (const url of APP_URLS) {

        if (!storedURLs.has(url)) {

            missingFiles.push(url);

            continue;
        }

        const response =
            await cache.match(url);

        if (!response) {

            missingFiles.push(url);

            continue;
        }

        cachedFiles++;

        if (!isValidResponse(response, url)) {

            invalidFiles.push(url);

            continue;
        }

        validFiles++;
    }


    /* Calculate Readiness */

    const ready = (

        cachedFiles === APP_URLS.size

        && validFiles === APP_URLS.size

        && requests.length === APP_URLS.size

        && missingFiles.length === 0

        && invalidFiles.length === 0

        && unexpectedFiles.length === 0

    );


    return {

        type: "OFFLINE_STATUS",

        ready,

        cachedFiles,

        validFiles,

        requiredFiles: APP_URLS.size,

        totalCacheEntries: requests.length,

        missingFiles: missingFiles.length,

        invalidFiles: invalidFiles.length,

        unexpectedFiles: unexpectedFiles.length,

        version: CACHE_VERSION

    };
}


/* ==========================================
   Installation
========================================== */

self.addEventListener("install", event => {

    event.waitUntil(

        (async () => {

            try {

                const cache =
                    await caches.open(CACHE_NAME);

                const requests = APP_FILES.map(

                    file => new Request(

                        new URL(file, APP_SCOPE),

                        {
                            cache: "reload",

                            credentials: "same-origin",

                            redirect: "error"
                        }

                    )

                );

                await cache.addAll(requests);


                /* Verify Before Activation */

                const result =
                    await verifyApplicationCache();

                if (!result.ready) {

                    throw new Error(
                        "Application cache validation failed."
                    );
                }

                console.info(
                    "[Password Wall] Application cached."
                );

                console.info(
                    "[Password Wall] Cache version:",
                    CACHE_VERSION
                );

                console.info(
                    "[Password Wall] Valid resources:",
                    result.validFiles
                );

            } catch {

                await caches.delete(CACHE_NAME);

                console.error(
                    "[Password Wall] Offline installation failed."
                );

                throw new Error(
                    "Offline installation failed."
                );
            }

        })()

    );

});


/* ==========================================
   Activation
========================================== */

self.addEventListener("activate", event => {

    event.waitUntil(

        (async () => {

            const result =
                await verifyApplicationCache();

            if (!result.ready) {

                throw new Error(
                    "Offline cache is incomplete."
                );
            }

            const cacheNames =
                await caches.keys();


            /* Remove Previous Application Caches */

            await Promise.all(

                cacheNames

                    .filter(name =>

                        name.startsWith(CACHE_PREFIX)

                        && name !== CACHE_NAME

                    )

                    .map(name =>
                        caches.delete(name)
                    )

            );


            /* Control Application Clients */

            await self.clients.claim();

            console.info(
                "[Password Wall] Offline engine active."
            );

        })()

    );

});


/* ==========================================
   Offline Error Response
========================================== */

function unavailableResponse() {

    return new Response(

        "Password Wall resources are unavailable.",

        {
            status: 503,

            headers: {

                "Content-Type":
                    "text/plain; charset=utf-8",

                "Cache-Control":
                    "no-store"

            }
        }

    );
}


/* ==========================================
   Cache First Strategy
========================================== */

async function serveApplicationFile(
    cacheKey
) {

    try {

        const cache =
            await caches.open(CACHE_NAME);

        const cachedResponse =
            await cache.match(cacheKey);


        /* Serve Valid Cached Resource */

        if (
            isValidResponse(
                cachedResponse,
                cacheKey
            )
        ) {

            return cachedResponse;
        }


        /* Network Fallback Without Runtime Caching */

        const response = await fetch(

            new Request(cacheKey, {

                cache: "no-store",

                credentials: "same-origin",

                redirect: "error"

            })

        );

        if (
            !isValidResponse(
                response,
                cacheKey
            )
        ) {

            return unavailableResponse();
        }

        return response;

    } catch {

        return unavailableResponse();
    }
}


/* ==========================================
   Application Navigation
========================================== */

function isApplicationNavigation(url) {

    const scopeURL =
        new URL(APP_SCOPE);

    const indexURL =
        new URL(INDEX_URL);

    return (

        url.origin === scopeURL.origin

        && (

            url.pathname === scopeURL.pathname

            || url.pathname === indexURL.pathname

        )

    );
}


/* ==========================================
   Request Handling
========================================== */

self.addEventListener("fetch", event => {

    const request = event.request;

    if (request.method !== "GET") {

        return;
    }

    const url = new URL(request.url);


    /* Ignore External Origins */

    if (url.origin !== self.location.origin) {

        return;
    }


    /* Application Navigation */

    if (request.mode === "navigate") {

        if (!isApplicationNavigation(url)) {

            return;
        }

        event.respondWith(

            serveApplicationFile(
                INDEX_URL
            )

        );

        return;
    }


    /* Allowlisted Static Resources Only */

    if (!APP_URLS.has(url.href)) {

        return;
    }


    event.respondWith(

        serveApplicationFile(
            url.href
        )

    );

});


/* ==========================================
   Offline Status Verification
========================================== */

self.addEventListener("message", event => {

    if (
        event.data?.type !== "CHECK_OFFLINE_STATUS"
    ) {

        return;
    }

    const port = event.ports[0];

    if (!port) {

        return;
    }

    event.waitUntil(

        (async () => {

            try {

                const result =
                    await verifyApplicationCache();

                port.postMessage(result);

            } catch {

                port.postMessage({

                    type: "OFFLINE_STATUS",

                    ready: false,

                    cachedFiles: 0,

                    validFiles: 0,

                    requiredFiles: APP_URLS.size,

                    totalCacheEntries: null,

                    missingFiles: null,

                    invalidFiles: null,

                    unexpectedFiles: null,

                    version: CACHE_VERSION

                });

            } finally {

                port.close();

            }

        })()

    );

});
