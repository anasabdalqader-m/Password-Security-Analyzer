
/* ==========================================
   Password Wall - Offline Edition
   Application Controller
   Session & Privacy Integration
========================================== */

import {
    initializeTool,
    clearToolPassword
} from "./ui/tool.js";

import {
    initializePWA
} from "./pwa/registration.js";

import {
    initializeVault,
    transferPasswordToVault
} from "./ui/vault.js";

import {
    initializeSettings
} from "./ui/settings.js";

import {
    lockSession
} from "./security/session.js";


/* Application Configuration */

export const APP_CONFIG = Object.freeze({
    name: "Password Wall",
    edition: "Offline",
    version: "1.0.0",
    screens: Object.freeze([
        "tool",
        "vault",
        "settings"
    ])
});


/* Application State */

const appState = {
    activeScreen: "tool",
    initialized: false
};


/* DOM Elements */

const elements = {
    screens: {
        tool: document.getElementById("toolScreen"),
        vault: document.getElementById("vaultScreen"),
        settings: document.getElementById("settingsScreen")
    },

    navigation: document.querySelectorAll(".nav-button"),

    password: document.getElementById("password"),

    togglePassword: document.getElementById("togglePassword"),

    privacyStatus: document.getElementById("privacyStatus"),

    installationStatus: document.getElementById("installationStatus"),

    storageStatus: document.getElementById("storageStatus")
};


/* Hide Password */

function hidePassword() {
    elements.password.type = "password";

    elements.togglePassword.setAttribute(
        "aria-pressed", "false"
    );

    elements.togglePassword.setAttribute(
        "aria-label", "Show password"
    );

    elements.togglePassword.title = "Show password";
}


/* Clear Sensitive Tool Data */

function clearSensitiveToolData() {
    hidePassword();
    clearToolPassword();
}


/* Screen Navigation */

export function navigateTo(screenName) {

    if (!APP_CONFIG.screens.includes(screenName)) {
        return false;
    }

    const previousScreen = appState.activeScreen;

    hidePassword();

    if (
        appState.initialized
        && previousScreen === "tool"
        && screenName !== "tool"
    ) {
        clearSensitiveToolData();
    }

    Object.entries(elements.screens).forEach(
        ([name, screen]) => {

            const isActive = name === screenName;

            screen.hidden = !isActive;

            screen.classList.toggle(
                "active-screen",
                isActive
            );
        }
    );

    elements.navigation.forEach(button => {

        const isActive =
            button.dataset.screen === screenName;

        button.classList.toggle(
            "active-nav",
            isActive
        );

        if (isActive) {
            button.setAttribute(
                "aria-current", "page"
            );
        } else {
            button.removeAttribute("aria-current");
        }
    });

    appState.activeScreen = screenName;

    window.scrollTo({
        top: 0,
        behavior: "instant"
    });

    return true;
}


/* Get Active Screen */

export function getActiveScreen() {
    return appState.activeScreen;
}


/* Environment Security Checks */

export function checkEnvironment() {

    const secureContext =
        window.isSecureContext === true;

    const secureRandom =
        typeof globalThis.crypto !== "undefined"
        && typeof globalThis.crypto.getRandomValues
            === "function";

    const webCrypto =
        secureContext
        && typeof globalThis.crypto !== "undefined"
        && typeof globalThis.crypto.subtle
            !== "undefined";

    const indexedDBAvailable =
        typeof window.indexedDB !== "undefined";

    const serviceWorkerAvailable =
        secureContext
        && "serviceWorker" in navigator;

    return Object.freeze({
        secureContext,
        secureRandom,
        webCrypto,
        indexedDBAvailable,
        serviceWorkerAvailable
    });
}


/* Update Environment Status */

function updateEnvironmentStatus() {

    const environment = checkEnvironment();

    const statusContainer =
        elements.privacyStatus.closest(
            ".privacy-status"
        );

    if (
        environment.secureContext
        && environment.secureRandom
        && environment.webCrypto
    ) {
        elements.privacyStatus.textContent =
            "Local Processing";

        statusContainer.classList.remove(
            "status-warning"
        );

    } else {

        elements.privacyStatus.textContent =
            "Limited Security Environment";

        statusContainer.classList.add(
            "status-warning"
        );
    }

    elements.installationStatus.textContent =
        environment.serviceWorkerAvailable
            ? "Not Configured"
            : "Unavailable";

    elements.storageStatus.textContent =
        environment.indexedDBAvailable
        && environment.webCrypto
            ? "Not Initialized"
            : "Unavailable";
}


/* Navigation Events */

function initializeNavigation() {

    elements.navigation.forEach(button => {

        button.addEventListener("click", () => {
            navigateTo(button.dataset.screen);
        });
    });
}


/* Protect Application Privacy */

function protectApplicationPrivacy(reason) {

    try {
        clearSensitiveToolData();
    } finally {
        lockSession(reason);
    }
}


/* Privacy Events */

function initializePrivacyEvents() {

    document.addEventListener(
        "visibilitychange",
        () => {

            if (document.hidden) {
                protectApplicationPrivacy(
                    "visibility-hidden"
                );
            }
        }
    );

    window.addEventListener(
        "pagehide",
        () => {
            protectApplicationPrivacy("pagehide");
        }
    );

    window.addEventListener(
        "pageshow",
        event => {

            if (event.persisted) {
                protectApplicationPrivacy(
                    "page-restored"
                );
            }
        }
    );
}


/* Application Initialization */

function initializeApp() {

    if (appState.initialized) {
        return;
    }

    updateEnvironmentStatus();

    navigateTo("tool");


    /* Initialize Password Tool */

    initializeTool(password => {

        if (
            document.hidden
            || appState.activeScreen !== "tool"
        ) {
            return false;
        }

        if (!navigateTo("vault")) {
            return false;
        }

        let accepted = false;

        try {
            accepted = transferPasswordToVault(password);
            return accepted;

        } finally {

            if (!accepted) {
                navigateTo("tool");
            }
        }
    });


    /* Initialize Navigation */

    initializeNavigation();


    /* Initialize Privacy Events */

    initializePrivacyEvents();


    /* Initialize Secure Vault */

    void initializeVault().catch(() => {

        console.error(
            "[Password Wall] Vault initialization failed."
        );
    });


    /* Initialize Offline Engine */

    try {
        initializeSettings();
    } catch {
        console.error(
            "[Password Wall] Settings initialization failed."
        );
    }

    void initializePWA();


    /* Update Application State */

    appState.initialized = true;

    console.info(
        "Password Wall Offline initialized."
    );

    console.info(
        "Version:",
        APP_CONFIG.version
    );

    console.info(
        "Environment:",
        checkEnvironment()
    );
}


/* Start Application */

if (document.readyState === "loading") {

    document.addEventListener(
        "DOMContentLoaded",
        initializeApp,
        { once: true }
    );

} else {
    initializeApp();
}

