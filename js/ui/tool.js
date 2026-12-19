
/* ==========================================
   Password Wall - Offline Edition
   Password Tool Controller
========================================== */

import {
    analyzePassword
} from "../core/analyzer.js";

import {
    MODE_CUSTOM,
    MODE_MAXIMUM
} from "../core/generator.js";

import {
    generateUniquePassword
} from "../storage/history.js";


/* ==========================================
   Configuration
========================================== */

const CONFIG = Object.freeze({

    analysisLimit: 1024,

    analysisDelay: 300,

    customMinLength: 8,

    maximumMinLength: 20,

    maxLength: 24,

    checkKeys: Object.freeze([
        "length",
        "uppercase",
        "lowercase",
        "digit",
        "special",
        "not_common",
        "no_sequence",
        "no_repetition"
    ]),

    scoreClasses: Object.freeze([
        "score-very-strong",
        "score-strong",
        "score-medium",
        "score-weak",
        "score-very-weak"
    ])

});


/* ==========================================
   Tool State
========================================== */

const state = {

    initialized: false,

    mode: MODE_MAXIMUM,

    maximumLength: 24,

    customLength: 16,

    analysisTimer: null,

    generating: false,

    customOptions: {

        uppercase: true,

        lowercase: true,

        numbers: true,

        symbols: true

    }

};


/* ==========================================
   DOM Elements
========================================== */

const getElement = id =>
    document.getElementById(id);

const elements = {

    password: getElement("password"),

    togglePassword: getElement("togglePassword"),

    copyPassword: getElement("copyPassword"),

    analyzeBtn: getElement("analyzeBtn"),

    generateBtn: getElement("generateBtn"),

    errorMessage: getElement("errorMessage"),

    generatorMessage: getElement("generatorMessage"),

    maximumMode: getElement("maximumMode"),

    customMode: getElement("customMode"),

    modeDescription: getElement("modeDescription"),

    passwordLength: getElement("passwordLength"),

    lengthValue: getElement("lengthValue"),

    minimumLengthLabel: getElement("minimumLengthLabel"),

    middleLengthLabel: getElement("middleLengthLabel"),

    maximumLengthLabel: getElement("maximumLengthLabel"),

    maximumModeNote: getElement("maximumModeNote"),

    characterOptions: getElement("characterOptions"),

    includeUppercase: getElement("includeUppercase"),

    includeLowercase: getElement("includeLowercase"),

    includeNumbers: getElement("includeNumbers"),

    includeSymbols: getElement("includeSymbols"),

    resultsSection: getElement("resultsSection"),

    resultSource: getElement("resultSource"),

    scoreRing: getElement("scoreRing"),

    score: getElement("score"),

    strength: getElement("strength"),

    length: getElement("length"),

    entropy: getElement("entropy"),

    passedChecks: getElement("passedChecks"),

    recommendations: getElement("recommendations"),

    suggestionsList: getElement("suggestionsList"),

    saveToVault: getElement("saveToVault")

};


/* ==========================================
   Status Messages
========================================== */

function clearMessages() {

    elements.errorMessage.textContent = "";

    elements.errorMessage.hidden = true;

    elements.generatorMessage.textContent = "";

    elements.generatorMessage.hidden = true;

}


function showError(message) {

    clearMessages();

    elements.errorMessage.textContent = message;

    elements.errorMessage.hidden = false;

}


function showSuccess(message) {

    clearMessages();

    elements.generatorMessage.textContent = message;

    elements.generatorMessage.hidden = false;

}


/* ==========================================
   Password Visibility
========================================== */

function hidePassword() {

    elements.password.type = "password";

    elements.togglePassword.setAttribute(
        "aria-pressed",
        "false"
    );

    elements.togglePassword.setAttribute(
        "aria-label",
        "Show password"
    );

    elements.togglePassword.title =
        "Show password";

}


function togglePasswordVisibility() {

    const visible =
        elements.password.type === "text";

    if (visible) {

        hidePassword();

        return;

    }

    elements.password.type = "text";

    elements.togglePassword.setAttribute(
        "aria-pressed",
        "true"
    );

    elements.togglePassword.setAttribute(
        "aria-label",
        "Hide password"
    );

    elements.togglePassword.title =
        "Hide password";

}


/* ==========================================
   Clipboard
========================================== */


let clipboardOperation = 0;

let generationOperation = 0;

function invalidateGeneration() {
    generationOperation++;
}


function invalidateClipboardOperation() {

    clipboardOperation++;
}


function isToolVisible() {

    const screen = document.getElementById(
        "toolScreen"
    );

    return (
        screen !== null
        && !screen.hidden
        && !document.hidden
    );
}


async function copyPassword() {

    if (!isToolVisible()) return;

    let password = elements.password.value;

    if (!password) {

        showError("No password to copy.");

        return;
    }

    if (
        !window.isSecureContext
        || !navigator.clipboard
        || typeof navigator.clipboard.writeText
            !== "function"
    ) {

        showError(
            "Secure clipboard access is unavailable."
        );

        return;
    }

    const operation = ++clipboardOperation;

    function isCurrent() {

        return (
            operation === clipboardOperation
            && isToolVisible()
            && elements.password.value === password
        );
    }

    try {

        await navigator.clipboard.writeText(
            password
        );

        if (!isCurrent()) return;

        showSuccess(
            "Password copied. Clear your clipboard after use."
        );

    } catch {

        if (!isCurrent()) return;

        showError(
            "Unable to copy the password."
        );

    } finally {

        password = null;
    }
}


/* ==========================================
   Generation Options
========================================== */

function readCustomOptions() {

    invalidateGeneration();

    state.customOptions = {

        uppercase:
            elements.includeUppercase.checked,

        lowercase:
            elements.includeLowercase.checked,

        numbers:
            elements.includeNumbers.checked,

        symbols:
            elements.includeSymbols.checked

    };

}


function restoreCustomOptions() {

    elements.includeUppercase.checked =
        state.customOptions.uppercase;

    elements.includeLowercase.checked =
        state.customOptions.lowercase;

    elements.includeNumbers.checked =
        state.customOptions.numbers;

    elements.includeSymbols.checked =
        state.customOptions.symbols;

}


/* ==========================================
   Length Control
========================================== */

function updateLengthDisplay() {

    invalidateGeneration();

    const length =
        Number(elements.passwordLength.value);

    elements.lengthValue.textContent =
        String(length);

    if (state.mode === MODE_MAXIMUM) {

        state.maximumLength = length;

    } else {

        state.customLength = length;

    }

}


/* ==========================================
   Generation Mode
========================================== */

function setMode(mode) {

    invalidateGeneration();

    if (
        mode !== MODE_CUSTOM
        && mode !== MODE_MAXIMUM
    ) {

        return;

    }

    if (state.mode === MODE_CUSTOM) {

        readCustomOptions();

    }

    state.mode = mode;

    const maximum =
        mode === MODE_MAXIMUM;

    elements.maximumMode.classList.toggle(
        "active-mode",
        maximum
    );

    elements.customMode.classList.toggle(
        "active-mode",
        !maximum
    );

    elements.maximumMode.setAttribute(
        "aria-pressed",
        String(maximum)
    );

    elements.customMode.setAttribute(
        "aria-pressed",
        String(!maximum)
    );

    elements.passwordLength.min =
        maximum
            ? String(CONFIG.maximumMinLength)
            : String(CONFIG.customMinLength);

    elements.passwordLength.max =
        String(CONFIG.maxLength);

    elements.passwordLength.value =

        maximum

            ? String(state.maximumLength)

            : String(state.customLength);

    elements.minimumLengthLabel.textContent =
        maximum ? "20" : "8";

    elements.middleLengthLabel.textContent =
        maximum ? "22" : "16";

    elements.maximumLengthLabel.textContent =
        "24";

    elements.maximumModeNote.hidden =
        !maximum;

    elements.characterOptions.hidden =
        maximum;

    elements.characterOptions.disabled =
        maximum;

    if (maximum) {

        elements.includeUppercase.checked = true;

        elements.includeLowercase.checked = true;

        elements.includeNumbers.checked = true;

        elements.includeSymbols.checked = true;

        elements.modeDescription.textContent =
            "Generate passwords that achieve the maximum analyzer score.";

    } else {

        restoreCustomOptions();

        elements.modeDescription.textContent =
            "Customize password length and character types.";

    }

    updateLengthDisplay();

    clearMessages();

}


/* ==========================================
   Score Classification
========================================== */

function getScoreClass(score) {

    if (score >= 90) {

        return "score-very-strong";

    }

    if (score >= 75) {

        return "score-strong";

    }

    if (score >= 60) {

        return "score-medium";

    }

    if (score >= 40) {

        return "score-weak";

    }

    return "score-very-weak";

}


/* ==========================================
   Validate Analysis Result
========================================== */

function validateAnalysis(result) {

    if (!result || typeof result !== "object") {

        throw new Error(
            "Invalid analysis result."
        );

    }

    if (
        !Number.isInteger(result.score)
        || result.score < 0
        || result.score > 100
    ) {

        throw new Error(
            "Invalid security score."
        );

    }

    if (
        !Number.isInteger(result.length)
        || result.length < 0
        || result.length > CONFIG.analysisLimit
    ) {

        throw new Error(
            "Invalid password length."
        );

    }

    if (
        !Number.isFinite(result.entropy)
        || result.entropy < 0
    ) {

        throw new Error(
            "Invalid entropy value."
        );

    }

    if (
        typeof result.strength !== "string"
        || !Array.isArray(result.suggestions)
        || !result.suggestions.every(
            item => typeof item === "string"
        )
    ) {

        throw new Error(
            "Invalid analysis details."
        );

    }

    if (
        !result.checks
        || Object.keys(result.checks).length !== 8
        || !CONFIG.checkKeys.every(
            key => typeof result.checks[key]
                === "boolean"
        )
    ) {

        throw new Error(
            "Invalid security checks."
        );

    }

}


/* ==========================================
   Render Security Checks
========================================== */

function renderChecks(checks) {

    let passed = 0;

    CONFIG.checkKeys.forEach(key => {

        const item =
            getElement(`check-${key}`);

        const icon =
            item.querySelector(".check-icon");

        const success =
            checks[key] === true;

        item.classList.toggle(
            "passed",
            success
        );

        item.classList.toggle(
            "failed",
            !success
        );

        icon.textContent =
            success ? "✓" : "✕";

        if (success) {

            passed++;

        }

    });

    elements.passedChecks.textContent =
        `${passed}/8`;

}


/* ==========================================
   Render Recommendations
========================================== */

function renderRecommendations(suggestions) {

    elements.suggestionsList.replaceChildren();

    suggestions.forEach(suggestion => {

        const item =
            document.createElement("li");

        item.textContent = suggestion;

        elements.suggestionsList.appendChild(
            item
        );

    });

    elements.recommendations.hidden =
        suggestions.length === 0;

    elements.recommendations.open = false;

}


/* ==========================================
   Render Analysis Results
========================================== */

function renderAnalysis(
    result,
    source = "Analysis"
) {

    validateAnalysis(result);

    elements.resultsSection.classList.remove(
        ...CONFIG.scoreClasses
    );

    elements.resultsSection.classList.add(
        getScoreClass(result.score)
    );

    elements.resultSource.textContent =
        source;

    elements.score.textContent =
        String(result.score);

    elements.strength.textContent =
        result.strength;

    elements.length.textContent =
        String(result.length);

    elements.entropy.textContent =
        result.entropy.toFixed(2);

    renderChecks(result.checks);

    renderRecommendations(
        result.suggestions
    );

    elements.resultsSection.hidden = false;

    elements.scoreRing.setAttribute(
        "stroke-dashoffset",
        String(100 - result.score)
    );

    elements.saveToVault.disabled =
        elements.password.value.length === 0;

}


/* ==========================================
   Clear Results
========================================== */

function clearResults() {

    elements.resultsSection.hidden = true;

    elements.score.textContent = "0";

    elements.strength.textContent =
        "Not Analyzed";

    elements.length.textContent = "0";

    elements.entropy.textContent = "0";

    elements.passedChecks.textContent = "0/8";

    elements.scoreRing.setAttribute(
        "stroke-dashoffset",
        "100"
    );

    elements.suggestionsList.replaceChildren();

    elements.recommendations.hidden = true;

    elements.saveToVault.disabled = true;

}


/* ==========================================
   Cancel Scheduled Analysis
========================================== */

function cancelScheduledAnalysis() {

    if (state.analysisTimer !== null) {

        clearTimeout(
            state.analysisTimer
        );

        state.analysisTimer = null;

    }

}


/* ==========================================
   Analyze Current Password
========================================== */

function analyzeCurrentPassword(
    showEmptyError = true
) {

    if (state.generating || !isToolVisible()) {
        return;
    }

    cancelScheduledAnalysis();

    clearMessages();

    const password =
        elements.password.value;

    if (!password) {

        clearResults();

        if (showEmptyError) {

            showError(
                "Enter a password first."
            );

        }

        return;

    }

    if (
        [...password].length
        > CONFIG.analysisLimit
    ) {

        clearResults();

        showError(
            "Password exceeds the analysis limit."
        );

        return;

    }

    try {

        const result =
            analyzePassword(password);

        renderAnalysis(
            result,
            "Analysis"
        );

    } catch {

        clearResults();

        showError(
            "Unable to analyze the password."
        );

    }

}


/* ==========================================
   Automatic Password Analysis
========================================== */

function handlePasswordInput() {

    invalidateGeneration();

    invalidateClipboardOperation();

    cancelScheduledAnalysis();

    clearMessages();

    clearResults();

    const hasPassword =
        elements.password.value.length > 0;

    elements.copyPassword.disabled =
        !hasPassword;

    if (!hasPassword) {

        return;

    }

    state.analysisTimer = setTimeout(

        () => {

            state.analysisTimer = null;

            analyzeCurrentPassword(false);

        },

        CONFIG.analysisDelay

    );

}


/* ==========================================
   Generate Password
========================================== */

async function generateNewPassword() {

    if (state.generating || !isToolVisible()) {

        return;

    }

    cancelScheduledAnalysis();

    clearMessages();

    const maximum =
        state.mode === MODE_MAXIMUM;

    const options = {

        length:
            Number(elements.passwordLength.value),

        uppercase:
            maximum || elements.includeUppercase.checked,

        lowercase:
            maximum || elements.includeLowercase.checked,

        numbers:
            maximum || elements.includeNumbers.checked,

        symbols:
            maximum || elements.includeSymbols.checked,

        mode:
            state.mode,

        returnDetails:
            true

    };

    if (
        !options.uppercase
        && !options.lowercase
        && !options.numbers
        && !options.symbols
    ) {

        showError(
            "Select at least one character type."
        );

        return;

    }

    clearToolPassword();

    const token = ++generationOperation;

    const isCurrent = () => (
        token === generationOperation &&
        isToolVisible()
    );

    state.generating = true;

    elements.password.readOnly = true;
    elements.maximumMode.disabled = true;
    elements.customMode.disabled = true;
    elements.passwordLength.disabled = true;
    elements.characterOptions.disabled = true;
    elements.togglePassword.disabled = true;

    const originalLabel =
        elements.generateBtn.textContent;

    elements.generateBtn.textContent =
        "Generating...";

    elements.generateBtn.disabled = true;

    elements.analyzeBtn.disabled = true;

    try {

        const result =
            await generateUniquePassword(options);

        if (!isCurrent()) {
            return;
        }

        validateAnalysis(result);

        if (
            typeof result.password !== "string"
            || [...result.password].length
                !== options.length
            || result.length !== options.length
            || result.mode !== options.mode
        ) {

            throw new Error(
                "Invalid generated password."
            );

        }

        if (
            maximum
            && (
                result.score !== 100
                || !CONFIG.checkKeys.every(
                    key => result.checks[key]
                )
            )
        ) {

            throw new Error(
                "Maximum security requirements failed."
            );

        }

        hidePassword();

        elements.password.value =
            result.password;

        elements.copyPassword.disabled =
            false;

        renderAnalysis(

            result,

            maximum

                ? "Maximum Security"

                : "Custom Generation"

        );

        showSuccess(
            "Unique password generated and registered locally."
        );

    } catch {

        if (isCurrent()) {

            clearToolPassword();

            showError(
                "Unable to generate and register a unique password."
            );
        }

    } finally {

        state.generating = false;

        elements.password.readOnly = false;
        elements.maximumMode.disabled = false;
        elements.customMode.disabled = false;
        elements.passwordLength.disabled = false;

        elements.characterOptions.disabled =
            state.mode === MODE_MAXIMUM;

        elements.togglePassword.disabled = false;

        elements.generateBtn.textContent =
            originalLabel;

        elements.generateBtn.disabled = false;

        elements.analyzeBtn.disabled = false;

    }

}


/* ==========================================
   Event Listeners
========================================== */

function initializeEvents() {

    elements.togglePassword.addEventListener(
        "click",
        togglePasswordVisibility
    );

    elements.copyPassword.addEventListener(
        "click",
        copyPassword
    );

    elements.analyzeBtn.addEventListener(
        "click",
        () => analyzeCurrentPassword(true)
    );

    elements.generateBtn.addEventListener(
        "click",
        generateNewPassword
    );

    elements.password.addEventListener(
        "input",
        handlePasswordInput
    );

    elements.password.addEventListener(

        "keydown",

        event => {

            if (event.key === "Enter") {

                event.preventDefault();

                analyzeCurrentPassword(true);

            }

        }

    );

    elements.maximumMode.addEventListener(
        "click",
        () => setMode(MODE_MAXIMUM)
    );

    elements.customMode.addEventListener(
        "click",
        () => setMode(MODE_CUSTOM)
    );

    elements.passwordLength.addEventListener(
        "input",
        updateLengthDisplay
    );

    [
        elements.includeUppercase,
        elements.includeLowercase,
        elements.includeNumbers,
        elements.includeSymbols

    ].forEach(element => {

        element.addEventListener(
            "change",
            readCustomOptions
        );

    });

    document.addEventListener(

        "visibilitychange",

        () => {

            if (document.hidden) {

                hidePassword();

            }

        }

    );

}


/* ==========================================
   Initialize Password Tool
========================================== */

export function clearToolPassword() {

    invalidateGeneration();

    invalidateClipboardOperation();

    cancelScheduledAnalysis();

    hidePassword();

    elements.password.value = "";

    elements.copyPassword.disabled = true;

    clearResults();

    clearMessages();
}


export function initializeTool(onSaveToVault) {

    if (state.initialized) {

        return;

    }

    Object.entries(elements).forEach(
        ([name, element]) => {

            if (!element) {

                throw new Error(
                    `Missing tool element: ${name}`
                );

            }

        }
    );

    initializeEvents();

    elements.saveToVault.addEventListener(
        "click",
        () => {

            if (
                state.generating
                || !isToolVisible()
                || elements.saveToVault.disabled
                || elements.resultsSection.hidden
                || document.hidden
            ) return;

            const password = elements.password.value;

            if (
                !password
                || [...password].length > CONFIG.analysisLimit
            ) {

                showError("No valid password to save.");

                return;
            }

            if (typeof onSaveToVault !== "function") {

                showError("Secure vault is unavailable.");

                return;
            }

            try {

                const accepted = onSaveToVault(password);

                if (accepted) {

                    clearToolPassword();

                } else {

                    showError(
                        "Unable to open the vault. Please try again."
                    );
                }

            } catch {

                showError(
                    "Unable to transfer the password."
                );
            }
        }
    );

    setMode(MODE_MAXIMUM);

    hidePassword();

    elements.password.value = "";

    elements.copyPassword.disabled = true;

    clearResults();

    state.initialized = true;

    console.info(
        "Password Wall Tool initialized."
    );

}
