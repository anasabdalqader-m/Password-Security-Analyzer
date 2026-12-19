
/* ==========================================
   Password Wall - Offline Edition
   Secure Password Generator
========================================== */

import {
    MIN_LENGTH,
    MAX_GENERATION_LENGTH,
    MAXIMUM_SECURITY_LENGTH,

    UPPERCASE,
    LOWERCASE,
    DIGITS,
    SYMBOLS

} from "./constants.js";

import {
    analyzePassword
} from "./analyzer.js";


/* ==========================================
   Generator Configuration
========================================== */

export const MODE_CUSTOM = "custom";

export const MODE_MAXIMUM = "maximum";

export const MAX_ATTEMPTS = 10000;

export const MAXIMUM_SECURITY_SCORE = 100;

export const SUPPORTED_MODES = Object.freeze([
    MODE_CUSTOM,
    MODE_MAXIMUM
]);


/* ==========================================
   Settings Validation
========================================== */

export function validateSettings(
    length,
    uppercase,
    lowercase,
    numbers,
    symbols,
    mode
) {

    if (!SUPPORTED_MODES.includes(mode)) {

        throw new Error(
            "Invalid generation mode."
        );

    }

    if (!Number.isInteger(length)) {

        throw new TypeError(
            "Length must be an integer."
        );

    }

    if (
        length < MIN_LENGTH
        || length > MAX_GENERATION_LENGTH
    ) {

        throw new RangeError(
            "Password length must be between 8 and 24."
        );

    }

    const options = [
        uppercase,
        lowercase,
        numbers,
        symbols
    ];

    if (
        !options.every(
            option => typeof option === "boolean"
        )
    ) {

        throw new TypeError(
            "Invalid character options."
        );

    }

    if (!options.some(Boolean)) {

        throw new Error(
            "Select at least one character type."
        );

    }

    if (mode === MODE_MAXIMUM) {

        if (length < MAXIMUM_SECURITY_LENGTH) {

            throw new RangeError(
                "Maximum Security Mode requires between 20 and 24 characters."
            );

        }

        if (!options.every(Boolean)) {

            throw new Error(
                "Maximum Security Mode requires all character types."
            );

        }

    }

}


/* ==========================================
   Build Character Groups
========================================== */

export function buildCharacterGroups(
    uppercase,
    lowercase,
    numbers,
    symbols
) {

    const groups = [];

    if (uppercase) groups.push(UPPERCASE);

    if (lowercase) groups.push(LOWERCASE);

    if (numbers) groups.push(DIGITS);

    if (symbols) groups.push(SYMBOLS);

    return groups;

}


/* ==========================================
   Secure Random Index
   Rejection Sampling
========================================== */

export function secureRandomIndex(max) {

    if (
        !Number.isInteger(max)
        || max < 1
        || max > 256
    ) {

        throw new RangeError(
            "Invalid random index limit."
        );

    }

    if (
        !globalThis.crypto
        || typeof globalThis.crypto.getRandomValues
            !== "function"
    ) {

        throw new Error(
            "Secure random generator is unavailable."
        );

    }

    const buffer = new Uint8Array(1);

    const limit =
        256 - (256 % max);

    let value;

    do {

        globalThis.crypto.getRandomValues(buffer);

        value = buffer[0];

    } while (value >= limit);

    return value % max;

}


/* ==========================================
   Generate Password Candidate
========================================== */

export function generateCandidate(
    length,
    characterPool
) {

    if (
        !Number.isInteger(length)
        || length < MIN_LENGTH
        || length > MAX_GENERATION_LENGTH
    ) {

        throw new RangeError(
            "Invalid candidate length."
        );

    }

    if (
        typeof characterPool !== "string"
        || characterPool.length === 0
        || characterPool.length > 256
    ) {

        throw new Error(
            "Invalid character pool."
        );

    }

    let password = "";

    for (let index = 0; index < length; index++) {

        const randomIndex =
            secureRandomIndex(characterPool.length);

        password += characterPool[randomIndex];

    }

    return password;

}


/* ==========================================
   Required Character Groups
========================================== */

export function containsRequiredGroups(
    password,
    characterGroups
) {

    return characterGroups.every(group =>

        [...password].some(character =>

            group.includes(character)

        )

    );

}


/* ==========================================
   Security Requirements
========================================== */

export function meetsSecurityRequirements(
    analysis,
    mode
) {

    if (mode === MODE_MAXIMUM) {

        return (
            analysis.score === MAXIMUM_SECURITY_SCORE

            && analysis.length >= MAXIMUM_SECURITY_LENGTH

            && Object.values(analysis.checks)
                .every(Boolean)
        );

    }

    return true;

}


/* ==========================================
   Main Password Generator
========================================== */

export function generatePassword({

    length = 16,

    uppercase = true,

    lowercase = true,

    numbers = true,

    symbols = true,

    mode = MODE_CUSTOM,

    returnDetails = false

} = {}) {

    validateSettings(
        length,
        uppercase,
        lowercase,
        numbers,
        symbols,
        mode
    );

    if (typeof returnDetails !== "boolean") {

        throw new TypeError(
            "Invalid return details option."
        );

    }


    /* ======================================
       Build Character Pool
    ====================================== */

    const characterGroups =
        buildCharacterGroups(
            uppercase,
            lowercase,
            numbers,
            symbols
        );

    const characterPool =
        characterGroups.join("");


    /* ======================================
       Generation Loop
    ====================================== */

    for (
        let attempt = 0;
        attempt < MAX_ATTEMPTS;
        attempt++
    ) {

        const password =
            generateCandidate(
                length,
                characterPool
            );


        /* Required Characters */

        if (
            !containsRequiredGroups(
                password,
                characterGroups
            )
        ) {

            continue;

        }


        /* Password Analysis */

        const analysis =
            analyzePassword(password);


        /* Security Validation */

        if (
            !meetsSecurityRequirements(
                analysis,
                mode
            )
        ) {

            continue;

        }


        /* Return Result */

        if (returnDetails) {

            return {

                password,

                length: analysis.length,

                score: analysis.score,

                strength: analysis.strength,

                entropy: analysis.entropy,

                mode,

                checks: analysis.checks,

                suggestions: analysis.suggestions,

                advanced_checks:
                    analysis.advanced_checks

            };

        }

        return password;

    }


    /* ======================================
       Generation Failure
    ====================================== */

    throw new Error(
        "Unable to generate a password that meets the selected requirements."
    );

}
