
/* ==========================================
   Password Wall - Offline Edition
   Password Analysis Engine
========================================== */

import {
    MIN_LENGTH,
    RECOMMENDED_LENGTH,
    MAXIMUM_SECURITY_LENGTH,
    MAX_ANALYSIS_LENGTH,

    UPPERCASE,
    LOWERCASE,
    DIGITS,
    SYMBOLS,

    COMMON_PASSWORDS,
    LEET_TRANSLATION,
    SEQUENCE_PATTERNS

} from "./constants.js";


/* ==========================================
   Text Normalization
========================================== */

function normalizePassword(password) {

    return password
        .toLowerCase()
        .replace(/ß/g, "ss")
        .replace(/ς/g, "σ")
        .replace(/ſ/g, "s");

}


/* ==========================================
   Common Password Detection
========================================== */

export function isCommonPassword(password) {

    const normalized =
        normalizePassword(password);

    const translated = [...normalized]
        .map(character =>
            LEET_TRANSLATION[character]
            ?? character
        )
        .join("");

    return COMMON_PASSWORDS.some(common =>

        normalized.includes(common)
        || translated.includes(common)

    );

}


/* ==========================================
   Sequence Detection
========================================== */

export function hasSequence(password) {

    const normalized =
        normalizePassword(password);

    return SEQUENCE_PATTERNS.some(pattern =>

        normalized.includes(pattern)

    );

}


/* ==========================================
   Repeated Character Detection
========================================== */

export function hasRepeatedCharacters(password) {

    return /(.)\1{2,}/su.test(

        normalizePassword(password)

    );

}


/* ==========================================
   Repeated Pattern Detection
========================================== */

export function hasRepeatedPatterns(password) {

    return /(.{2,8})\1+/su.test(

        normalizePassword(password)

    );

}


/* ==========================================
   Year Pattern Detection
========================================== */

export function hasYearPattern(password) {

    return /(?:^|[^0-9])(?:19[0-9]{2}|20[0-9]{2})(?![0-9])/
        .test(password);

}


/* ==========================================
   Character Diversity
========================================== */

export function calculateDiversity(password) {

    const characters = [...password];

    if (characters.length === 0) {

        return 0;

    }

    const uniqueCharacters =
        new Set(characters).size;

    return Number(

        (
            uniqueCharacters
            / characters.length
        ).toFixed(4)

    );

}


/* ==========================================
   Estimated Password Entropy
========================================== */

export function calculateEntropy(password) {

    const characters = [...password];

    if (characters.length === 0) {

        return 0;

    }

    let poolSize = 0;

    if (characters.some(c => UPPERCASE.includes(c))) {

        poolSize += 26;

    }

    if (characters.some(c => LOWERCASE.includes(c))) {

        poolSize += 26;

    }

    if (characters.some(c => DIGITS.includes(c))) {

        poolSize += 10;

    }

    if (characters.some(c => SYMBOLS.includes(c))) {

        poolSize += 32;

    }

    if (password.includes(" ")) {

        poolSize += 1;

    }

    const knownCharacters =
        UPPERCASE
        + LOWERCASE
        + DIGITS
        + SYMBOLS
        + " ";

    const otherCharacters = new Set(

        characters.filter(character =>

            !knownCharacters.includes(character)

        )

    );

    poolSize += otherCharacters.size;

    if (poolSize <= 1) {

        return 0;

    }

    const entropy =
        characters.length * Math.log2(poolSize);

    return Number(entropy.toFixed(2));

}


/* ==========================================
   Length Score
========================================== */

export function calculateLengthScore(length) {

    if (length >= 20) return 60;

    if (length >= 16) return 50;

    if (length >= 12) return 40;

    if (length >= 10) return 25;

    if (length >= 8) return 15;

    return 0;

}


/* ==========================================
   Strength Classification
========================================== */

export function classifyStrength(score) {

    if (score >= 90) return "Very Strong";

    if (score >= 75) return "Strong";

    if (score >= 60) return "Medium";

    if (score >= 40) return "Weak";

    return "Very Weak";

}


/* ==========================================
   Main Password Analyzer
========================================== */

export function analyzePassword(password) {

    if (typeof password !== "string") {

        throw new TypeError(
            "Password must be a string."
        );

    }

    const characters = [...password];

    const length = characters.length;

    if (length > MAX_ANALYSIS_LENGTH) {

        throw new RangeError(
            "Password exceeds the analysis limit."
        );

    }


    /* ======================================
       Character Analysis
    ====================================== */

    const hasUppercase =
        characters.some(c => /\p{Uppercase}/u.test(c));

    const hasLowercase =
        characters.some(c => /\p{Lowercase}/u.test(c));

    const hasDigit =
        characters.some(c =>
            /\p{Nd}/u.test(c)
            || /[²³¹⁰⁴⁵⁶⁷⁸⁹₀-₉]/u.test(c)
        );

    const hasSpecial =
        characters.some(c =>

            !/[\p{L}\p{N}\p{White_Space}\p{C}\p{Z}]/u
                .test(c)

        );


    /* ======================================
       Pattern Analysis
    ====================================== */

    const commonPassword =
        isCommonPassword(password);

    const sequentialPattern =
        hasSequence(password);

    const repeatedCharacters =
        hasRepeatedCharacters(password);

    const repeatedPatterns =
        hasRepeatedPatterns(password);

    const yearPattern =
        hasYearPattern(password);

    const diversity =
        calculateDiversity(password);

    const entropy =
        calculateEntropy(password);


    /* ======================================
       Security Checks
    ====================================== */

    const checks = {

        length: length >= MIN_LENGTH,

        uppercase: hasUppercase,

        lowercase: hasLowercase,

        digit: hasDigit,

        special: hasSpecial,

        not_common:
            length > 0 && !commonPassword,

        no_sequence:
            length > 0 && !sequentialPattern,

        no_repetition:
            length > 0
            && !repeatedCharacters
            && !repeatedPatterns

    };


    /* ======================================
       Base Security Score
    ====================================== */

    let score =
        calculateLengthScore(length);

    const suggestions = [];


    /* ======================================
       Length Recommendations
    ====================================== */

    if (length < MIN_LENGTH) {

        suggestions.push(
            "Use at least 8 characters."
        );

    } else if (length < RECOMMENDED_LENGTH) {

        suggestions.push(
            "Use at least 16 characters for stronger security."
        );

    } else if (length < MAXIMUM_SECURITY_LENGTH) {

        suggestions.push(
            "Consider 20 or more characters for maximum analyzer score."
        );

    }


    /* ======================================
       Character Type Scores
    ====================================== */

    if (hasUppercase) {

        score += 10;

    } else {

        suggestions.push(
            "Consider adding uppercase letters."
        );

    }


    if (hasLowercase) {

        score += 10;

    } else {

        suggestions.push(
            "Consider adding lowercase letters."
        );

    }


    if (hasDigit) {

        score += 10;

    } else {

        suggestions.push(
            "Consider adding numbers."
        );

    }


    if (hasSpecial) {

        score += 10;

    } else {

        suggestions.push(
            "Consider adding special characters."
        );

    }


    /* ======================================
       Common Password Penalty
    ====================================== */

    if (commonPassword) {

        score -= 40;

        suggestions.push(
            "Avoid common passwords and predictable words."
        );

    }


    /* ======================================
       Sequence Penalty
    ====================================== */

    if (sequentialPattern) {

        score -= 20;

        suggestions.push(
            "Avoid predictable character sequences."
        );

    }


    /* ======================================
       Repetition Penalty
    ====================================== */

    if (repeatedCharacters || repeatedPatterns) {

        score -= 20;

        suggestions.push(
            "Avoid repeated characters and repeated patterns."
        );

    }


    /* ======================================
       Year Pattern Penalty
    ====================================== */

    if (yearPattern) {

        score -= 10;

        suggestions.push(
            "Avoid predictable years and date patterns."
        );

    }


    /* ======================================
       Low Diversity Penalty
    ====================================== */

    if (length >= 8 && diversity < 0.40) {

        score -= 15;

        suggestions.push(
            "Increase the variety of unique characters."
        );

    }


    /* ======================================
       Security Score Limits
    ====================================== */

    score = Math.max(
        0,
        Math.min(score, 100)
    );


    if (length === 0) {

        score = 0;

    } else if (length < 8) {

        score = Math.min(score, 25);

    } else if (length < 12) {

        score = Math.min(score, 59);

    } else if (length < 16) {

        score = Math.min(score, 79);

    }


    if (commonPassword) {

        score = Math.min(score, 39);

    }


    if (length >= 8 && diversity < 0.25) {

        score = Math.min(score, 39);

    }


    /* ======================================
       Password Strength
    ====================================== */

    const strength =
        classifyStrength(score);


    /* ======================================
       Return Analysis Results
    ====================================== */

    return {

        length,

        score,

        strength,

        entropy,

        checks,

        suggestions,

        advanced_checks: {

            no_common_password:
                !commonPassword,

            no_sequence:
                !sequentialPattern,

            no_repeated_characters:
                !repeatedCharacters,

            no_repeated_patterns:
                !repeatedPatterns,

            no_year_pattern:
                !yearPattern,

            character_diversity:
                diversity,

            unique_characters:
                new Set(characters).size

        }

    };

}
