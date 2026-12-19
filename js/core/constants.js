
/* ==========================================
   Password Wall - Offline Edition
   Analyzer Configuration
========================================== */

export const MIN_LENGTH = 8;

export const RECOMMENDED_LENGTH = 16;

export const MAXIMUM_SECURITY_LENGTH = 20;

export const MAX_ANALYSIS_LENGTH = 1024;

export const MAX_GENERATION_LENGTH = 24;


/* ==========================================
   Character Groups
========================================== */

export const UPPERCASE =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

export const LOWERCASE =
    "abcdefghijklmnopqrstuvwxyz";

export const DIGITS =
    "0123456789";

export const SYMBOLS =
    "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";


/* ==========================================
   Common Passwords
========================================== */

export const COMMON_PASSWORDS = Object.freeze([

    "password",
    "123456",
    "12345678",
    "123456789",
    "qwerty",
    "admin",
    "administrator",
    "welcome",
    "iloveyou",
    "letmein",
    "abc123",
    "football",
    "monkey",
    "dragon",
    "master",
    "login",
    "pass123",
    "000000",
    "111111",
    "password123",
    "123123",
    "123321",
    "654321",
    "qwerty123",
    "asdfgh",
    "zxcvbn",
    "computer",
    "internet",
    "security",
    "changeme",
    "default",
    "superman",
    "batman",
    "princess",
    "sunshine",
    "trustno1",
    "secret",
    "access",
    "root",
    "guest",
    "test123",
    "user123"

]);


/* ==========================================
   Common Substitution Patterns
========================================== */

export const LEET_TRANSLATION = Object.freeze({

    "@": "a",
    "4": "a",
    "3": "e",
    "1": "i",
    "!": "i",
    "0": "o",
    "$": "s",
    "5": "s",
    "7": "t"

});


/* ==========================================
   Sequential Patterns
========================================== */

export const SEQUENCES = Object.freeze([

    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "147258369",
    "159357"

]);


/* ==========================================
   Build Sequence Patterns
========================================== */

const patterns = new Set();

for (const sequence of SEQUENCES) {

    for (
        let index = 0;
        index < sequence.length - 3;
        index++
    ) {

        const pattern =
            sequence.slice(index, index + 4);

        patterns.add(pattern);

        patterns.add(
            [...pattern].reverse().join("")
        );

    }

}

export const SEQUENCE_PATTERNS =
    Object.freeze([...patterns]);
