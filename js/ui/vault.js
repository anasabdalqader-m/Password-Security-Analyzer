
/* ==========================================
   Password Wall - Offline Edition
   Vault Authentication & Account Management
   Search, Copy & Reveal
========================================== */

import {
    AUTH_CONFIG,
    isVaultInitialized,
    createVault,
    unlockVault
} from "../security/auth.js";

import {
    startSession,
    lockSession,
    getSessionStatus,
    subscribeSession,
    initializeSessionManagement,
    assertSessionRevision
} from "../security/session.js";

import {
    VAULT_CONFIG,
    validateAccount,
    createAccount,
    getAccount,
    getAllAccounts,
    updateAccount,
    deleteAccount
} from "../storage/vault.js";


/* Configuration */

const UI_CONFIG = Object.freeze({
    searchDelay: 250,
    maximumSearchLength: 320,
    revealDuration: 15000,
    passwordMask: "••••••••••••••••"
});

const ACCOUNT_FIELDS = Object.freeze([
    "accountName",
    "username",
    "password",
    "website",
    "category",
    "notes"
]);

let initialized = false;

let transferHandler = null;

const TRANSFER_TIMEOUT = 60_000;


export function transferPasswordToVault(password) {

    if (
        typeof password !== "string"
        || password.length === 0
        || [...password].length >
            VAULT_CONFIG.maximumPasswordLength
        || document.hidden
        || typeof transferHandler !== "function"
    ) {

        return false;
    }

    return transferHandler(password);
}


/* Initialize Vault */

export async function initializeVault() {

    if (initialized) return;

    const root = document.getElementById("vaultScreen");

    if (!root) {
        throw new Error("Missing vault screen.");
    }

    initialized = true;

    const state = {
        vaultExists: null,
        authBusy: false,

        pendingPassword: null,
        pendingTransferTimer: null,
        pendingTransferDeadline: 0,
        accountBusy: false,
        authOperation: 0,
        accountOperation: 0,
        listOperation: 0,
        secretOperation: 0,
        editingId: null,
        deletingId: null,
        displayedRevision: null,
        searchTimer: null,
        revealTimer: null,
        revealedElement: null,
        revealButton: null
    };


    /* Load Styles */

    if (!document.getElementById("vaultStyles")) {

        const stylesheet = document.createElement("link");

        stylesheet.id = "vaultStyles";
        stylesheet.rel = "stylesheet";

        stylesheet.href = new URL(
            "../../css/vault.css",
            import.meta.url
        ).href;

        document.head.appendChild(stylesheet);
    }


    /* Interface */

    root.innerHTML = `

        <div id="vaultAuthLayout"
             class="vault-auth-layout">

            <section class="vault-auth-card">

                <div class="vault-auth-icon">
                    &#128274;
                </div>

                <h2 id="vaultAuthTitle">
                    Secure Vault
                </h2>

                <p id="vaultAuthDescription"
                   class="vault-auth-description">
                    Checking secure storage...
                </p>

                <form id="vaultAuthForm"
                      autocomplete="off"
                      hidden>

                    <label for="vaultMasterPassword">
                        Master Password
                    </label>

                    <input
                        id="vaultMasterPassword"
                        type="password"
                        spellcheck="false"
                        autocomplete="off"
                        required
                    >

                    <div id="vaultConfirmationGroup" hidden>

                        <label for="vaultConfirmPassword">
                            Confirm Master Password
                        </label>

                        <input
                            id="vaultConfirmPassword"
                            type="password"
                            autocomplete="new-password"
                            spellcheck="false"
                        >

                    </div>

                    <button
                        id="vaultAuthButton"
                        class="vault-primary-button"
                        type="submit">
                        Unlock Vault
                    </button>

                </form>

                <p id="vaultAuthMessage"
                   role="status"
                   aria-live="polite"
                   hidden>
                </p>

                <button
                    id="vaultCancelTransfer"
                    class="vault-secondary-button"
                    type="button"
                    hidden>
                    Cancel Password Transfer
                </button>

                <div id="vaultAuthWarning"
                     class="vault-auth-warning"
                     hidden>
                    Your master password cannot
                    be recovered if forgotten.
                </div>

                <div class="vault-security-label">
                    AES-256-GCM | Local Encryption
                </div>

            </section>

        </div>


        <div id="vaultDashboard"
             class="vault-dashboard"
             hidden>

            <section class="vault-dashboard-card">

                <header class="vault-dashboard-header">

                    <div>
                        <h2>Secure Vault</h2>

                        <p class="vault-unlocked-status">
                            Vault Unlocked
                        </p>
                    </div>

                    <button
                        id="vaultLockButton"
                        class="vault-secondary-button"
                        type="button">
                        Lock Vault
                    </button>

                </header>


                <div class="vault-statistics">

                    <div class="vault-stat-card">
                        <span>Saved Accounts</span>
                        <strong id="vaultAccountCount">—</strong>
                    </div>

                    <div class="vault-stat-card">
                        <span>Encryption</span>
                        <strong class="vault-encryption-value">
                            AES-256
                        </strong>
                    </div>

                    <div class="vault-stat-card">
                        <span>Storage</span>
                        <strong>Local</strong>
                    </div>

                    <div class="vault-stat-card">
                        <span>Connection</span>
                        <strong>Offline</strong>
                    </div>

                </div>


                <button
                    id="vaultAddAccount"
                    class="vault-primary-button"
                    type="button">
                    + Add Account
                </button>


                <section
                    id="vaultEditor"
                    class="vault-editor"
                    hidden>

                    <h3 id="vaultEditorTitle">
                        Add Account
                    </h3>

                    <form
                        id="vaultAccountForm"
                        class="vault-account-form"
                        autocomplete="off">

                        <label for="vaultAccountName">
                            Account Name *
                        </label>

                        <input
                            id="vaultAccountName"
                            name="accountName"
                            type="text"
                            placeholder="Example Account"
                            autocomplete="off"
                            required
                        >

                        <label for="vaultUsername">
                            Username / Email
                        </label>

                        <input
                            id="vaultUsername"
                            name="username"
                            type="text"
                            autocomplete="off"
                            spellcheck="false"
                        >

                        <label for="vaultAccountPassword">
                            Password *
                        </label>

                        <input
                            id="vaultAccountPassword"
                            name="password"
                            type="password"
                            autocomplete="new-password"
                            spellcheck="false"
                            required
                        >

                        <p id="vaultPasswordHint"
                           class="vault-field-hint">
                            Enter the account password.
                        </p>

                        <label for="vaultWebsite">
                            Website
                        </label>

                        <input
                            id="vaultWebsite"
                            name="website"
                            type="text"
                            placeholder="https://example.invalid"
                            autocomplete="off"
                            spellcheck="false"
                        >

                        <label for="vaultCategory">
                            Category
                        </label>

                        <input
                            id="vaultCategory"
                            name="category"
                            type="text"
                            placeholder="Personal, Work, Social Media"
                            autocomplete="off"
                        >

                        <label for="vaultNotes">
                            Notes
                        </label>

                        <textarea
                            id="vaultNotes"
                            name="notes"
                            rows="4"
                            autocomplete="off"
                            placeholder="Additional information..."
                        ></textarea>

                        <p id="vaultEditorMessage"
                           class="vault-editor-message"
                           role="status"
                           aria-live="polite"
                           hidden>
                        </p>

                        <div class="vault-form-actions">

                            <button
                                id="vaultCancelAccount"
                                class="vault-secondary-button"
                                type="button">
                                Cancel
                            </button>

                            <button
                                id="vaultSaveAccount"
                                class="vault-primary-button"
                                type="submit">
                                Save Account
                            </button>

                        </div>

                    </form>

                    <div class="vault-security-label">
                        AES-256-GCM | Local Encryption
                    </div>

                </section>


                <section
                    id="vaultDeletePanel"
                    class="vault-delete-panel"
                    hidden>

                    <h3>Delete Account?</h3>

                    <p>
                        This account will be permanently
                        removed from your local vault.
                    </p>

                    <p id="vaultDeleteName"
                       class="vault-delete-name">
                    </p>

                    <div class="vault-form-actions">

                        <button
                            id="vaultCancelDelete"
                            class="vault-secondary-button"
                            type="button">
                            Cancel
                        </button>

                        <button
                            id="vaultConfirmDelete"
                            class="vault-danger-button"
                            type="button">
                            Delete Account
                        </button>

                    </div>

                </section>


                <div class="vault-search-container">

                    <div class="vault-search-row">

                        <input
                            id="vaultSearch"
                            type="search"
                            placeholder="Search accounts..."
                            aria-label="Search accounts"
                            autocomplete="off"
                            spellcheck="false"
                            maxlength="320"
                        >

                        <button
                            id="vaultClearSearch"
                            class="vault-secondary-button"
                            type="button"
                            aria-label="Clear search"
                            hidden>
                            Clear
                        </button>

                    </div>

                    <p id="vaultSearchInfo"
                       class="vault-search-info"
                       role="status"
                       hidden>
                    </p>

                </div>


                <div class="vault-list-heading">

                    <h3>Saved Accounts</h3>

                    <button
                        id="vaultRefresh"
                        class="vault-secondary-button"
                        type="button">
                        Refresh
                    </button>

                </div>

                <p id="vaultDashboardMessage"
                   class="vault-dashboard-message"
                   role="status"
                   aria-live="polite"
                   hidden>
                </p>

                <div id="vaultAccountList"
                     class="vault-account-list">
                </div>

                <div id="vaultEmptyState"
                     class="vault-empty-state"
                     hidden>

                    <div class="vault-empty-icon">
                        &#128274;
                    </div>

                    <h3 id="vaultEmptyTitle">
                        No saved accounts
                    </h3>

                    <p id="vaultEmptyDescription">
                        Your encrypted accounts will appear here.
                    </p>

                </div>

                <footer class="vault-dashboard-footer">
                    AES-256-GCM | Local Storage
                </footer>

            </section>

        </div>

    `;


    /* DOM References */

    const get = id => document.getElementById(id);

    const elements = {

        authLayout: get("vaultAuthLayout"),
        title: get("vaultAuthTitle"),
        description: get("vaultAuthDescription"),
        authForm: get("vaultAuthForm"),
        masterPassword: get("vaultMasterPassword"),
        confirmation: get("vaultConfirmPassword"),
        confirmationGroup: get("vaultConfirmationGroup"),
        authButton: get("vaultAuthButton"),
        authMessage: get("vaultAuthMessage"),
        warning: get("vaultAuthWarning"),

        cancelTransfer: get("vaultCancelTransfer"),

        dashboard: get("vaultDashboard"),
        lock: get("vaultLockButton"),
        count: get("vaultAccountCount"),
        add: get("vaultAddAccount"),
        search: get("vaultSearch"),
        clearSearch: get("vaultClearSearch"),
        searchInfo: get("vaultSearchInfo"),
        refresh: get("vaultRefresh"),
        list: get("vaultAccountList"),
        empty: get("vaultEmptyState"),
        emptyTitle: get("vaultEmptyTitle"),
        emptyDescription: get("vaultEmptyDescription"),
        dashboardMessage: get("vaultDashboardMessage"),

        editor: get("vaultEditor"),
        editorTitle: get("vaultEditorTitle"),
        accountForm: get("vaultAccountForm"),
        editorMessage: get("vaultEditorMessage"),
        passwordHint: get("vaultPasswordHint"),
        save: get("vaultSaveAccount"),
        cancel: get("vaultCancelAccount"),

        deletePanel: get("vaultDeletePanel"),
        deleteName: get("vaultDeleteName"),
        confirmDelete: get("vaultConfirmDelete"),
        cancelDelete: get("vaultCancelDelete"),

        storageStatus: get("storageStatus")
    };

    const fields = {
        accountName: get("vaultAccountName"),
        username: get("vaultUsername"),
        password: get("vaultAccountPassword"),
        website: get("vaultWebsite"),
        category: get("vaultCategory"),
        notes: get("vaultNotes")
    };

    const limits = {
        accountName: VAULT_CONFIG.maximumAccountNameLength,
        username: VAULT_CONFIG.maximumUsernameLength,
        password: VAULT_CONFIG.maximumPasswordLength,
        website: VAULT_CONFIG.maximumWebsiteLength,
        category: VAULT_CONFIG.maximumCategoryLength,
        notes: VAULT_CONFIG.maximumNotesLength
    };


    /* Message Helpers */

    function setMessage(element, message = "", error = false) {

        element.textContent = message;
        element.hidden = !message;

        element.classList.toggle(
            "vault-message-error",
            error
        );
    }

    function authMessage(message = "") {
        setMessage(elements.authMessage, message, Boolean(message));
    }

    function editorMessage(message = "") {
        setMessage(elements.editorMessage, message, Boolean(message));
    }

    function dashboardMessage(message = "", error = false) {
        setMessage(elements.dashboardMessage, message, error);
    }


    /* Session Guards */

    function isVisibleSession(revision) {

        const status = getSessionStatus();

        return (
            status.unlocked
            && status.revision === revision
            && !document.hidden
            && !root.hidden
        );
    }

    function captureRevision() {

        const status = getSessionStatus();

        return isVisibleSession(status.revision)
            ? status.revision
            : null;
    }


    /* Hide Revealed Password */

    function hideRevealedPassword() {

        state.secretOperation++;

        if (state.revealTimer !== null) {
            clearTimeout(state.revealTimer);
            state.revealTimer = null;
        }

        if (state.revealedElement) {

            state.revealedElement.textContent =
                UI_CONFIG.passwordMask;

            state.revealedElement.classList.remove(
                "vault-password-revealed"
            );
        }

        if (state.revealButton) {

            state.revealButton.textContent = "Reveal";

            state.revealButton.setAttribute(
                "aria-pressed",
                "false"
            );
        }

        state.revealedElement = null;
        state.revealButton = null;
    }


    /* Cancel Search */

    function cancelSearchTimer() {

        if (state.searchTimer !== null) {
            clearTimeout(state.searchTimer);
            state.searchTimer = null;
        }
    }


    /* Busy States */

    function setAuthBusy(value) {

        state.authBusy = value;

        elements.authButton.disabled = value;
        elements.masterPassword.disabled = value;
        elements.confirmation.disabled = value;
    }

    function setAccountBusy(value) {

        state.accountBusy = value;

        if (value) {
            hideRevealedPassword();
            cancelSearchTimer();
        }

        elements.add.disabled = value;
        elements.save.disabled = value;
        elements.cancel.disabled = value;
        elements.refresh.disabled = value;
        elements.search.disabled = value;
        elements.clearSearch.disabled = value;
        elements.confirmDelete.disabled = value;
        elements.cancelDelete.disabled = value;

        for (const field of Object.values(fields)) {
            field.disabled = value;
        }

        for (const button of
            elements.list.querySelectorAll("button")) {

            button.disabled = value;
        }
    }


    /* Clear Sensitive Data */

    function clearAuthFields() {

        elements.masterPassword.value = "";
        elements.confirmation.value = "";
    }

    function clearAccountFields() {

        for (const field of Object.values(fields)) {
            field.value = "";
        }

        fields.password.type = "password";
    }

    function closeEditor() {

        clearAccountFields();

        state.editingId = null;

        elements.editor.hidden = true;

        fields.password.required = true;

        editorMessage();
    }

    function closeDeletePanel() {

        state.deletingId = null;

        elements.deleteName.textContent = "";

        elements.deletePanel.hidden = true;
    }

    function clearDashboard() {

        state.listOperation++;
        state.accountOperation++;

        hideRevealedPassword();
        cancelSearchTimer();

        closeEditor();
        closeDeletePanel();

        elements.list.replaceChildren();

        elements.count.textContent = "—";

        elements.search.value = "";
        elements.clearSearch.hidden = true;

        elements.searchInfo.textContent = "";
        elements.searchInfo.hidden = true;

        elements.empty.hidden = true;

        dashboardMessage();

        setAccountBusy(false);
    }

    function clearPendingTransfer() {

        if (state.pendingTransferTimer !== null) {

            clearTimeout(
                state.pendingTransferTimer
            );

            state.pendingTransferTimer = null;
        }

        state.pendingTransferDeadline = 0;

        state.pendingPassword = null;

        elements.cancelTransfer.hidden = true;
    }


    function clearPrivateInterface() {

        clearPendingTransfer();

        state.authOperation++;

        clearAuthFields();
        authMessage();

        clearDashboard();
    }


    /* Authentication State */

    function render() {

        const unlocked = getSessionStatus().unlocked;

        const creating = state.vaultExists === false;

        elements.cancelTransfer.hidden =
            unlocked || state.pendingPassword === null;

        elements.cancelTransfer.disabled = state.authBusy;

        elements.authLayout.hidden = unlocked;
        elements.dashboard.hidden = !unlocked;

        elements.authForm.hidden =
            unlocked || state.vaultExists === null;

        elements.confirmationGroup.hidden = !creating;
        elements.confirmation.required = creating;

        elements.warning.hidden =
            unlocked || !creating;

        elements.masterPassword.autocomplete =
            creating ? "new-password" : "current-password";

        elements.title.textContent =
            creating ? "Create Secure Vault" : "Unlock Secure Vault";

        elements.description.textContent =
            state.vaultExists === null
                ? "Secure storage is unavailable."
                : creating
                    ? `Choose a master password with at least ${
                        AUTH_CONFIG.minimumPasswordLength
                    } characters.`
                    : "Enter your master password to continue.";

        if (
            !unlocked
            && state.pendingPassword !== null
            && state.vaultExists !== null
        ) {

            elements.description.textContent +=
                " Unlock or create your vault within 60 seconds to transfer the password.";
        }

        elements.authButton.textContent =
            state.authBusy
                ? "Please wait..."
                : creating
                    ? "Create Vault"
                    : "Unlock Vault";

        if (elements.storageStatus) {

            elements.storageStatus.textContent =
                state.vaultExists === null
                    ? "Unavailable"
                    : !state.vaultExists
                        ? "Not Initialized"
                        : unlocked
                            ? "Encrypted Vault Unlocked"
                            : "Encrypted Vault Locked";
        }
    }


    /* DOM Helpers */

    function createTextElement(tag, className, value) {

        const element = document.createElement(tag);

        element.className = className;
        element.textContent = value;

        return element;
    }

    function createActionButton(label, className, callback) {

        const button = document.createElement("button");

        button.type = "button";
        button.className = className;
        button.textContent = label;
        button.disabled = state.accountBusy;

        button.addEventListener("click", callback);

        return button;
    }


    /* Reveal Password */

    async function revealPassword(id, display, button) {

        if (state.accountBusy) return;

        const revision = captureRevision();

        if (revision === null) return;

        const alreadyRevealed =
            state.revealedElement === display;

        hideRevealedPassword();

        if (alreadyRevealed) return;

        const operation = state.secretOperation;

        let account = null;

        function isCurrent() {

            return (
                operation === state.secretOperation
                && isVisibleSession(revision)
                && root.contains(display)
                && !state.accountBusy
            );
        }

        try {

            account = await getAccount(id);

            assertSessionRevision(revision);

            if (!isCurrent()) return;

            display.textContent = account.password;

            display.classList.add(
                "vault-password-revealed"
            );

            button.textContent = "Hide";

            button.setAttribute(
                "aria-pressed",
                "true"
            );

            state.revealedElement = display;
            state.revealButton = button;

            state.revealTimer = setTimeout(
                hideRevealedPassword,
                UI_CONFIG.revealDuration
            );

        } catch {

            if (isCurrent()) {

                dashboardMessage(
                    "Unable to reveal this password.",
                    true
                );
            }

        } finally {

            account = null;
        }
    }


    /* Copy Password */

    async function copyAccountPassword(id, card) {

        if (state.accountBusy) return;

        const revision = captureRevision();

        if (revision === null) return;

        hideRevealedPassword();

        const operation = state.secretOperation;

        let account = null;

        function isCurrent() {

            return (
                operation === state.secretOperation
                && isVisibleSession(revision)
                && root.contains(card)
                && !state.accountBusy
            );
        }

        try {

            if (
                !window.isSecureContext
                || !navigator.clipboard
                || typeof navigator.clipboard.writeText !== "function"
            ) {

                throw new Error("CLIPBOARD_UNAVAILABLE");
            }

            account = await getAccount(id);

            assertSessionRevision(revision);

            if (!isCurrent()) return;

            await navigator.clipboard.writeText(
                account.password
            );

            if (!isCurrent()) return;

            dashboardMessage(
                "Password copied. Clear your clipboard after use."
            );

        } catch {

            if (isCurrent()) {

                dashboardMessage(
                    "Unable to copy. Clipboard access may be blocked.",
                    true
                );
            }

        } finally {

            account = null;
        }
    }


    /* Account Cards */

    function renderAccountCard(account) {

        const id = account.id;

        const card = document.createElement("article");

        card.className = "vault-account-card";

        card.appendChild(
            createTextElement(
                "h4",
                "vault-account-name",
                account.accountName
            )
        );

        if (account.username) {

            card.appendChild(
                createTextElement(
                    "p",
                    "vault-account-username",
                    account.username
                )
            );
        }

        if (account.category) {

            card.appendChild(
                createTextElement(
                    "span",
                    "vault-account-category",
                    account.category
                )
            );
        }

        const passwordRow = document.createElement("div");

        passwordRow.className = "vault-password-row";

        const passwordDisplay = createTextElement(
            "span",
            "vault-password-display",
            UI_CONFIG.passwordMask
        );

        passwordDisplay.dir = "auto";

        const revealButton = createActionButton(
            "Reveal",
            "vault-secondary-button",
            () => void revealPassword(
                id,
                passwordDisplay,
                revealButton
            )
        );

        revealButton.setAttribute("aria-pressed", "false");

        const copyButton = createActionButton(
            "Copy",
            "vault-secondary-button",
            () => void copyAccountPassword(id, card)
        );

        passwordRow.append(
            passwordDisplay,
            revealButton,
            copyButton
        );

        card.appendChild(passwordRow);

        card.appendChild(
            createTextElement(
                "p",
                "vault-account-protected",
                "Password encrypted at rest"
            )
        );

        const actions = document.createElement("div");

        actions.className = "vault-account-actions";

        actions.appendChild(
            createActionButton(
                "Edit",
                "vault-secondary-button",
                () => void openEditAccount(id)
            )
        );

        actions.appendChild(
            createActionButton(
                "Delete",
                "vault-danger-button",
                () => void openDeleteAccount(id)
            )
        );

        card.appendChild(actions);

        return card;
    }


    /* Search */

    function normalizeSearch(value) {

        return value.trim().toLowerCase();
    }

    function matchesSearch(account, query) {

        if (!query) return true;

        const searchableFields = [
            account.accountName,
            account.username,
            account.website,
            account.category,
            account.notes
        ];

        return searchableFields.some(value =>

            typeof value === "string"

            && value.toLowerCase().includes(query)
        );
    }


    /* Refresh Dashboard */

    async function refreshDashboard(successMessage = "") {

        const revision = captureRevision();

        if (revision === null) return;

        cancelSearchTimer();
        hideRevealedPassword();

        const operation = ++state.listOperation;

        const query = normalizeSearch(
            elements.search.value
        );

        elements.clearSearch.hidden =
            elements.search.value.length === 0;

        elements.refresh.disabled = true;

        elements.list.replaceChildren();

        elements.empty.hidden = true;

        elements.searchInfo.hidden = true;
        elements.searchInfo.textContent = "";

        elements.count.textContent = "—";

        dashboardMessage("Loading secure accounts...");

        let accounts = null;

        function isCurrent() {

            return (
                operation === state.listOperation
                && isVisibleSession(revision)
                && query === normalizeSearch(elements.search.value)
            );
        }

        try {

            accounts = await getAllAccounts();

            assertSessionRevision(revision);

            if (!isCurrent()) return;

            const fragment =
                document.createDocumentFragment();

            let matchedCount = 0;

            for (const account of accounts) {

                if (!matchesSearch(account, query)) {
                    continue;
                }

                fragment.appendChild(
                    renderAccountCard(account)
                );

                matchedCount++;
            }

            if (!isCurrent()) return;

            elements.list.replaceChildren(fragment);

            elements.count.textContent =
                String(accounts.length);

            elements.empty.hidden =
                matchedCount !== 0;

            if (query) {

                elements.searchInfo.textContent =
                    `${matchedCount} of ${accounts.length} accounts`;

                elements.searchInfo.hidden = false;

                elements.emptyTitle.textContent =
                    "No matching accounts";

                elements.emptyDescription.textContent =
                    "Try a different search term.";

            } else {

                elements.emptyTitle.textContent =
                    "No saved accounts";

                elements.emptyDescription.textContent =
                    "Your encrypted accounts will appear here.";
            }

            dashboardMessage(successMessage);

        } catch {

            if (isCurrent()) {

                elements.list.replaceChildren();

                elements.count.textContent = "—";

                elements.empty.hidden = true;

                dashboardMessage(
                    "Unable to load secure accounts.",
                    true
                );
            }

        } finally {

            accounts = null;

            if (isCurrent()) {

                elements.refresh.disabled =
                    state.accountBusy;
            }
        }
    }


    /* Search Events */

    elements.search.addEventListener("input", () => {

        if (
            state.accountBusy
            || captureRevision() === null
        ) return;

        hideRevealedPassword();
        cancelSearchTimer();

        state.listOperation++;

        const characters = [...elements.search.value];

        if (
            characters.length >
            UI_CONFIG.maximumSearchLength
        ) {

            elements.search.value = characters
                .slice(0, UI_CONFIG.maximumSearchLength)
                .join("");
        }

        elements.clearSearch.hidden =
            elements.search.value.length === 0;

        elements.list.replaceChildren();
        elements.empty.hidden = true;

        elements.searchInfo.hidden = true;
        elements.searchInfo.textContent = "";

        elements.refresh.disabled = true;

        dashboardMessage("Searching accounts...");

        state.searchTimer = setTimeout(() => {

            state.searchTimer = null;

            void refreshDashboard();

        }, UI_CONFIG.searchDelay);
    });

    elements.clearSearch.addEventListener("click", () => {

        if (
            state.accountBusy
            || captureRevision() === null
        ) return;

        elements.search.value = "";

        void refreshDashboard();

        elements.search.focus();
    });


    /* Open Add Account */

    function openAddAccount() {

        if (
            state.accountBusy
            || captureRevision() === null
        ) return;

        hideRevealedPassword();

        closeDeletePanel();
        closeEditor();

        state.accountOperation++;

        elements.editorTitle.textContent = "Add Account";

        elements.save.textContent = "Save Account";

        fields.password.required = true;

        elements.passwordHint.textContent =
            "Enter the account password.";

        elements.editor.hidden = false;

        dashboardMessage();

        fields.accountName.focus();

        elements.editor.scrollIntoView({
            behavior: "instant",
            block: "nearest"
        });
    }


    /* Password Tool Integration */

    function consumePendingTransfer() {

        if (
            state.pendingPassword !== null
            && performance.now() >=
                state.pendingTransferDeadline
        ) {

            clearPendingTransfer();

            render();

            dashboardMessage(
                "Password transfer expired. Return to Password Tool.",
                true
            );

            return false;
        }

        if (
            state.pendingPassword === null
            || state.accountBusy
            || captureRevision() === null
        ) {

            return false;
        }

        let password = state.pendingPassword;

        clearPendingTransfer();

        try {

            openAddAccount();

            if (elements.editor.hidden) {

                return false;
            }

            fields.password.type = "password";

            fields.password.value = password;

            elements.passwordHint.textContent =
                "Password transferred from Password Tool.";

            return true;

        } finally {

            password = null;
        }
    }


    elements.cancelTransfer.addEventListener(
        "click",
        () => {

            if (state.authBusy) return;

            clearPendingTransfer();

            clearAuthFields();

            authMessage();

            render();
        }
    );


    transferHandler = password => {

        if (
            root.hidden
            || document.hidden
            || state.authBusy
            || state.accountBusy
            || state.vaultExists === null
        ) {

            return false;
        }

        if (
            !elements.editor.hidden
            || !elements.deletePanel.hidden
        ) {

            return false;
        }

        clearPendingTransfer();

        state.pendingPassword = password;

        state.pendingTransferDeadline =
            performance.now() + TRANSFER_TIMEOUT;

        state.pendingTransferTimer = setTimeout(
            () => {

                clearPendingTransfer();

                render();

                if (
                    !root.hidden
                    && !document.hidden
                    && !getSessionStatus().unlocked
                ) {

                    authMessage(
                        "Password transfer expired. Return to Password Tool."
                    );
                }

            },
            TRANSFER_TIMEOUT
        );

        if (getSessionStatus().unlocked) {

            return consumePendingTransfer();
        }

        render();

        elements.masterPassword.focus();

        return true;
    };


    /* Open Edit Account */

    async function openEditAccount(id) {

        if (state.accountBusy) return;

        const revision = captureRevision();

        if (revision === null) return;

        closeEditor();
        closeDeletePanel();

        const operation = ++state.accountOperation;

        setAccountBusy(true);

        let account = null;

        try {

            account = await getAccount(id);

            assertSessionRevision(revision);

            if (
                operation !== state.accountOperation
                || !isVisibleSession(revision)
            ) return;

            state.editingId = id;

            for (const name of ACCOUNT_FIELDS) {

                if (name !== "password") {

                    fields[name].value =
                        account[name] || "";
                }
            }

            fields.password.value = "";

            fields.password.required = false;

            elements.passwordHint.textContent =
                "Leave blank to keep the existing password.";

            elements.editorTitle.textContent = "Edit Account";

            elements.save.textContent = "Save Changes";

            elements.editor.hidden = false;

            dashboardMessage();

        } catch {

            if (
                operation === state.accountOperation
                && isVisibleSession(revision)
            ) {

                dashboardMessage(
                    "Unable to open this account.",
                    true
                );
            }

        } finally {

            account = null;

            if (
                operation === state.accountOperation
                && isVisibleSession(revision)
            ) {

                setAccountBusy(false);

                if (!elements.editor.hidden) {

                    fields.accountName.focus();

                    elements.editor.scrollIntoView({
                        behavior: "instant",
                        block: "nearest"
                    });
                }
            }
        }
    }


    /* Validate Account Form */

    function readAccountForm() {

        const data = {};

        for (const name of ACCOUNT_FIELDS) {

            const value = fields[name].value;

            if ([...value].length > limits[name]) {

                throw new Error("FIELD_TOO_LONG");
            }

            data[name] = value;
        }

        if (!data.accountName.trim()) {

            throw new Error("ACCOUNT_NAME_REQUIRED");
        }

        if (
            state.editingId === null
            && data.password.length === 0
        ) {

            throw new Error("PASSWORD_REQUIRED");
        }

        if (state.editingId !== null) {

            if (data.password === "") {

                delete data.password;
            }

        } else {

            return validateAccount(data);
        }

        return data;
    }


    /* Save Account */

    elements.accountForm.addEventListener(
        "submit",
        async event => {

            event.preventDefault();

            if (
                state.accountBusy
                || elements.editor.hidden
            ) return;

            const revision = captureRevision();

            if (revision === null) return;

            let data = null;

            try {

                data = readAccountForm();

            } catch (error) {

                const messages = {

                    FIELD_TOO_LONG:
                        "One or more fields exceed the allowed length.",

                    ACCOUNT_NAME_REQUIRED:
                        "Account name is required.",

                    PASSWORD_REQUIRED:
                        "Account password is required.",

                    REQUIRED_FIELD:
                        "Complete the required fields."
                };

                editorMessage(
                    messages[error.code || error.message]
                    || "Please check your account information."
                );

                return;
            }

            const operation = ++state.accountOperation;

            const editingId = state.editingId;

            setAccountBusy(true);

            editorMessage();

            elements.save.textContent = "Saving...";

            try {

                assertSessionRevision(revision);

                if (editingId === null) {

                    await createAccount(data);

                } else {

                    await updateAccount(editingId, data);
                }

                assertSessionRevision(revision);

                if (
                    operation !== state.accountOperation
                    || !isVisibleSession(revision)
                ) return;

                closeEditor();

                elements.search.value = "";

                await refreshDashboard(
                    editingId === null
                        ? "Account saved securely."
                        : "Account updated securely."
                );

            } catch (error) {

                if (
                    operation === state.accountOperation
                    && isVisibleSession(revision)
                ) {

                    fields.password.value = "";

                    editorMessage(
                        error.code === "ACCOUNT_CHANGED"
                            ? "Account changed. Cancel and reopen it."
                            : "Unable to save the account. Check the vault before retrying."
                    );
                }

            } finally {

                data = null;

                if (
                    operation === state.accountOperation
                    && isVisibleSession(revision)
                ) {

                    setAccountBusy(false);

                    elements.save.textContent =
                        state.editingId === null
                            ? "Save Account"
                            : "Save Changes";
                }
            }
        }
    );


    /* Open Delete Confirmation */

    async function openDeleteAccount(id) {

        if (state.accountBusy) return;

        const revision = captureRevision();

        if (revision === null) return;

        closeEditor();
        closeDeletePanel();

        const operation = ++state.accountOperation;

        setAccountBusy(true);

        let account = null;

        try {

            account = await getAccount(id);

            assertSessionRevision(revision);

            if (
                operation !== state.accountOperation
                || !isVisibleSession(revision)
            ) return;

            state.deletingId = id;

            elements.deleteName.textContent =
                account.accountName;

            elements.deletePanel.hidden = false;

            elements.deletePanel.scrollIntoView({
                behavior: "instant",
                block: "nearest"
            });

        } catch {

            if (
                operation === state.accountOperation
                && isVisibleSession(revision)
            ) {

                dashboardMessage(
                    "Unable to open account confirmation.",
                    true
                );
            }

        } finally {

            account = null;

            if (
                operation === state.accountOperation
                && isVisibleSession(revision)
            ) {

                setAccountBusy(false);
            }
        }
    }


    /* Confirm Delete */

    elements.confirmDelete.addEventListener(
        "click",
        async () => {

            if (
                state.accountBusy
                || state.deletingId === null
                || elements.deletePanel.hidden
            ) return;

            const revision = captureRevision();

            if (revision === null) return;

            const id = state.deletingId;

            const operation = ++state.accountOperation;

            setAccountBusy(true);

            try {

                assertSessionRevision(revision);

                await deleteAccount(id);

                assertSessionRevision(revision);

                if (
                    operation !== state.accountOperation
                    || !isVisibleSession(revision)
                ) return;

                closeDeletePanel();

                await refreshDashboard(
                    "Account deleted successfully."
                );

            } catch {

                if (
                    operation === state.accountOperation
                    && isVisibleSession(revision)
                ) {

                    closeDeletePanel();

                    await refreshDashboard();

                    if (
                        operation === state.accountOperation
                        && isVisibleSession(revision)
                    ) {

                        dashboardMessage(
                            "Deletion could not be confirmed. Check the account list.",
                            true
                        );
                    }
                }

            } finally {

                if (
                    operation === state.accountOperation
                    && isVisibleSession(revision)
                ) {

                    setAccountBusy(false);
                }
            }
        }
    );


    /* Dashboard Events */

    elements.add.addEventListener(
        "click",
        openAddAccount
    );

    elements.cancel.addEventListener("click", () => {

        if (state.accountBusy) return;

        state.accountOperation++;

        closeEditor();
    });

    elements.cancelDelete.addEventListener("click", () => {

        if (state.accountBusy) return;

        state.accountOperation++;

        closeDeletePanel();
    });

    elements.refresh.addEventListener("click", () => {

        if (state.accountBusy) return;

        closeEditor();
        closeDeletePanel();

        void refreshDashboard();
    });

    elements.lock.addEventListener("click", () => {

        lockSession("manual");

        clearPrivateInterface();

        render();
    });


    /* Authentication */

    elements.authForm.addEventListener(
        "submit",
        async event => {

            event.preventDefault();

            if (
                state.authBusy
                || document.hidden
                || root.hidden
                || state.vaultExists === null
                || getSessionStatus().unlocked
            ) return;

            const operation = ++state.authOperation;

            const revision = getSessionStatus().revision;

            const creating = !state.vaultExists;

            let password = elements.masterPassword.value;

            let confirmation = elements.confirmation.value;

            let key = null;

            clearAuthFields();

            authMessage();

            setAuthBusy(true);

            render();

            try {

                key = creating

                    ? await createVault(
                        password,
                        confirmation
                    )

                    : await unlockVault(password);

                state.vaultExists = true;

                if (
                    operation !== state.authOperation
                    || document.hidden
                    || root.hidden
                    || revision !== getSessionStatus().revision
                ) return;

                startSession(key);

                consumePendingTransfer();

            } catch (error) {

                if (error.code === "VAULT_ALREADY_EXISTS") {

                    state.vaultExists = true;
                }

                if (
                    operation === state.authOperation
                    && !document.hidden
                    && !root.hidden
                ) {

                    const messages = {

                        PASSWORD_TOO_SHORT:
                            "Master password is too short.",

                        PASSWORD_TOO_LONG:
                            "Master password is too long.",

                        INVALID_PASSWORD:
                            "Enter a valid master password.",

                        PASSWORD_MISMATCH:
                            "Master passwords do not match.",

                        UNLOCK_FAILED:
                            "Incorrect password or damaged vault.",

                        VAULT_ALREADY_EXISTS:
                            "Vault already exists. Please unlock it.",

                        INVALID_METADATA:
                            "Vault authentication data is invalid."
                    };

                    authMessage(
                        messages[error.code]
                        || "Unable to access the secure vault."
                    );
                }

            } finally {

                password = "";
                confirmation = "";
                key = null;

                clearAuthFields();

                setAuthBusy(false);

                render();
            }
        }
    );


    /* Session Management */

    initializeSessionManagement();

    subscribeSession(status => {

        if (!status.unlocked) {

            state.displayedRevision = null;

            clearPrivateInterface();

            render();

            return;
        }

        render();

        if (
            state.displayedRevision !== status.revision
        ) {

            state.displayedRevision = status.revision;

            void refreshDashboard();
        }
    });


    /* Privacy Protection */

    document.addEventListener(
        "visibilitychange",
        () => {

            if (document.hidden) {

                clearPrivateInterface();

            } else if (
                !root.hidden
                && getSessionStatus().unlocked
            ) {

                void refreshDashboard();
            }
        }
    );

    window.addEventListener(
        "pagehide",
        clearPrivateInterface
    );

    const screenObserver = new MutationObserver(() => {

        if (root.hidden) {

            clearPrivateInterface();

        } else if (getSessionStatus().unlocked) {

            void refreshDashboard();
        }
    });

    screenObserver.observe(root, {
        attributes: true,
        attributeFilter: ["hidden"]
    });


    /* Initial Storage Check */

    try {

        state.vaultExists = await isVaultInitialized();

        render();

    } catch {

        state.vaultExists = null;

        render();

        authMessage(
            "Open Password Wall in a supported secure browser."
        );
    }
}
