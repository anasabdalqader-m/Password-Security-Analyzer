
/* Password Wall - Settings
   Stage 13.8.2 - Encrypted Backup UI */

import {
    exportBackup,
    inspectBackup,
    importBackup,
    downloadBackup,
    readBackupFile
} from "../storage/backup.js";

import {
    getSessionStatus,
    subscribeSession,
    lockSession
} from "../security/session.js";

import {
    getHistoryStatistics
} from "../storage/history.js";

let initialized = false;

export function initializeSettings() {

    if (initialized) return;

    const root = document.getElementById("settingsScreen");
    const exportButton = document.getElementById("exportBackup");
    const importButton = document.getElementById("importBackup");
    const lockButton = document.getElementById("lockVault");

    if (!root || !exportButton || !importButton || !lockButton) {
        throw new Error("Settings elements missing.");
    }

    const historyStatus =
        document.getElementById("historyStatus");

    const historyCount =
        document.getElementById("historyCount");

    if (!historyStatus || !historyCount) {
        throw new Error("History elements missing.");
    }

    let historyOperation = 0;

    async function refreshHistory() {

        const token = ++historyOperation;

        if (root.hidden || document.hidden) {
            return;
        }

        historyStatus.textContent = "Checking...";
        historyCount.textContent = "--";

        const isCurrent = () => (
            token === historyOperation &&
            !root.hidden &&
            !document.hidden
        );

        try {

            const stats =
                await getHistoryStatistics();

            if (!isCurrent()) return;

            historyStatus.textContent =
                stats.enabled ? "Active" : "Unavailable";

            historyCount.textContent =
                String(stats.totalGenerated);

        } catch {

            if (!isCurrent()) return;

            historyStatus.textContent =
                "Unavailable";

            historyCount.textContent = "--";
        }
    }

    const panel = document.createElement("div");

    panel.className = "settings-group";
    panel.hidden = true;

    panel.innerHTML = `
        <h3 id="backupTitle">Encrypted Backup</h3>

        <p id="backupDescription"></p>

        <div id="backupFileGroup" hidden>
            <label for="backupFile">Backup File</label>
            <input id="backupFile"
                   type="file"
                   accept=".pwb">
        </div>

        <label for="backupPassword">
            Backup Password
        </label>

        <input id="backupPassword"
               type="password"
               autocomplete="new-password"
               maxlength="1024">

        <div id="backupConfirmGroup">
            <label for="backupConfirm">
                Confirm Backup Password
            </label>

            <input id="backupConfirm"
                   type="password"
                   autocomplete="new-password"
                   maxlength="1024">
        </div>

        <p id="backupMessage"
           role="status"
           aria-live="polite"></p>

        <button id="backupAction"
                type="button"
                class="button primary-button">
            Continue
        </button>

        <button id="backupRestore"
                type="button"
                class="button primary-button"
                hidden>
            Restore Accounts
        </button>

        <button id="backupCancel"
                type="button"
                class="button secondary-button">
            Cancel
        </button>
    `;

    lockButton.after(panel);

    const $ = id => panel.querySelector("#" + id);

    const title = $("backupTitle");
    const description = $("backupDescription");
    const fileGroup = $("backupFileGroup");
    const file = $("backupFile");
    const password = $("backupPassword");
    const confirmGroup = $("backupConfirmGroup");
    const confirmation = $("backupConfirm");
    const message = $("backupMessage");
    const action = $("backupAction");
    const restore = $("backupRestore");
    const cancel = $("backupCancel");

    let mode = null;
    let busy = false;
    let operation = 0;
    let verified = false;

    function available() {
        return (
            getSessionStatus().unlocked &&
            !document.hidden &&
            !root.hidden
        );
    }

    function current(token) {
        return (
            token === operation &&
            available() &&
            !panel.hidden
        );
    }

    function updateControls() {

        const enabled = available();

        exportButton.disabled = !enabled || busy;
        importButton.disabled = !enabled || busy;
        lockButton.disabled = !getSessionStatus().unlocked;

        action.disabled = !enabled || busy;
        restore.disabled = !enabled || busy || !verified;

        password.disabled = busy;
        confirmation.disabled = busy;
        file.disabled = busy;
        cancel.disabled = busy;
    }

    function invalidatePreview() {
        verified = false;
        restore.hidden = true;
        message.textContent = "";
        updateControls();
    }

    function clearFields() {
        password.value = "";
        confirmation.value = "";
        file.value = "";
        verified = false;
        restore.hidden = true;
    }

    function closePanel() {
        operation++;
        clearFields();
        mode = null;
        panel.hidden = true;
        message.textContent = "";
        updateControls();
    }

    function openPanel(nextMode) {

        if (!available() || busy) return;

        closePanel();

        mode = nextMode;

        const exporting = mode === "export";

        title.textContent = exporting
            ? "Export Encrypted Backup"
            : "Restore Encrypted Backup";

        description.textContent = exporting
            ? "Use a strong backup password. Keep it safe. Forgotten backup passwords cannot be recovered."
            : "Choose an encrypted .pwb file. Existing accounts will not be overwritten.";

        fileGroup.hidden = exporting;
        confirmGroup.hidden = !exporting;

        action.textContent = exporting
            ? "Export Encrypted Backup"
            : "Verify Backup";

        panel.hidden = false;

        updateControls();

        if (exporting) password.focus();
        else file.focus();
    }

    function showError(error) {

        const messages = {
            DECRYPTION_FAILED:
                "Incorrect backup password or damaged file.",
            INVALID_BACKUP:
                "Invalid or unsupported backup.",
            INVALID_FILE:
                "Invalid backup file or file size.",
            INVALID_FILE_SIZE:
                "Backup file exceeds the allowed size.",
            INVALID_JSON:
                "Invalid backup file.",
            INVALID_PAYLOAD:
                "Invalid backup content.",
            VAULT_LOCKED:
                "Unlock your vault first.",
            BACKUP_BUSY:
                "Another backup operation is running.",
            IMPORT_ABORTED:
                "Restore operation cancelled."
        };

        message.textContent =
            messages[error?.code] ||
            "Operation failed. Check the file and password.";
    }

    async function run(callback) {

        if (!available() || busy || panel.hidden) return;

        const token = ++operation;

        busy = true;

        updateControls();

        try {
            await callback(token);
        } catch (error) {

            if (current(token)) {
                showError(error);
            }

        } finally {

            busy = false;

            updateControls();
        }
    }

    exportButton.addEventListener("click", () => {
        openPanel("export");
    });

    importButton.addEventListener("click", () => {
        openPanel("import");
    });

    lockButton.addEventListener("click", () => {
        closePanel();
        lockSession("settings-lock");
    });

    cancel.addEventListener("click", closePanel);

    file.addEventListener("change", invalidatePreview);
    password.addEventListener("input", invalidatePreview);

    action.addEventListener("click", () => {

        void run(async token => {

            if (Array.from(password.value).length < 15) {
                message.textContent =
                    "Use at least 15 characters.";
                return;
            }

            if (mode === "export") {

                if (password.value !== confirmation.value) {
                    message.textContent =
                        "Passwords do not match.";
                    return;
                }

                message.textContent =
                    "Encrypting backup...";

                const text = await exportBackup(
                    password.value
                );

                if (!current(token)) return;

                downloadBackup(text);

                clearFields();

                message.textContent =
                    "Encrypted backup download requested.";

                return;
            }

            invalidatePreview();

            if (!file.files?.[0]) {
                message.textContent =
                    "Choose a backup file first.";
                return;
            }

            message.textContent =
                "Verifying backup...";

            const text = await readBackupFile(
                file.files[0]
            );

            if (!current(token)) return;

            const preview = await inspectBackup(
                text,
                password.value
            );

            if (!current(token)) return;

            verified = true;
            restore.hidden = false;

            message.textContent =
                `Backup verified. ${preview.accountCount} account(s) available.`;

        });
    });

    restore.addEventListener("click", () => {

        if (!verified) return;

        void run(async token => {

            if (!file.files?.[0]) return;

            verified = false;
            restore.hidden = true;

            message.textContent =
                "Restoring encrypted accounts...";

            const text = await readBackupFile(
                file.files[0]
            );

            if (!current(token)) return;

            const result = await importBackup(
                text,
                password.value
            );

            if (!current(token)) return;

            clearFields();

            message.textContent =
                `Restore complete. Imported: ${result.imported}. Skipped: ${result.skipped}.`;

        });
    });

    subscribeSession(() => {

        if (!getSessionStatus().unlocked) {
            closePanel();
        }

        updateControls();
    });

    document.addEventListener(
        "visibilitychange",
        () => {
            if (document.hidden) {
                historyOperation++;
                closePanel();
            } else {
                void refreshHistory();
            }
            updateControls();
        }
    );

    window.addEventListener("pagehide", () => {
        historyOperation++;
        closePanel();
    });

    window.addEventListener("pageshow", event => {
        if (event.persisted) closePanel();
        void refreshHistory();
        updateControls();
    });

    const observer = new MutationObserver(() => {

        if (root.hidden) {
            historyOperation++;
            closePanel();
        } else {
            void refreshHistory();
        }

        updateControls();
    });

    observer.observe(root, {
        attributes: true,
        attributeFilter: ["hidden"]
    });

    initialized = true;

    void refreshHistory();

    updateControls();

    console.info(
        "[Password Wall] Backup settings initialized."
    );
}
