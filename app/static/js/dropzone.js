"use strict";

const acquisitionForm = document.querySelector("[data-acquisition-form]");
if (acquisitionForm) {
    const submit = acquisitionForm.querySelector('button[type="submit"]');
    const status = acquisitionForm.querySelector("[data-submit-status]");
    acquisitionForm.addEventListener("submit", () => {
        submit.disabled = true;
        status.textContent = "Submitting acquisition…";
    });
    window.addEventListener("pageshow", () => {
        submit.disabled = false;
        status.textContent = "";
    });
}

if (document.querySelector("[data-acquisition-pending]")) {
    window.setTimeout(() => window.location.reload(), 2000);
}

async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return;
    }

    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    textarea.style.pointerEvents = "none";
    document.body.appendChild(textarea);
    textarea.select();
    const copied = document.execCommand("copy");
    textarea.remove();
    if (!copied) {
        throw new Error("Clipboard copy failed");
    }
}

document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy-target]");
    if (!button) return;

    const target = document.getElementById(button.dataset.copyTarget);
    if (!target) return;

    const value = target.href || target.textContent.trim();
    const original = button.textContent;

    try {
        await copyText(value);
        button.textContent = "COPIED";
        button.classList.add("copy-success");
    } catch (error) {
        button.textContent = "FAILED";
        button.classList.add("copy-failed");
    }

    window.setTimeout(() => {
        button.textContent = original;
        button.classList.remove("copy-success", "copy-failed");
    }, 1600);
});

document.querySelectorAll("[data-feature-test-url]").forEach((button) => {
    const form = button.closest("[data-feature-settings]");
    const status = form.querySelector("[data-feature-test-result]");
    const environments = form.querySelector("[data-joe-environments]");
    const catalogStatus = environments && form.querySelector("[data-joe-catalog-status]");
    let revision = 0;
    if (environments) {
        for (const name of ["endpoint", "credential"]) {
            form.elements.namedItem(name).addEventListener("input", () => {
                revision++;
                environments.disabled = true;
                catalogStatus.textContent = "Test Connection to discover environments for this endpoint and key.";
            });
        }
    }
    button.addEventListener("click", async () => {
        const testedRevision = revision;
        const body = new URLSearchParams({
            csrf_token: form.elements.namedItem("csrf_token").value,
            credential: form.elements.namedItem("credential").value,
        });
        for (const name of ["endpoint", "default_platform"]) {
            const field = form.elements.namedItem(name);
            if (field) body.set(name, field.value);
        }
        button.disabled = true;
        status.textContent = "Testing connection…";
        try {
            const response = await fetch(button.dataset.featureTestUrl, {method: "POST", body});
            const result = await response.json();
            if (testedRevision !== revision) {
                status.textContent = "The endpoint or key changed during the test. Test the current values again.";
                return;
            }
            if (environments && result.code === "ok" && Array.isArray(result.environments)) {
                const selection = environments.value;
                const available = result.environments.filter((item) => item.available !== false);
                environments.replaceChildren(new Option("No default", ""));
                for (const item of available) {
                    environments.add(new Option(`${item.name} (${item.id})`, item.id));
                }
                const unavailable = selection && !available.some((item) => item.id === selection);
                if (unavailable) environments.add(new Option(`${selection} (unavailable)`, selection));
                environments.value = selection;
                environments.disabled = false;
                catalogStatus.textContent = `${available.length} available environments.` +
                    (unavailable ? " The selected default is unavailable in the current catalog." : "");
            } else if (environments) {
                catalogStatus.textContent = environments.disabled
                    ? "Environment discovery is unavailable for the tested configuration."
                    : "Discovery failed. Showing the last successful catalog.";
            }
            status.textContent = result.message
                ? [result.message, result.credential_source === "saved" ? "Used the saved API key."
                    : result.credential_source === "entered" ? "Used the entered API key for this test." : null,
                    result.checked_at].filter(Boolean).join(" · ")
                : "The connection test could not be completed. Check your session and try again.";
        } catch {
            status.textContent = "DropZone did not return a connection test result. Try again.";
        } finally {
            button.disabled = false;
        }
    });
});

async function postSandboxRequest(action, body) {
    let response;
    try {
        response = await fetch(action, {method: "POST", body});
    } catch {
        return {kind: "uncertain"};
    }
    const result = await response.json().catch(() => null);
    if (response.ok && result?.confirmation === "accepted_local" && typeof result.external_submission === "boolean"
        && (result.location === null || (typeof result.location === "string" && /^\/(?![\/\\])/.test(result.location)))) {
        return {kind: "accepted", result};
    }
    if (response.status >= 400 && response.status < 500 && response.status !== 408) {
        const detail = typeof result?.detail === "string" ? result.detail : result?.detail?.message;
        return {kind: "rejected", message: detail || `The analysis request was rejected (HTTP ${response.status}).`};
    }
    return {kind: "uncertain"};
}

function sandboxRetryKey(file, value = undefined) {
    try {
        const key = `dropzone:sandbox-request:${file}`;
        if (value === undefined) return sessionStorage.getItem(key);
        if (value === null) sessionStorage.removeItem(key);
        else sessionStorage.setItem(key, value);
    } catch {
        // The open dialog still retains the request when storage is unavailable.
    }
    return null;
}

const sandboxDialog = document.querySelector("[data-sandbox-dialog]");
if (sandboxDialog) {
    const catalog = JSON.parse(sandboxDialog.dataset.providers);
    const form = sandboxDialog.querySelector("form");
    const provider = form.elements.namedItem("provider");
    const environment = form.elements.namedItem("environment_id");
    const submit = form.querySelector('button[type="submit"]');
    const status = form.querySelector("[data-sandbox-request-status]");
    const cancel = form.querySelector("[data-cancel-sandbox-request]");
    let sending = false;
    const outstanding = new Map();
    const receipt = form.querySelector("[data-sandbox-receipt]");
    const fields = ["provider", "environment_id", "external_case_id", "authorized"];

    function lockFields(locked) {
        for (const name of fields) form.elements.namedItem(name).disabled = locked;
    }

    function showEnvironments() {
        const selected = catalog.find((item) => item.id === provider.value);
        const entries = selected?.catalog_state === "fresh"
            ? selected.environments.filter((item) => item.available !== false) : [];
        environment.replaceChildren(new Option("Select an environment", ""));
        for (const entry of entries) environment.add(new Option(`${entry.name} (${entry.id})`, entry.id));
        environment.value = entries.some((entry) => entry.id === selected?.default_environment)
            ? selected.default_environment : "";
        submit.disabled = !selected?.configured || !entries.length;
        status.textContent = submit.disabled ? "No available environments. Ask an administrator to test the provider connection." : "";
    }

    document.querySelectorAll("[data-open-sandbox-request]").forEach((trigger) => {
        trigger.addEventListener("click", () => {
            form.reset();
            receipt.hidden = true;
            lockFields(false);
            const file = trigger.dataset.fileId;
            const pending = outstanding.get(file);
            const retryKey = pending?.get("idempotency_key") || sandboxRetryKey(file);
            form.elements.namedItem("file_id").value = file;
            form.elements.namedItem("idempotency_key").value = retryKey || crypto.randomUUID();
            sandboxDialog.querySelector("[data-sandbox-file]").textContent =
                `${trigger.dataset.fileName} (${trigger.dataset.fileId})`;
            provider.replaceChildren(...catalog.map((item) => new Option(item.name, item.id)));
            if (pending) provider.value = pending.get("provider");
            showEnvironments();
            if (pending) {
                for (const name of fields) {
                    const field = form.elements.namedItem(name);
                    if (name === "authorized") field.checked = pending.has(name);
                    else field.value = pending.get(name);
                }
                lockFields(true);
                submit.disabled = false;
            }
            if (retryKey) status.textContent = "A previous request is unconfirmed. Retry with the original request details.";
            sandboxDialog.showModal();
        });
    });
    provider.addEventListener("change", showEnvironments);
    cancel.addEventListener("click", () => sandboxDialog.close());
    sandboxDialog.addEventListener("cancel", (event) => {
        if (sending) event.preventDefault();
    });
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (sending) return;
        sending = true;
        submit.disabled = cancel.disabled = true;
        receipt.hidden = true;
        const file = form.elements.namedItem("file_id").value;
        const previouslyUnconfirmed = Boolean(outstanding.get(file) || sandboxRetryKey(file));
        const body = outstanding.get(file) || new FormData(form);
        outstanding.set(file, body);
        sandboxRetryKey(file, body.get("idempotency_key"));
        status.textContent = "Saving analysis request…";
        const outcome = await postSandboxRequest(form.action, body);
        if (outcome.kind === "accepted") {
            outstanding.delete(file);
            sandboxRetryKey(file, null);
            const {external_submission, processing_state, status: analysisStatus} = outcome.result;
            const message = {
                queued: "Request saved and queued for processing.",
                processing: "Request saved. Provider processing is in progress.",
                failed: "Request saved. Processing could not dispatch it.",
                uncertain: "Request saved. Provider receipt is unconfirmed. Review before requesting again.",
                local: "Local request accepted. Live JoeSandbox submission is unavailable."
            }[processing_state];
            status.textContent = external_submission
                ? (analysisStatus === "failed" ? "The provider confirmed that the analysis failed."
                    : `Provider analysis confirmed. Current status: ${analysisStatus}.`)
                : message || "Local request accepted.";
            if (outcome.result.location) {
                receipt.href = outcome.result.location;
                receipt.hidden = false;
            }
            lockFields(true);
        } else if (outcome.kind === "rejected") {
            if (!previouslyUnconfirmed) {
                outstanding.delete(file);
                sandboxRetryKey(file, null);
                form.elements.namedItem("idempotency_key").value = crypto.randomUUID();
                lockFields(false);
            }
            status.textContent = outcome.message + (previouslyUnconfirmed ? " The earlier attempt is still unconfirmed." : "");
        } else {
            status.textContent = "Acceptance is uncertain. Retry to check the same request without creating a duplicate.";
            lockFields(true);
        }
        sending = false;
        cancel.disabled = false;
        submit.disabled = outcome.kind === "accepted";

    });
}

const privateEntry = document.querySelector("[data-private-file-entry]");
if (privateEntry) {
    const token = window.location.hash.slice(1);
    const status = privateEntry.querySelector("[role=status]");
    if (token) window.history.replaceState(null, "", window.location.pathname);
    if (!token) {
        status.textContent = "Open the private File Details Link you saved after uploading.";
    } else {
        const body = new FormData(privateEntry);
        body.set("token", token);
        fetch(privateEntry.action, {method: "POST", body}).then(async (response) => {
            if (!response.ok) throw new Error("Private link unavailable");
            const result = await response.json();
            window.location.replace(result.path);
        }).catch(() => {
            status.textContent = "This private File Details Link is invalid, revoked, or unavailable.";
        });
    }
}
