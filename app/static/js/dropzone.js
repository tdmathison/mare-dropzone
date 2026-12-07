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
    button.addEventListener("click", async () => {
        const body = new URLSearchParams({
            csrf_token: form.elements.namedItem("csrf_token").value,
            credential: form.elements.namedItem("credential").value,
        });
        const apiUrl = form.elements.namedItem("api_url");
        if (apiUrl) body.set("api_url", apiUrl.value);
        button.disabled = true;
        status.textContent = "Testing connection…";
        try {
            const response = await fetch(button.dataset.featureTestUrl, {method: "POST", body});
            const result = await response.json();
            status.textContent = result.message
                ? [result.message, result.checked_at].filter(Boolean).join(" · ")
                : "The connection test could not be completed. Check your session and try again.";
        } catch {
            status.textContent = "DropZone did not return a connection test result. Try again.";
        } finally {
            button.disabled = false;
        }
    });
});

function replaceJoeSandboxHistory(html) {
    const current = document.querySelector("[data-joesandbox-history]");
    const updated = new DOMParser().parseFromString(html, "text/html").querySelector("[data-joesandbox-history]");
    if (!current || !updated || current.dataset.joesandboxHistory !== updated.dataset.joesandboxHistory) {
        throw new Error("JoeSandbox history was unavailable");
    }
    current.replaceWith(updated);
}

const joeDialog = document.querySelector("[data-joesandbox-dialog]");
if (joeDialog) {
    const form = joeDialog.querySelector("[data-joesandbox-form]");
    const system = form.elements.namedItem("system_id");
    const disclosure = form.elements.namedItem("confirmed");
    const terms = form.elements.namedItem("terms_accepted");
    const submit = form.querySelector("[type=submit]");
    const status = form.querySelector("[data-joesandbox-status]");
    let discovery;
    let submitting = false;
    let attempted = false;
    const updateSubmit = () => {
        submit.disabled = attempted || system.disabled || !system.value || !disclosure.checked ||
            (terms !== null && !terms.checked);
    };
    form.addEventListener("change", updateSubmit);
    document.querySelector("[data-joesandbox-open]").addEventListener("click", async () => {
        const controller = new AbortController();
        discovery = controller;
        attempted = false;
        form.reset();
        system.replaceChildren();
        system.disabled = submit.disabled = true;
        status.textContent = "Loading analysis systems…";
        joeDialog.showModal();
        try {
            const options = {signal: controller.signal};
            if (form.hasAttribute("data-joesandbox-anonymous")) {
                options.headers = {"X-CSRF-Token": form.elements.namedItem("csrf_token").value};
            }
            const response = await fetch(form.action + "/systems", options);
            const result = await response.json();
            if (controller.signal.aborted) return;
            if (!response.ok) {
                status.textContent = result.message || result.detail || "Analysis systems are unavailable.";
                return;
            }
            system.add(new Option("Choose an analysis system", ""));
            for (const entry of result.systems) system.add(new Option(entry.name, entry.id));
            system.disabled = false;
            updateSubmit();
            status.textContent = "";
        } catch {
            if (!controller.signal.aborted) status.textContent = "Could not load JoeSandbox analysis systems.";
        }
    });
    joeDialog.addEventListener("close", () => discovery?.abort());
    joeDialog.addEventListener("cancel", (event) => {
        if (submitting) event.preventDefault();
    });
    joeDialog.querySelector("[data-joesandbox-cancel]").addEventListener("click", () => {
        if (!submitting) joeDialog.close();
    });
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (submitting || submit.disabled) return;
        attempted = submitting = submit.disabled = true;
        status.textContent = "Submitting to JoeSandbox…";
        try {
            const response = await fetch(form.action, {method: "POST", body: new FormData(form)});
            const result = await response.json();
            if (response.status === 201 && result.submission_id) {
                try {
                    const history = document.querySelector("[data-joesandbox-history]");
                    if (!history) {
                        status.textContent = result.message;
                        return;
                    }
                    const details = await fetch(history.dataset.joesandboxHistory);
                    if (!details.ok) throw new Error("File details were unavailable");
                    replaceJoeSandboxHistory(await details.text());
                    joeDialog.close();
                } catch {
                    status.textContent = "JoeSandbox accepted the submission. Open File Details to view its history.";
                }
                return;
            }
            status.textContent = result.message || result.detail || "DropZone could not confirm the submission.";
        } catch {
            status.textContent = "DropZone could not confirm the submission. Check before trying again.";
        } finally {
            submitting = false;
        }
    });
}


document.addEventListener("submit", async (event) => {
    const form = event.target;
    if (form.matches("[data-file-delete]")) {
        if (!window.confirm("Permanently delete this DropZone file?")) event.preventDefault();
        return;
    }
    if (!form.matches("[data-joesandbox-refresh]")) return;
    event.preventDefault();
    const button = form.querySelector("button");
    const status = form.querySelector("[role=status]");
    if (button.disabled) return;
    button.disabled = true;
    status.textContent = "Checking JoeSandbox…";
    try {
        const response = await fetch(form.action, {method: "POST", body: new FormData(form)});
        if (response.redirected && response.ok) {
            replaceJoeSandboxHistory(await response.text());
            return;
        }
        const result = await response.json();
        status.textContent = result.message || result.detail || "DropZone could not refresh the analysis.";
    } catch {
        status.textContent = "DropZone could not refresh the analysis.";
    } finally {
        button.disabled = false;
    }
});
