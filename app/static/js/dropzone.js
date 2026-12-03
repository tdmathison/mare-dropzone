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
