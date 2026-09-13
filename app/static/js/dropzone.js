"use strict";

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
