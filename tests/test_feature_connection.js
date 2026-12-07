"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

for (const [feature, apiUrl] of [
    ["virustotal", null],
    ["joesandbox", "https://joe.example.test/api"],
]) {
    test(`Test Connection sends only the ${feature} candidate settings without mutating the form`, async () => {
        const fields = {
            csrf_token: {value: "csrf-fixture"},
            credential: {value: "unsaved-key"},
            enabled: {checked: true},
            allow_anonymous: {checked: true},
            max_bytes: {value: "2048"},
            concurrency: {value: "3"},
        };
        if (apiUrl) fields.api_url = {value: apiUrl};
        const before = structuredClone(fields);
        const resultElement = {};
        const form = {
            elements: {namedItem: (name) => fields[name]},
            querySelector: (selector) => {
                assert.equal(selector, "[data-feature-test-result]");
                return resultElement;
            },
        };
        let click;
        const button = {
            dataset: {featureTestUrl: `/account/features/${feature}/test`},
            closest: () => form,
            addEventListener: (event, handler) => {
                assert.equal(event, "click");
                click = handler;
            },
        };
        let reply = {message: "Unsaved candidate key. Connection successful.", checked_at: "2026-12-02 12:00:00 UTC"};
        const document = {
            querySelector: () => null,
            querySelectorAll: () => [button],
            addEventListener: () => {},
        };
        const fetch = async (url, request) => {
            assert.equal(url, `/account/features/${feature}/test`);
            assert.equal(request.method, "POST");
            assert.deepEqual(Object.fromEntries(request.body), {
                csrf_token: "csrf-fixture",
                credential: "unsaved-key",
                ...(apiUrl && {api_url: apiUrl}),
            });
            assert.equal(button.disabled, true);
            return {json: async () => reply};
        };
        const source = fs.readFileSync(path.join(__dirname, "../app/static/js/dropzone.js"), "utf8");
        vm.runInNewContext(source, {document, fetch, URLSearchParams});
        await click();
        assert.deepEqual(fields, before);
        assert.equal(button.disabled, false);
        assert.match(resultElement.textContent, /Connection successful.*UTC/);
        reply = {message: "The service rejected the API credential."};
        await click();
        assert.deepEqual(fields, before);
        assert.match(resultElement.textContent, /rejected/);
    });
}

test("JoeSandbox dialog requires system selection, disclosure, and fresh terms acceptance", async () => {
    const fields = {
        system_id: {value: "", disabled: true, replaceChildren() {}, add() {}},
        confirmed: {checked: false},
        terms_accepted: {checked: false},
    };
    const submit = {disabled: true};
    const formEvents = {};
    const form = {
        elements: {namedItem: name => fields[name] ?? null},
        querySelector: selector => selector === "[type=submit]" ? submit : {},
        addEventListener: (event, handler) => { formEvents[event] = handler; },
        reset: () => {
            fields.system_id.value = "";
            fields.confirmed.checked = fields.terms_accepted.checked = false;
        },
    };
    const dialog = {
        querySelector: selector => selector === "[data-joesandbox-form]" ? form : {addEventListener() {}},
        addEventListener() {},
        showModal() {},
    };
    let open;
    const document = {
        querySelector: selector => ({
            "[data-joesandbox-dialog]": dialog,
            "[data-joesandbox-open]": {addEventListener: (_, callback) => { open = callback; }},
        })[selector],
        querySelectorAll: () => [],
        addEventListener() {},
    };
    const fetch = async () => {
        assert.equal(submit.disabled, true);
        return {ok: true, json: async () => ({systems: [{id: "vm", name: "VM"}]})};
    };
    const source = fs.readFileSync(path.join(__dirname, "../app/static/js/dropzone.js"), "utf8");
    vm.runInNewContext(source, {document, fetch, AbortController, Option: class {}});
    await open();
    assert.equal(submit.disabled, true);
    fields.system_id.value = "vm";
    fields.terms_accepted.checked = true;
    formEvents.change();
    assert.equal(submit.disabled, true);
    fields.terms_accepted.checked = false;
    fields.confirmed.checked = true;
    formEvents.change();
    assert.equal(submit.disabled, true);
    fields.terms_accepted.checked = true;
    formEvents.change();
    assert.equal(submit.disabled, false);
    await open();
    assert.equal(fields.terms_accepted.checked, false);
    assert.equal(submit.disabled, true);
});
