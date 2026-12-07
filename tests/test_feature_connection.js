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

test("JoeSandbox dialog opens and updates file history without navigating", async () => {
    const fields = {
        system_id: {value: "", disabled: true, replaceChildren() {}, add() {}},
        confirmed: {checked: false},
        terms_accepted: {checked: false},
    };
    const submit = {disabled: true};
    const formEvents = {};
    const action = "/admin/files/fixture/joesandbox";
    const historyURL = "/admin/files/fixture";
    let showCount = 0;
    let closeCount = 0;
    let replaceCount = 0;
    const history = {
        dataset: {joesandboxHistory: historyURL},
        replaceWith: () => { replaceCount += 1; },
    };
    const form = {
        action,
        hasAttribute: () => false,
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
        showModal() { showCount += 1; },
        close() { closeCount += 1; },
    };
    let open;
    const document = {
        querySelector: selector => ({
            "[data-joesandbox-dialog]": dialog,
            "[data-joesandbox-history]": history,
            "[data-joesandbox-open]": {addEventListener: (_, callback) => { open = callback; }},
        })[selector],
        querySelectorAll: () => [],
        addEventListener() {},
    };
    const requests = [];
    const fetch = async (url, options) => {
        requests.push(url);
        assert.equal(submit.disabled, true);
        if (url === action) {
            assert.equal(options.method, "POST");
            return {status: 201, json: async () => ({submission_id: "123"})};
        }
        if (url === historyURL) return {ok: true, text: async () => "updated history"};
        assert.equal(url, action + "/systems");
        return {ok: true, json: async () => ({systems: [{id: "vm", name: "VM"}]})};
    };
    const source = fs.readFileSync(path.join(__dirname, "../app/static/js/dropzone.js"), "utf8");
    const DOMParser = class {
        parseFromString(html) {
            assert.equal(html, "updated history");
            return {querySelector: () => history};
        }
    };
    vm.runInNewContext(source, {document, fetch, AbortController, DOMParser, FormData: class {}, Option: class {}});
    await open();
    assert.equal(showCount, 1);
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
    await formEvents.submit({preventDefault() {}});
    await formEvents.submit({preventDefault() {}});
    assert.deepEqual(requests, [action + "/systems", action, historyURL]);
    assert.equal(replaceCount, 1);
    assert.equal(closeCount, 1);
    await open();
    assert.equal(fields.terms_accepted.checked, false);
    assert.equal(submit.disabled, true);
});

test("shared Delete action confirms once and cancels the POST when declined", () => {
    const listeners = [];
    const document = {
        querySelector: () => null,
        querySelectorAll: () => [],
        addEventListener: (type, handler) => {
            if (type === "submit") listeners.push(handler);
        },
    };
    let prompts = 0;
    let prevented = 0;
    let confirmed = false;
    const window = {confirm: (message) => {
        assert.equal(message, "Permanently delete this DropZone file?");
        prompts += 1;
        return confirmed;
    }};
    const source = fs.readFileSync(path.join(__dirname, "../app/static/js/dropzone.js"), "utf8");
    vm.runInNewContext(source, {document, window});
    assert.equal(listeners.length, 1);
    const event = {
        target: {matches: selector => selector === "[data-file-delete]"},
        preventDefault: () => { prevented += 1; },
    };
    listeners[0](event);
    confirmed = true;
    listeners[0](event);
    assert.equal(prompts, 2);
    assert.equal(prevented, 1);
});

test("private file links copy independently", async () => {
    const listeners = {};
    const hrefs = {
        "download-url": "https://dropzone.example/d/download-capability",
        "file-details-url": "https://dropzone.example/f/details-capability",
    };
    const copied = [];
    const document = {
        querySelector: () => null,
        querySelectorAll: () => [],
        addEventListener: (type, listener) => { listeners[type] = listener; },
        getElementById: id => ({href: hrefs[id]}),
    };
    const source = fs.readFileSync(path.join(__dirname, "../app/static/js/dropzone.js"), "utf8");
    vm.runInNewContext(source, {
        document, window: {isSecureContext: true, setTimeout: callback => callback()},
        navigator: {clipboard: {writeText: async url => { copied.push(url); }}},
    });
    for (const id of Object.keys(hrefs)) {
        const button = {dataset: {copyTarget: id}, textContent: "COPY", classList: {add() {}, remove() {}}};
        await listeners.click({target: {closest: () => button}});
    }
    assert.deepEqual(copied, Object.values(hrefs));
});
