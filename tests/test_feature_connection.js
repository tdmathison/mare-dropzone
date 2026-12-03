"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

test("Test Connection sends only CSRF and the candidate without mutating the form", async () => {
    const fields = {
        csrf_token: {value: "csrf-fixture"},
        credential: {value: "unsaved-key"},
        enabled: {checked: true},
        allow_anonymous: {checked: true},
        max_bytes: {value: "2048"},
        concurrency: {value: "3"},
    };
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
        dataset: {featureTestUrl: "/account/features/virustotal/test"},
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
        assert.equal(url, "/account/features/virustotal/test");
        assert.equal(request.method, "POST");
        assert.deepEqual(Object.fromEntries(request.body), {
            csrf_token: "csrf-fixture",
            credential: "unsaved-key",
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
    reply = {message: "Unsaved candidate key. VirusTotal rejected the API credential."};
    await click();
    assert.deepEqual(fields, before);
    assert.match(resultElement.textContent, /rejected/);
});
