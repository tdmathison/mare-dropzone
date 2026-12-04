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
            if (selector === "[data-joe-environments]") return null;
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

test("JoeSandbox discovery populates the dropdown and invalidates it when the key changes", async () => {
    const handlers = {};
    let failing = false;
    const field = (name, value) => ({
        value, addEventListener: (event, callback) => { handlers[name + event] = callback; },
    });
    const select = {
        value: "existing-system", options: [], disabled: true,
        replaceChildren(first) { this.options = [first]; },
        add(option) { this.options.push(option); },
    };
    const fields = {
        csrf_token: {value: "fixture"}, credential: field("key", "candidate"),
        endpoint: field("endpoint", "https://sandbox.example/api"), default_platform: select,
    };
    const status = {};
    const form = {
        elements: {namedItem: (name) => fields[name]},
        querySelector: (selector) => selector === "[data-joe-environments]" ? select : status,
    };
    const button = {
        closest: () => form,
        dataset: {featureTestUrl: "/account/features/joesandbox/test"},
        addEventListener: (event, callback) => { handlers[event] = callback; },
    };
    const document = {
        querySelector: () => null, querySelectorAll: () => [button], addEventListener: () => {},
    };
    const source = fs.readFileSync(path.join(__dirname, "../app/static/js/dropzone.js"), "utf8");
    vm.runInNewContext(source, {
        document, URLSearchParams,
        Option: function (label, value) { Object.assign(this, {label, value}); },
        fetch: async (_url, {body}) => {
            assert.equal(body.get("endpoint"), fields.endpoint.value);
            assert.equal(body.get("credential"), "candidate");
            if (failing) return {json: async () => ({code: "timeout", message: "Discovery timed out."})};
            return {json: async () => ({
                code: "ok", message: "Authenticated",
                environments: [{id: "existing-system", name: "Existing"}, {id: "new-system", name: "New"}],
            })};
        },
    });
    await handlers.click();
    assert.deepEqual(Array.from(select.options, (option) => option.value), ["", "existing-system", "new-system"]);
    assert.equal(select.disabled, false);
    assert.equal(select.value, "existing-system");
    assert.equal(fields.credential.value, "candidate");
    failing = true;
    await handlers.click();
    assert.equal(select.disabled, false);
    assert.equal(select.value, "existing-system");
    handlers.keyinput();
    assert.equal(select.disabled, true);
});

test("Private File Details Link is cleared from the address bar and redeemed in a POST body", async () => {
    const token = "fixture-private-capability";
    const status = {};
    const entry = {action: "/file-details/redeem", querySelector: () => status};
    const document = {
        querySelector: (selector) => selector === "[data-private-file-entry]" ? entry : null,
        querySelectorAll: () => [], addEventListener: () => {},
    };
    let cleared = false;
    const destination = await new Promise((resolve, reject) => {
        const source = fs.readFileSync(path.join(__dirname, "../app/static/js/dropzone.js"), "utf8");
        vm.runInNewContext(source, {
            document,
            window: {
                location: {hash: "#" + token, pathname: "/file-details", replace: resolve},
                history: {replaceState: (_state, _title, page) => { cleared = page === "/file-details"; }},
            },
            FormData: class extends Map { constructor() { super(); } },
            fetch: async (url, {method, body}) => {
                try {
                    assert.equal(url, "/file-details/redeem");
                    assert.equal(method, "POST");
                    assert.equal(body.get("token"), token);
                    assert.equal(cleared, true);
                } catch (error) {
                    reject(error);
                }
                return {ok: true, json: async () => ({path: "/file-details/test-file"})};
            },
        });
    });
    assert.equal(destination, "/file-details/test-file");
});

test("The shared sandbox dialog selects the configured available environment", () => {
    const handlers = {};
    const select = () => ({
        value: "", options: [],
        replaceChildren(...options) { this.options = options; this.value = options[0]?.value ?? ""; },
        add(option) { this.options.push(option); },
        addEventListener() {},
    });
    const fields = {provider: select(), environment_id: select(), file_id: {}, idempotency_key: {}, external_case_id: {}, authorized: {}};
    const submit = {};
    const form = {
        elements: {namedItem: (name) => fields[name]},
        querySelector(selector) {
            if (selector.includes("submit")) return submit;
            return {addEventListener() {}};
        },
        addEventListener() {},
        reset() {},
    };
    const heading = {};
    const dialog = {
        dataset: {providers: JSON.stringify([{
            id: "joesandbox", name: "JoeSandbox", configured: true, catalog_state: "fresh",
            default_environment: "fixture-default", environments: [
                {id: "fixture-other", name: "Other"},
                {id: "fixture-default", name: "Default"},
                {id: "fixture-offline", name: "Offline", available: false},
            ],
        }])},
        querySelector: (selector) => selector === "form" ? form : heading,
        addEventListener() {},
        showModal() { this.open = true; },
    };
    const trigger = {
        dataset: {fileId: "fixture-file", fileName: "harmless.txt"},
        addEventListener: (event, callback) => { handlers[event] = callback; },
    };
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../app/static/js/dropzone.js"), "utf8"), {
        document: {
            querySelector: (selector) => selector === "[data-sandbox-dialog]" ? dialog : null,
            querySelectorAll: (selector) => selector === "[data-open-sandbox-request]" ? [trigger] : [],
            addEventListener() {},
        },
        Option: function (label, value) { Object.assign(this, {label, value}); },
        crypto: {randomUUID: () => "fixture-idempotency-key"},
    });
    handlers.click();
    assert.equal(dialog.open, true);
    assert.equal(heading.textContent, "harmless.txt (fixture-file)");
    assert.equal(fields.provider.value, "joesandbox");
    assert.equal(fields.environment_id.value, "fixture-default");
    assert.deepEqual(fields.environment_id.options.map((item) => item.value), ["", "fixture-other", "fixture-default"]);
    assert.equal(submit.disabled, false);
});

test("Sandbox confirmation separates rejection, ambiguous response, and local acceptance", async () => {
    const document = {querySelector: () => null, querySelectorAll: () => [], addEventListener() {}};
    const values = [
        {status: 403, ok: false, json: async () => { throw new Error("HTML response"); }},
        {status: 502, ok: false, json: async () => { throw new Error("gateway page"); }},
        {status: 201, ok: true, json: async () => ({id: "missing-confirmation"})},
        new Error("connection lost"),
        {status: 201, ok: true, json: async () => ({
            confirmation: "accepted_local", external_submission: false, status: "requested",
            location: "/file-details/test#analysis-fixture",
        })},
    ];
    const body = {fixture: "same-per-attempt"};
    const context = vm.createContext({document, fetch: async (url, options) => {
        assert.equal(url, "/sandbox/requests");
        assert.equal(options.body, body);
        const result = values.shift();
        if (result instanceof Error) throw result;
        return result;
    }});
    vm.runInContext(fs.readFileSync(path.join(__dirname, "../app/static/js/dropzone.js"), "utf8"), context);
    for (const expected of ["rejected", "uncertain", "uncertain", "uncertain", "accepted"]) {
        const result = await context.postSandboxRequest("/sandbox/requests", body);
        assert.equal(result.kind, expected);
    }
});
