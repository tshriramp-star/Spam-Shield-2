const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const root = path.resolve(__dirname, "../..");

function popupHarness() {
  const listeners = new Map();
  const attempts = [];
  let nativeCalls = 0;
  const window = { open: (...args) => { nativeCalls += 1; return { args }; } };
  const document = {
    addEventListener: (name, callback) => listeners.set(name, callback),
    dispatchEvent: (event) => { attempts.push(event); listeners.get(event.type)?.(event); }
  };
  const context = {
    window, document, navigator: { userActivation: { isActive: false } },
    CustomEvent: class { constructor(type, options) { this.type = type; this.detail = options.detail; } }
  };
  vm.runInNewContext(fs.readFileSync(path.join(root, "extension/content/popup-main.js"), "utf8"), context);
  return { window, context, attempts, get nativeCalls() { return nativeCalls; } };
}

test("blocks a script-generated popup without user activation", () => {
  const harness = popupHarness();
  assert.equal(harness.window.open("about:blank"), null);
  assert.equal(harness.nativeCalls, 0);
  assert.ok(harness.attempts.some((event) => event.type === "ssg-popup-detected"));
  assert.ok(harness.attempts.some((event) => event.type === "ssg-popup-blocked"));
  assert.equal(harness.attempts[0].detail.target, "about:blank");
});

test("preserves a user-activated popup call", () => {
  const harness = popupHarness();
  harness.context.navigator.userActivation.isActive = true;
  assert.ok(harness.window.open("about:blank"));
  assert.equal(harness.nativeCalls, 1);
  assert.ok(harness.attempts.some((event) => event.type === "ssg-popup-detected") === true);
  assert.ok(harness.attempts.some((event) => event.type === "ssg-popup-allowed") === true);
});

test("blocks repeated dynamically generated popup attempts", () => {
  const harness = popupHarness();
  for (let index = 0; index < 5; index += 1) assert.equal(harness.window.open(`about:blank#${index}`), null);
  assert.equal(harness.attempts.filter((event) => event.type === "ssg-popup-detected").length, 5);
  assert.equal(harness.attempts.filter((event) => event.type === "ssg-popup-blocked").length, 5);
  assert.equal(harness.nativeCalls, 0);
});

test("dashboard and extension expose distinct verified connection states", () => {
  const dashboard = fs.readFileSync(path.join(root, "dashboard/app.js"), "utf8");
  const popup = fs.readFileSync(path.join(root, "extension/popup/popup.js"), "utf8");
  const options = fs.readFileSync(path.join(root, "extension/options/options.js"), "utf8");
  assert.ok(dashboard.includes("AUTHENTICATION FAILED"));
  assert.ok(dashboard.includes("/api/auth/check"));
  assert.ok(popup.includes("Authentication failed"));
  assert.ok(popup.includes("Backend offline"));
  assert.ok(options.includes("Authentication failed"));
  assert.ok(options.includes("Backend offline"));
});

test("extension supports manual authenticated scanner and tracker event reporting", () => {
  const background = fs.readFileSync(path.join(root, "extension/background.js"), "utf8");
  const popup = fs.readFileSync(path.join(root, "extension/popup/popup.js"), "utf8");
  const guard = fs.readFileSync(path.join(root, "extension/content/guard.js"), "utf8");
  assert.ok(background.includes('message?.type === "scan-url"'));
  assert.ok(background.includes('tracker_detected'));
  assert.ok(background.includes('tracker_blocked'));
  assert.ok(background.includes('tracker_allowed'));
  assert.ok(guard.includes('popup_detected'));
  assert.ok(guard.includes('popup_allowed'));
  assert.ok(background.includes('ad_detected'));
  assert.ok(popup.includes("/api/scan/url") === false);
  assert.ok(popup.includes("chrome.runtime.sendMessage"));
});

test("bundled DNR rules block separate third-party ad and tracker lists", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "extension/manifest.json"), "utf8"));
  const rules = JSON.parse(fs.readFileSync(path.join(root, "extension/rules/blocklist.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(rules.length, 2);
  for (const rule of rules) {
    assert.equal(rule.action.type, "block");
    assert.equal(rule.condition.domainType, "thirdParty");
  }
  assert.ok(rules[0].condition.requestDomains.includes("doubleclick.net"));
  assert.ok(rules[1].condition.requestDomains.includes("google-analytics.com"));
});
