const API = "http://127.0.0.1:8765";
const ALLOW_RULE_START = 1000;
const FEED_RULE_START = 2000;

async function config() {
  return chrome.storage.local.get({ apiToken: "", protectionEnabled: true, customDomains: [], allowedDomains: [], protectionMode: "standard", siteSettings: {} });
}

async function report(event) {
  const settings = await config();
  if (!settings.apiToken) return;
  try {
    await fetch(`${API}/api/events`, {
      method: "POST", headers: { "Authorization": `Bearer ${settings.apiToken}`, "Content-Type": "application/json" },
      body: JSON.stringify(event), signal: AbortSignal.timeout(2500)
    });
  } catch { /* Local service can be unavailable while Chrome remains protected by DNR. */ }
}

async function applyRules() {
  const settings = await config();
  const mode = ["standard", "strict", "custom"].includes(settings.protectionMode) ? settings.protectionMode : "standard";
  const feeds = [...new Set(settings.customDomains)].filter((domain) => /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domain)).slice(0, 250);
  const allowed = [...new Set(settings.allowedDomains)].slice(0, 250);
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing.filter((rule) => rule.id >= ALLOW_RULE_START).map((rule) => rule.id);
  const addRules = settings.protectionEnabled ? [
    ...allowed.map((domain, index) => ({
      id: ALLOW_RULE_START + index, priority: 100, action: { type: "allow" },
      condition: { requestDomains: [domain], resourceTypes: ["script", "image", "sub_frame", "xmlhttprequest", "ping"] }
    })),
    ...(mode === "strict" || mode === "custom" ? feeds : []).map((domain, index) => ({
      id: FEED_RULE_START + index, priority: 2, action: { type: "block" },
      condition: { requestDomains: [domain], domainType: "thirdParty", resourceTypes: ["script", "image", "sub_frame", "xmlhttprequest", "ping"] }
    }))
  ] : [];
  await chrome.declarativeNetRequest.updateEnabledRulesets({
    enableRulesetIds: settings.protectionEnabled ? ["blocklists"] : [],
    disableRulesetIds: settings.protectionEnabled ? [] : ["blocklists"]
  });
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
}

async function syncServiceState() {
  const settings = await config();
  if (!settings.apiToken) return;
  try {
    const statusResponse = await fetch(`${API}/api/status`, { signal: AbortSignal.timeout(2500) });
    if (!statusResponse.ok) return;
    const status = await statusResponse.json();
    const modeResponse = await fetch(`${API}/api/settings/protection-mode`, { signal: AbortSignal.timeout(2500) });
    const mode = modeResponse.ok ? (await modeResponse.json()).mode : "standard";
    await chrome.storage.local.set({ protectionMode: mode });
    const listResponse = await fetch(`${API}/api/whitelist`, {
      headers: { "Authorization": `Bearer ${settings.apiToken}` }, signal: AbortSignal.timeout(2500)
    });
    if (!listResponse.ok) return;
    const { entries } = await listResponse.json();
    const allowedDomains = entries.map((entry) => entry.host);
    const changes = {};
    if (settings.protectionEnabled !== status.protection_enabled) changes.protectionEnabled = status.protection_enabled;
    if (JSON.stringify(settings.allowedDomains) !== JSON.stringify(allowedDomains)) changes.allowedDomains = allowedDomains;
    if (Object.keys(changes).length) await chrome.storage.local.set(changes);
  } catch { /* The extension continues with its last saved rules while offline. */ }
}

async function refreshFeed() {
  const { feedUrl } = await chrome.storage.local.get({ feedUrl: "" });
  if (!feedUrl) return false;
  try {
    const url = new URL(feedUrl);
    if (url.protocol !== "https:" || !await chrome.permissions.contains({ origins: [`${url.origin}/*`] })) return false;
    const response = await fetch(url.href, { signal: AbortSignal.timeout(15000) });
    if (!response.ok) return false;
    const text = (await response.text()).slice(0, 500000);
    const domains = [...new Set(text.split(/\r?\n/).flatMap((line) => {
      const clean = line.replace(/#.*/, "").trim();
      if (!clean) return [];
      const parts = clean.split(/\s+/);
      const host = parts.length > 1 && /^(0\.0\.0\.0|127\.0\.0\.1)$/.test(parts[0]) ? parts[1] : parts[0];
      return /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host) && !host.startsWith(".") ? [host.toLowerCase()] : [];
    }))].slice(0, 250);
    await chrome.storage.local.set({ customDomains: domains, feedUpdatedAt: new Date().toISOString() });
    return true;
  } catch { /* Keep the last successfully imported feed when offline or malformed. */ return false; }
}

chrome.runtime.onInstalled.addListener(() => { applyRules(); syncServiceState(); refreshFeed(); chrome.alarms.create("service-sync", { periodInMinutes: 1 }); chrome.alarms.create("feed-update", { periodInMinutes: 1440 }); });
chrome.runtime.onStartup.addListener(() => { applyRules(); syncServiceState(); refreshFeed(); chrome.alarms.create("service-sync", { periodInMinutes: 1 }); chrome.alarms.create("feed-update", { periodInMinutes: 1440 }); });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "service-sync") syncServiceState();
  if (alarm.name === "feed-update") refreshFeed();
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "refresh-feed") {
    refreshFeed().then((refreshed) => sendResponse({ refreshed }));
    return true;
  }
});
chrome.storage.onChanged.addListener((changes) => {
  applyRules();
  if (changes.protectionEnabled) {
    chrome.storage.local.get({ allowedDomains: [], popupAllowedHosts: [] }).then(async (settings) => {
      const allowedHosts = [...new Set([...(settings.allowedDomains || []), ...(settings.popupAllowedHosts || [])])];
      const tabs = await chrome.tabs.query({});
      for (const tab of tabs) {
        if (!tab.id) continue;
        await chrome.tabs.sendMessage(tab.id, {
          type: "protection-state",
          enabled: changes.protectionEnabled.newValue !== false,
          allowedHosts
        }).catch(() => {});
      }
    });
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "event" && message.event) {
    report(message.event).then(() => sendResponse({ accepted: true }));
    return true;
  } else if (message?.type === "scan-url" && message.url) {
    config().then(async (settings) => {
      if (!settings.apiToken) { sendResponse({ ok: false, error: "Authentication failed: save the local API token" }); return; }
      try {
        const response = await fetch(`${API}/api/scan/url`, {
          method: "POST", headers: { "Authorization": `Bearer ${settings.apiToken}`, "Content-Type": "application/json" },
          body: JSON.stringify({ url: message.url, external_consent: message.externalConsent === true }),
          signal: AbortSignal.timeout(15000)
        });
        const body = await response.json().catch(() => ({}));
        if (response.status === 401) { sendResponse({ ok: false, error: "Authentication failed" }); return; }
        if (!response.ok) { sendResponse({ ok: false, error: body.detail || "Scan request failed" }); return; }
        sendResponse({ ok: true, result: body });
      } catch { sendResponse({ ok: false, error: "Backend offline or request timed out" }); }
    });
    return true;
  } else if (message?.type === "status") {
    config().then((settings) => sendResponse({ protectionEnabled: settings.protectionEnabled }));
    return true;
  }
});

if (chrome.declarativeNetRequest.onRuleMatchedDebug) {
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => {
    const ruleId = info.rule.ruleId;
    const origin = new URL(info.request.url).origin;
    if (ruleId === 2) {
      report({ category: "tracker_detected", url: origin, risk_score: 0,
        reason: `Tracker declarative rule ${ruleId} detected a third-party request.`,
        action: "Tracker detected", source: "extension-debug" });
      report({ category: "tracker_blocked", url: origin, risk_score: 0,
        reason: `Tracker declarative rule ${ruleId} blocked a third-party request.`,
        action: "Request blocked", source: "extension-debug" });
    } else if (ruleId === 1) {
      report({ category: "ad_detected", url: origin, risk_score: 0,
        reason: `Ad declarative rule ${ruleId} detected a third-party request.`,
        action: "Ad detected", source: "extension-debug" });
      report({ category: "ad_blocked", url: origin, risk_score: 0,
        reason: `Ad declarative rule ${ruleId} blocked a third-party request.`,
        action: "Request blocked", source: "extension-debug" });
    } else if (ruleId >= ALLOW_RULE_START && ruleId < FEED_RULE_START) {
      report({ category: "tracker_allowed", url: origin, risk_score: 0,
        reason: `Allowlist declarative rule ${ruleId} permitted a third-party request.`,
        action: "Request allowed", source: "extension-debug" });
    } else if (ruleId >= FEED_RULE_START) {
      report({ category: "tracker_detected", url: origin, risk_score: 0,
        reason: `Custom tracker/feed rule ${ruleId} detected a third-party request.`,
        action: "Tracker detected", source: "extension-debug" });
      report({ category: "tracker_blocked", url: origin, risk_score: 0,
        reason: `Custom tracker/feed rule ${ruleId} blocked a third-party request.`,
        action: "Request blocked", source: "extension-debug" });
    }
  });
}

applyRules();