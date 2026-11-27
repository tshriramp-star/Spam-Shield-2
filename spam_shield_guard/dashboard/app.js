const API = "";
const pages = {
  overview: "Security Overview", popup: "Popup Protection", ads: "Ad Blocker", trackers: "Tracker Protection",
  phishing: "Phishing Scanner", scanner: "URL Scanner", intel: "Threat Intelligence", activity: "Blocked Activity",
  allowlist: "Website Allowlist", browser: "Browser Integration", settings: "Settings", reports: "Security Reports", account: "Account Management"
};
const $ = (id) => document.getElementById(id);
let cachedEvents = [];
let cachedStats = {};
let serviceStatus = null;

function token() { return localStorage.getItem("ssg-api-token") || ""; }
async function api(path, options = {}, privileged = false) {
  const headers = { "Content-Type": "application/json", ...options.headers };
  if (privileged && token()) headers.Authorization = `Bearer ${token()}`;
  const response = await fetch(`${API}${path}`, { ...options, headers, signal: AbortSignal.timeout(5000) });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || `Local service returned ${response.status}`);
  return body;
}
function showPage(name) {
  if (!pages[name]) name = "overview";
  document.querySelectorAll(".page").forEach((section) => section.classList.toggle("active", section.id === `page-${name}`));
  document.querySelectorAll(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.page === name));
  $("page-title").textContent = pages[name];
  history.replaceState(null, "", `#${name}`);
}
function eventRow(event, compact = false) {
  const row = document.createElement("tr");
  const values = compact
    ? [event.category.replaceAll("_", " "), event.host || "—", event.reason, new Date(event.created_at).toLocaleString()]
    : [event.category.replaceAll("_", " "), event.host || "—", event.reason, new Date(event.created_at).toLocaleString()];
  values.forEach((value) => { const cell = document.createElement("td"); cell.textContent = value; row.append(cell); });
  return row;
}
function renderEvents() {
  const recent = $("recent-events"); const all = $("all-events");
  recent.replaceChildren(...cachedEvents.slice(0, 6).map((event) => eventRow(event, true)));
  all.replaceChildren(...cachedEvents.map((event) => eventRow(event)));
  $("recent-empty").classList.toggle("hidden", cachedEvents.length > 0);
  $("activity-empty").classList.toggle("hidden", cachedEvents.length > 0);
}
function setProtection(enabled) {
  ["overview-toggle", "settings-toggle"].forEach((id) => {
    const button = $(id); button.setAttribute("aria-pressed", String(enabled));
    button.querySelector("b").textContent = enabled ? "Protection on" : "Protection paused";
  });
  $("overview-status").textContent = enabled ? "Protection enabled" : "Protection paused";
  $("status-copy").textContent = enabled ? "Extension network rules and page-level guards are enabled." : "Extension-controlled rules and page-level guards are paused.";
  ["popup-state", "ad-state", "tracker-state"].forEach((id) => {
    $(id).textContent = enabled ? "ACTIVE" : "PAUSED";
    $(id).classList.toggle("muted", !enabled);
  });
}
function setStats(stats) {
  cachedStats = stats;
  $("metric-total").textContent = stats.total_blocked_requests ?? 0;
  $("metric-popup").textContent = stats.popup_attempts_blocked ?? 0;
  $("metric-suspicious").textContent = stats.suspicious_urls_detected ?? 0;
  $("metric-trackers").textContent = stats.trackers_blocked ?? 0;
  $("tracker-count").textContent = stats.trackers_blocked ?? 0;
  $("report-summary").textContent = `${stats.events_total ?? 0} recorded events · ${stats.total_blocked_requests ?? 0} recorded network blocks · ${stats.suspicious_urls_detected ?? 0} suspicious URL scans`;
}
async function refreshActivity() {
  if (!token()) { cachedEvents = []; renderEvents(); return; }
  const category = $("event-category")?.value || "";
  const severity = $("event-severity")?.value || "";
  const query = $("event-search")?.value.trim() || "";
  const date = $("event-date")?.value || "";
  const params = new URLSearchParams({ limit: "100" });
  if (category) params.set("category", category);
  if (severity) params.set("severity", severity);
  if (query) params.set("q", query);
  if (date) { params.set("date_from", `${date}T00:00:00Z`); params.set("date_to", `${date}T23:59:59Z`); }
  try {
    cachedEvents = (await api(`/api/events?${params}`, {}, true)).events;
    renderEvents();
  } catch (error) { $("activity-empty").textContent = error.message; }
}

async function refreshProtectionMetrics() {
  try {
    const stats = await api("/api/statistics");
    $("popups-detected-count").textContent = stats.categories?.popup_detected ?? 0;
    $("popups-blocked-count").textContent = stats.categories?.popup_blocked ?? 0;
    $("popups-allowed-count").textContent = stats.categories?.popup_allowed ?? 0;
    $("ads-detected-count").textContent = stats.categories?.ad_detected ?? 0;
    $("ads-blocked-count").textContent = stats.categories?.ad_blocked ?? 0;
  } catch { /* Leave metrics unavailable rather than fabricated. */ }
}

async function refresh() {
  try {
    const [status, stats] = await Promise.all([api("/api/status"), api("/api/statistics")]);
    serviceStatus = status;
    $("service-label").textContent = status.service === "running" ? "Local service online" : "Local service unavailable";
    $("service-label").previousElementSibling.classList.toggle("on", status.service === "running");
    $("connection-detail").textContent = `API at 127.0.0.1:8765 · SQLite ${status.database}`;
    setProtection(status.protection_enabled);
    setStats(stats);
    if (token()) {
      try {
        await api("/api/auth/check", {}, true);
        $("connection-state").textContent = "CONNECTED";
        $("connection-state").classList.remove("muted");
        $("connection-detail").textContent = `API at 127.0.0.1:8765 · SQLite ${status.database}`;
        cachedEvents = (await api("/api/events?limit=100", {}, true)).events;
        renderEvents();
      } catch (error) {
        $("connection-state").textContent = "AUTHENTICATION FAILED";
        $("connection-state").classList.add("muted");
        $("connection-detail").textContent = error.message;
        $("settings-message").textContent = error.message;
      }
      try {
        const { entries } = await api("/api/whitelist", {}, true);
        renderAllowlist(entries);
      } catch (error) { $("allow-error").textContent = error.message; }
    } else {
      $("connection-state").textContent = "TOKEN REQUIRED";
      $("connection-state").classList.add("muted");
      cachedEvents = [];
      renderEvents();
      $("connection-detail").textContent = "Connected. Add the local API token in Settings to view personal events and edit the allowlist.";
    }
  } catch {
    $("service-label").textContent = "Local service offline";
    $("service-label").previousElementSibling.classList.remove("on");
    $("connection-state").textContent = "OFFLINE";
    $("connection-state").classList.add("muted");
    $("overview-status").textContent = "Service unavailable";
    $("status-copy").textContent = "No current protection state or statistics can be confirmed.";
    ["metric-total", "metric-popup", "metric-suspicious", "metric-trackers", "tracker-count"].forEach((id) => $(id).textContent = "—");
  }
}
function renderAllowlist(entries) {
  const list = $("allow-items");
  list.replaceChildren(...entries.map((entry) => {
    const item = document.createElement("li"); const host = document.createElement("span"); host.textContent = entry.host;
    const remove = document.createElement("button"); remove.textContent = "Remove exception";
    remove.addEventListener("click", async () => {
      try { await api(`/api/whitelist/${entry.id}`, { method: "DELETE" }, true); await refresh(); }
      catch (error) { $("allow-error").textContent = error.message; }
    });
    item.append(host, remove); return item;
  }));
}
function renderScan(result, target) {
  const container = $(target); container.replaceChildren(); container.classList.remove("hidden");
  container.classList.add(`risk-${result.risk_level || "medium"}`);
  const title = document.createElement("h3");
  title.textContent = `${result.verdict || (result.risk_level || "review").toUpperCase()} · ${result.risk_score}/100 · ${result.host || "Invalid URL"}`;
  const summary = document.createElement("p"); summary.textContent = `${result.detection_reason || result.recommended_action} External reputation: ${result.external_provider_status || "not_requested"}.`;
  const reasons = document.createElement("ul");
  result.reasons.forEach((reason) => { const item = document.createElement("li"); item.textContent = reason; reasons.append(item); });
  container.append(title, summary, reasons);
}
async function scan(formId, inputId, outputId) {
  const value = $(inputId).value.trim();
  try {
    const consentId = inputId === "phishing-url" ? "phishing-consent" : "scanner-consent";
    const result = await api("/api/scan/url", { method: "POST", body: JSON.stringify({ url: value, external_consent: $(consentId)?.checked === true }) });
    renderScan(result, outputId); await refresh();
  } catch (error) { renderScan({ risk_level: "high", risk_score: 100, host: "Input error", recommended_action: error.message, reasons: ["The local scanner could not process this URL."] }, outputId); }
}

document.querySelectorAll("[data-page]").forEach((button) => button.addEventListener("click", () => showPage(button.dataset.page)));
document.querySelectorAll("[data-jump]").forEach((button) => button.addEventListener("click", () => showPage(button.dataset.jump)));
$("navigation").addEventListener("click", (event) => { const button = event.target.closest("[data-page]"); if (button) showPage(button.dataset.page); });
$("refresh").addEventListener("click", refresh);
$("activity-refresh").addEventListener("click", refreshActivity);
$("event-search-button")?.addEventListener("click", refreshActivity);
$("event-category")?.addEventListener("change", refreshActivity);
$("event-severity")?.addEventListener("change", refreshActivity);
$("event-date")?.addEventListener("change", refreshActivity);
$("activity-clear")?.addEventListener("click", async () => {
  if (!confirm("Clear all persisted security events?")) return;
  try { await api("/api/events", { method: "DELETE" }, true); await refreshActivity(); await refresh(); } catch (error) { $("activity-empty").textContent = error.message; }
});
$("overview-toggle").addEventListener("click", toggleProtection);
$("settings-toggle").addEventListener("click", toggleProtection);
async function refreshHistorySetting() {
  try {
    const status = await api("/api/scans/settings");
    $("history-toggle").setAttribute("aria-pressed", String(status.scan_history_enabled));
    $("history-toggle").querySelector("b").textContent = status.scan_history_enabled ? "History on" : "History off";
  } catch { /* Leave the control in an unknown state. */ }
}
$("history-toggle")?.addEventListener("click", async () => {
  if (!token()) { showPage("settings"); $("settings-message").textContent = "Save the local API token before changing scan history."; return; }
  const enabled = $("history-toggle").getAttribute("aria-pressed") !== "true";
  try {
    const result = await api("/api/scans/settings", { method: "POST", body: JSON.stringify({ enabled }) }, true);
    $("history-toggle").setAttribute("aria-pressed", String(result.scan_history_enabled));
    $("history-toggle").querySelector("b").textContent = result.scan_history_enabled ? "History on" : "History off";
  } catch (error) { $("settings-message").textContent = error.message; }
});
async function toggleProtection() {
  if (!token()) { showPage("settings"); $("settings-message").textContent = "Set the local API token before changing protection state."; return; }
  try { const result = await api("/api/control", { method: "POST", body: JSON.stringify({ enabled: !serviceStatus.protection_enabled }) }, true); setProtection(result.protection_enabled); serviceStatus.protection_enabled = result.protection_enabled; }
  catch (error) { $("settings-message").textContent = error.message; }
}
$("token-form").addEventListener("submit", async (event) => {
  event.preventDefault(); localStorage.setItem("ssg-api-token", $("api-token").value.trim());
  $("settings-message").textContent = "Token saved in this browser profile."; await refresh();
});
$("api-token").value = token();
$("phishing-form").addEventListener("submit", (event) => { event.preventDefault(); scan("phishing-form", "phishing-url", "phishing-result"); });
$("scanner-form").addEventListener("submit", (event) => { event.preventDefault(); scan("scanner-form", "scanner-url", "scanner-result"); });
$("allow-form").addEventListener("submit", async (event) => {
  event.preventDefault(); $("allow-error").textContent = "";
  try {
    await api("/api/whitelist", { method: "POST", body: JSON.stringify({ host: $("allow-host").value.trim() }) }, true);
    $("allow-host").value = ""; await refresh();
  } catch (error) { $("allow-error").textContent = error.message; }
});
$("export-report").addEventListener("click", () => {
  const report = { generated_at: new Date().toISOString(), source: "local Spam Shield Guard service", statistics: cachedStats, events: cachedEvents };
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const link = document.createElement("a"); link.href = URL.createObjectURL(blob); link.download = "spam-shield-report.json"; link.click(); URL.revokeObjectURL(link.href);
});
async function refreshTrackerSummary() {
  try {
    const status = await api("/api/tracker/statistics");
    $("tracker-detected-count").textContent = status.detected ?? 0;
    $("tracker-blocked-count").textContent = status.blocked ?? 0;
    $("tracker-allowed-count").textContent = status.allowed ?? 0;
    $("tracker-top-domains").replaceChildren(...(status.top_domains || []).map((item) => {
      const row = document.createElement("li");
      row.textContent = `${item.host} · ${item.count}`;
      return row;
    }));
  } catch (error) {
    $("tracker-detected-count").textContent = "—";
  }
}

let cachedScanHistory = [];
async function refreshScanHistory() {
  if (!token()) { $("scan-history-rows").replaceChildren(); return; }
  try {
    const verdict = $("history-verdict")?.value || "";
    const query = $("history-search")?.value.trim() || "";
    const path = `/api/scans?limit=100${verdict ? `&verdict=${encodeURIComponent(verdict)}` : ""}${query ? `&q=${encodeURIComponent(query)}` : ""}`;
    const { entries } = await api(path, {}, true);
    cachedScanHistory = entries;
    const rows = entries.map((entry) => {
      const tr = document.createElement("tr");
      [entry.verdict, String(entry.risk_score), entry.host || "—", entry.provider_status, new Date(entry.created_at).toLocaleString()].forEach((value) => {
        const td = document.createElement("td"); td.textContent = value; tr.append(td);
      });
      const actions = document.createElement("td");
      const remove = document.createElement("button"); remove.textContent = "Delete";
      remove.addEventListener("click", async () => {
        await api(`/api/scans/${entry.id}`, { method: "DELETE" }, true); await refreshScanHistory();
      });
      actions.append(remove); tr.append(actions); return tr;
    });
    $("scan-history-rows").replaceChildren(...rows);
  } catch (error) {
    $("scan-history-rows").textContent = "";
  }
}

async function refreshReputation() {
  try {
    const status = await api("/api/reputation/status");
    $("reputation-state").textContent = status.status;
    $("reputation-state").classList.toggle("muted", status.status !== "CONNECTED");
    $("reputation-detail").textContent = status.configured
      ? `Google Safe Browsing key is configured on the backend; provider status: ${status.status}.`
      : "Google Safe Browsing key is missing. Local heuristics remain available.";
    $("reputation-success").textContent = status.last_successful_check || "Never";
    $("reputation-error").textContent = status.last_error || "None";
    $("reputation-checks").textContent = status.reputation_checks ?? 0;
    $("reputation-malicious").textContent = status.malicious_matches ?? 0;
    $("reputation-unknown").textContent = status.unknown_results ?? 0;
  } catch (error) {
    $("reputation-state").textContent = "ERROR";
    $("reputation-detail").textContent = error.message;
  }
}

$("reputation-check")?.addEventListener("click", async () => {
  try { await api("/api/reputation/check", { method: "POST" }); }
  catch (error) { $("reputation-error").textContent = error.message; }
  await refreshReputation();
});
$("export-history")?.addEventListener("click", () => {
  const blob = new Blob([JSON.stringify({ generated_at: new Date().toISOString(), entries: cachedScanHistory }, null, 2)], { type: "application/json" });
  const link = document.createElement("a"); link.href = URL.createObjectURL(blob); link.download = "spam-shield-scan-history.json"; link.click(); URL.revokeObjectURL(link.href);
});
$("history-search-button")?.addEventListener("click", refreshScanHistory);
$("history-verdict")?.addEventListener("change", refreshScanHistory);
$("clear-history")?.addEventListener("click", async () => {
  if (!token()) return;
  try { await api("/api/scans", { method: "DELETE" }, true); await refreshScanHistory(); } catch (error) { /* Show no fake success. */ }
});
$("reputation-cache-clear")?.addEventListener("click", async () => {
  if (!token()) { $("reputation-detail").textContent = "Save the local API token before clearing provider cache."; showPage("settings"); return; }
  try { await api("/api/reputation/cache/clear", { method: "POST" }, true); await refreshReputation(); }
  catch (error) { $("reputation-error").textContent = error.message; }
});

showPage(location.hash.slice(1) || "overview");
refresh();
refreshReputation();
refreshTrackerSummary();
refreshProtectionMetrics();
refreshScanHistory();
refreshHistorySetting();
refreshProtectionMode();

async function refreshProtectionMode() {
  try {
    const result = await api("/api/settings/protection-mode");
    $("ad-protection-mode").value = result.mode;
  } catch { $("ad-protection-mode").value = "standard"; }
}
$("ad-protection-mode")?.addEventListener("change", async (event) => {
  if (!token()) { showPage("settings"); $("settings-message").textContent = "Save the local API token before changing protection mode."; return; }
  try {
    await api("/api/settings/protection-mode", { method: "POST", body: JSON.stringify({ mode: event.target.value }) }, true);
  } catch (error) { $("settings-message").textContent = error.message; }
});
$("rotate-token")?.addEventListener("click", async () => {
  if (!token()) { $("account-message").textContent = "Save the local API token before rotation."; return; }
  if (!confirm("Rotate the local API token? Existing extension and dashboard tokens will stop working.")) return;
  try {
    const result = await api("/api/auth/rotate", { method: "POST" }, true);
    $("account-message").textContent = result.message;
  } catch (error) { $("account-message").textContent = error.message; }
});
$("local-data-clear")?.addEventListener("click", async () => {
  if (!token() || !confirm("Clear security events and scan history?")) return;
  try {
    await api("/api/events", { method: "DELETE" }, true);
    await api("/api/scans", { method: "DELETE" }, true);
    $("account-message").textContent = "Local security events and scan history cleared.";
    await refreshActivity(); await refreshScanHistory(); await refresh();
  } catch (error) { $("account-message").textContent = error.message; }
});