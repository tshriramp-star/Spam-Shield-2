const API = "http://127.0.0.1:8765";
const $ = (id) => document.getElementById(id);

async function authFetch(path, options = {}) {
  const { apiToken } = await chrome.storage.local.get({ apiToken: "" });
  if (!apiToken) throw new Error("Save the local API token first.");
  return fetch(`${API}${path}`, { ...options, headers: { "Authorization": `Bearer ${apiToken}`, "Content-Type": "application/json", ...options.headers } });
}
async function loadEntries() {
  try {
    const response = await authFetch("/api/whitelist");
    if (!response.ok) throw new Error("Could not load allowlist.");
    const { entries } = await response.json();
    await chrome.storage.local.set({ allowedDomains: entries.map((entry) => entry.host) });
    $("entries").replaceChildren(...entries.map((entry) => {
      const item = document.createElement("li");
      const host = document.createElement("span"); host.textContent = entry.host;
      const remove = document.createElement("button"); remove.textContent = "Remove";
      remove.addEventListener("click", async () => { await authFetch(`/api/whitelist/${entry.id}`, { method: "DELETE" }); loadEntries(); });
      item.append(host, remove); return item;
    }));
  } catch (error) { $("message").textContent = error.message; }
}

chrome.storage.local.get({ apiToken: "" }).then(({ apiToken }) => { $("token").value = apiToken; });
chrome.storage.local.get({ feedUrl: "" }).then(({ feedUrl }) => { $("feed").value = feedUrl; });
$("save").addEventListener("click", async () => {
  await chrome.storage.local.set({ apiToken: $("token").value.trim() });
  $("message").textContent = "Token saved in this Chrome profile.";
  loadEntries();
});
$("check").addEventListener("click", async () => {
  try {
    const status = await fetch("http://127.0.0.1:8765/api/status", { signal: AbortSignal.timeout(3000) });
    if (!status.ok) throw new Error("Request failed.");
    const response = await authFetch("/api/auth/check");
    if (response.status === 401) throw new Error("Authentication failed: invalid local API token.");
    if (!response.ok) throw new Error("Request failed while verifying authentication.");
    $("message").textContent = "Connected: authentication verified.";
  } catch (error) { $("message").textContent = error.name === "TimeoutError" ? "Backend offline." : error.message; }
});
$("add").addEventListener("click", async () => {
  try {
    const response = await authFetch("/api/whitelist", { method: "POST", body: JSON.stringify({ host: $("host").value }) });
    const data = await response.json(); if (!response.ok) throw new Error(data.detail || "Could not add host.");
    $("host").value = ""; loadEntries();
  } catch (error) { $("message").textContent = error.message; }
});
$("load").addEventListener("click", async () => {
  const url = $("feed").value.trim();
  try {
    if (!url.startsWith("https://")) throw new Error("Feed URL must use HTTPS.");
    const parsedUrl = new URL(url);
    const permission = await chrome.permissions.request({ origins: [`${parsedUrl.origin}/*`] });
    if (!permission) throw new Error("Chrome permission was not granted for this feed host.");
    await chrome.storage.local.set({ feedUrl: url });
    const result = await chrome.runtime.sendMessage({ type: "refresh-feed" });
    if (!result?.refreshed) throw new Error("Feed could not be fetched. Verify the URL, host permission, and network access.");
    const { customDomains, feedUpdatedAt } = await chrome.storage.local.get({ customDomains: [], feedUpdatedAt: "" });
    $("message").textContent = `Loaded ${customDomains.length} host rules. Last refresh: ${new Date(feedUpdatedAt).toLocaleString()}.`;
  } catch (error) { $("message").textContent = error.message; }
});
$("notifications").addEventListener("click", () => chrome.tabs.create({ url: "chrome://settings/content/notifications" }));
loadEntries();