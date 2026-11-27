const API = "http://127.0.0.1:8765";
const $ = (id) => document.getElementById(id);

async function refresh() {
  const settings = await chrome.storage.local.get({ apiToken: "", protectionEnabled: true });
  $("stateText").textContent = settings.protectionEnabled ? "Protection enabled" : "Protection paused";
  $("stateDot").style.background = settings.protectionEnabled ? "#38ce9b" : "#e9ad43";
  $("stateDetail").textContent = "Bundled network rules run in Chrome";
  $("toggle").textContent = settings.protectionEnabled ? "Ⅱ" : "▶";
  if (settings.apiToken) {
    try {
      const status = await fetch(`${API}/api/status`, { signal: AbortSignal.timeout(1500) });
      if (!status.ok) throw new Error("Request failed");
      const response = await fetch(`${API}/api/auth/check`, {
        headers: { Authorization: `Bearer ${settings.apiToken}` }, signal: AbortSignal.timeout(1500)
      });
      if (response.status === 401) { $("stateDetail").textContent = "Authentication failed"; return; }
      if (!response.ok) { $("stateDetail").textContent = "Request failed"; return; }
      $("stateDetail").textContent = "Connected to local service";
    } catch { $("stateDetail").textContent = "Backend offline; browser rules still active"; }
  } else $("stateDetail").textContent = "Add local API token in Settings";
}

$("toggle").addEventListener("click", async () => {
  const settings = await chrome.storage.local.get({ protectionEnabled: true });
  await chrome.storage.local.set({ protectionEnabled: !settings.protectionEnabled });
  refresh();
});
$("dashboard").addEventListener("click", () => chrome.tabs.create({ url: `${API}/` }));
$("options").addEventListener("click", () => chrome.runtime.openOptionsPage());
$("scan-form").addEventListener("submit", async (event) => {
  
  event.preventDefault();
  const url = $("scan-url").value.trim();
  $("scan-result").textContent = "Scanning…";
  try {
    const result = await chrome.runtime.sendMessage({
      type: "scan-url", url, externalConsent: $("scan-consent").checked
    });
    if (!result?.ok) throw new Error(result?.error || "Scan request failed");
    $("scan-result").textContent = `${result.result.verdict} · ${result.result.risk_score}/100 · ${result.result.reputation_reason || result.result.detection_reason}`;
  } catch (error) { $("scan-result").textContent = error.message; }
});
refresh();