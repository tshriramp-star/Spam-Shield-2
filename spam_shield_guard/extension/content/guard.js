(() => {
  let protectionEnabled = true;
  const suspicious = /(login|signin|verify|account|password|wallet|payment|gift|prize|urgent|suspended)/i;
  const lookalikes = ["paypa1", "g00gle", "micros0ft", "amaz0n", "faceb00k"];

  chrome.storage.local.get({ protectionEnabled: true, allowedDomains: [], popupAllowedHosts: [] }).then((settings) => {
    protectionEnabled = settings.protectionEnabled;
    document.dispatchEvent(new CustomEvent("ssg-protection-state", { detail: {
      enabled: protectionEnabled,
      allowedHosts: [...new Set([...(settings.allowedDomains || []), ...(settings.popupAllowedHosts || [])])]
    } }));
  });
  chrome.runtime.onMessage.addListener((message) => {
    if (message?.type === "protection-state") {
      protectionEnabled = message.enabled;
      document.dispatchEvent(new CustomEvent("ssg-protection-state", { detail: {
        enabled: protectionEnabled,
        allowedHosts: Array.isArray(message.allowedHosts) ? message.allowedHosts : []
      } }));
    }
  });

  document.addEventListener("ssg-popup-detected", (event) => {
    chrome.runtime.sendMessage({ type: "event", event: {
      category: "popup_detected", url: location.origin, risk_score: 5,
      reason: "A script requested a browser popup.", action: "Popup detected", source: "extension"
    }}).catch(() => {});
  });

  document.addEventListener("ssg-popup-allowed", (event) => {
    chrome.runtime.sendMessage({ type: "event", event: {
      category: "popup_allowed", url: location.origin, risk_score: 0,
      reason: "Popup protection allowlist or disabled protection permitted the popup.", action: "Popup allowed", source: "extension"
    }}).catch(() => {});
  });

  document.addEventListener("ssg-popup-blocked", (event) => {
    chrome.runtime.sendMessage({ type: "event", event: {
      category: "popup_blocked", url: location.origin, risk_score: 10,
      reason: "window.open() was called without a current user activation.", action: "Popup prevented", source: "extension"
    }}).catch(() => {});
  });

  document.addEventListener("click", (event) => {
    if (!protectionEnabled || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const anchor = event.composedPath().find((node) => node instanceof HTMLAnchorElement && node.href);
    if (!anchor) return;
    let destination;
    try { destination = new URL(anchor.href); } catch { return; }
    if (!/^https?:$/.test(destination.protocol)) return;
    const host = destination.hostname.toLowerCase();
    const suspiciousLink = suspicious.test(destination.pathname + destination.search) ||
      lookalikes.some((part) => host.split(".").some((label) => label.includes(part))) ||
      destination.username.length > 0;
    if (!suspiciousLink || destination.origin === location.origin) return;
    event.preventDefault();
    const accepted = window.confirm(`Spam Shield Guard noticed a suspicious link:\n\n${destination.hostname}\n\nOpen it anyway?`);
    chrome.runtime.sendMessage({ type: "event", event: {
      category: "redirect_warning", url: destination.origin, risk_score: 30,
      reason: "A user-clicked link matched a local suspicious URL pattern.",
      action: accepted ? "User chose to continue" : "Navigation cancelled", source: "extension"
    }}).catch(() => {});
    if (accepted) {
      if (anchor.target === "_blank") window.open(destination.href, "_blank", "noopener");
      else location.assign(destination.href);
    }
  }, true);
})();