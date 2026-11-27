(() => {
  const nativeOpen = window.open;
  let protectionEnabled = true;
  let allowedHosts = [];
  document.addEventListener("ssg-protection-state", (event) => {
    protectionEnabled = event.detail?.enabled !== false;
    allowedHosts = Array.isArray(event.detail?.allowedHosts) ? event.detail.allowedHosts : [];
  });
  window.open = function (url, target, features) {
    document.dispatchEvent(new CustomEvent("ssg-popup-detected", { detail: { target: String(url || "").slice(0, 2048) } }));
    if (!protectionEnabled) {
      document.dispatchEvent(new CustomEvent("ssg-popup-allowed", { detail: { target: String(url || "").slice(0, 2048) } }));
      return nativeOpen.call(window, url, target, features);
    }
    const host = (typeof location !== "undefined" && location.hostname ? location.hostname : "").toLowerCase();
    if (allowedHosts.some((allowed) => host === allowed || host.endsWith("." + allowed))) {
      document.dispatchEvent(new CustomEvent("ssg-popup-allowed", { detail: { target: String(url || "").slice(0, 2048) } }));
      return nativeOpen.call(window, url, target, features);
    }
    if (!navigator.userActivation?.isActive) {
      document.dispatchEvent(new CustomEvent("ssg-popup-blocked", { detail: { target: String(url || "").slice(0, 2048) } }));
      return null;
    }
    document.dispatchEvent(new CustomEvent("ssg-popup-allowed", { detail: { target: String(url || "").slice(0, 2048) } }));
    return nativeOpen.call(window, url, target, features);
  };
})();