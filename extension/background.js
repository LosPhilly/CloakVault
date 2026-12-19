const DAEMON_URL = "http://127.0.0.1:8787";

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || msg.type !== "CLOAK_SYNC_SANITIZE") return false;
  chrome.permissions.contains({ origins: ["http://127.0.0.1:8787/*"] }, (granted) => {
    if (!granted) {
      sendResponse({ ok: false, skipped: true });
      return;
    }
    fetch(`${DAEMON_URL}/v1/sanitize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: msg.text || "" })
    })
      .then(r => r.json())
      .then(data => sendResponse({ ok: true, data }))
      .catch(() => sendResponse({ ok: false }));
  });
  return true;
});
