const DEFAULT_SERVER = "http://localhost:5000";

async function getServerUrl() {
  const data = await chrome.storage.sync.get({ serverUrl: DEFAULT_SERVER });
  return (data.serverUrl || DEFAULT_SERVER).replace(/\/+$/, "");
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || msg.type !== "ff-scan") {
    return undefined;
  }

  (async () => {
    try {
      const server = await getServerUrl();
      const resp = await fetch(`${server}/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(msg.email),
      });
      if (!resp.ok) {
        throw new Error(`server returned HTTP ${resp.status}`);
      }
      sendResponse({ ok: true, result: await resp.json() });
    } catch (err) {
      sendResponse({ ok: false, error: String(err) });
    }
  })();

  return true; // keep the message channel open for the async response
});
