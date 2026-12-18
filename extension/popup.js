const DEFAULT_SERVER = "http://localhost:5000";
const input = document.getElementById("serverUrl");
const statusEl = document.getElementById("status");

const normalize = (value) => (value || "").trim().replace(/\/+$/, "") || DEFAULT_SERVER;

chrome.storage.sync.get({ serverUrl: DEFAULT_SERVER }).then(({ serverUrl }) => {
  input.value = serverUrl;
});

document.getElementById("save").addEventListener("click", async () => {
  const url = normalize(input.value);
  input.value = url;
  await chrome.storage.sync.set({ serverUrl: url });
  statusEl.textContent = "Saved.";
});

document.getElementById("test").addEventListener("click", async () => {
  const url = normalize(input.value);
  statusEl.textContent = "Testing…";
  try {
    const resp = await fetch(`${url}/health`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    statusEl.textContent = "✓ Server is reachable.";
  } catch (err) {
    statusEl.textContent = `✗ Cannot reach server: ${err.message}`;
  }
});
