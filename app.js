const fileInput = document.getElementById("binFile");
const passwordInput = document.getElementById("password");
const decryptBtn = document.getElementById("decryptBtn");
const clearBtn = document.getElementById("clearBtn");
const copyBtn = document.getElementById("copyBtn");
const statusEl = document.getElementById("status");
const outputEl = document.getElementById("output");

function setStatus(message, type = "") {
  statusEl.textContent = message;
  statusEl.className = `status ${type}`.trim();
}

function formatAsBeautifulJson(text) {
  try {
    const parsed = JSON.parse(text);
    return JSON.stringify(parsed, null, 2);
  } catch {
    return text;
  }
}

async function handleDecrypt() {
  const file = fileInput.files[0];
  const password = passwordInput.value;

  if (!file) {
    setStatus("Please select a .bin file first.", "bad");
    return;
  }

  if (!password) {
    setStatus("Please enter a password.", "bad");
    return;
  }

  setStatus("Decrypting locally in browser...", "");
  outputEl.textContent = "";

  try {
    const plainText = await window.decryptVerifyBackup(file, password);
    const pretty = formatAsBeautifulJson(plainText);
    outputEl.textContent = pretty;
    setStatus("Decryption successful.", "ok");
  } catch (err) {
    outputEl.textContent = "";
    setStatus(`Decryption failed: ${err.message}`, "bad");
  }
}

decryptBtn.addEventListener("click", handleDecrypt);

clearBtn.addEventListener("click", () => {
  fileInput.value = "";
  passwordInput.value = "";
  outputEl.textContent = "";
  setStatus("");
});

copyBtn.addEventListener("click", async () => {
  const text = outputEl.textContent;
  if (!text) {
    setStatus("Nothing to copy yet.", "bad");
    return;
  }

  try {
    await navigator.clipboard.writeText(text);
    setStatus("Output copied to clipboard.", "ok");
  } catch {
    setStatus("Clipboard copy failed. You can select and copy manually.", "bad");
  }
});
