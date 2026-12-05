/**
 * SafeURL - Chrome Extension Popup UI Controller
 * Renders real-time security telemetry, initiates manual evaluations,
 * and maintains strict DOM security policies with safe text/node manipulation.
 */

const targetUrlEl = document.getElementById("targetUrl");
const statusContainer = document.getElementById("statusContainer");
const metricsContainer = document.getElementById("metricsContainer");
const riskLevelEl = document.getElementById("riskLevel");
const confidenceValEl = document.getElementById("confidenceVal");
const schemeValEl = document.getElementById("schemeVal");
const timestampValEl = document.getElementById("timestampVal");
const rescanBtn = document.getElementById("rescanBtn");
const btnIcon = document.getElementById("btnIcon");
const btnText = document.getElementById("btnText");

let activeTabId = null;
let currentTabUrl = null;

async function initPopup() {
  setLoadingState(true, "Scanning active tab...");

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

    if (!tab || !tab.url) {
      showNoticeCard("offline", "No Active Tab", "Unable to detect the active website URL.");
      setLoadingState(false);
      return;
    }

    activeTabId = tab.id;
    currentTabUrl = tab.url;
    targetUrlEl.textContent = currentTabUrl;

    // Check if internal browser page
    if (!currentTabUrl.startsWith("http://") && !currentTabUrl.startsWith("https://")) {
      showNoticeCard("offline", "Internal Browser Page", "Browser internal pages cannot be analyzed.");
      metricsContainer.style.display = "none";
      rescanBtn.disabled = true;
      setLoadingState(false);
      return;
    }

    // Check storage for pre-computed background result
    const storageData = await chrome.storage.local.get([
      `result_${tab.id}`,
      `error_${tab.id}`
    ]);

    const cachedResult = storageData[`result_${tab.id}`];
    const cachedError = storageData[`error_${tab.id}`];

    if (cachedResult && cachedResult.url === currentTabUrl) {
      renderResult(cachedResult);
      setLoadingState(false);
    } else if (cachedError && cachedError.url === currentTabUrl) {
      renderError(cachedError.message);
      setLoadingState(false);
    } else {
      // Trigger live evaluation
      await performScan(currentTabUrl);
    }
  } catch (err) {
    renderError("Error inspecting tab: " + (err.message || "Unknown error"));
    setLoadingState(false);
  }
}

async function performScan(url) {
  setLoadingState(true, "Analyzing threat patterns...");

  const endpoints = [
    "http://127.0.0.1:8001/predict",
    "http://localhost:8001/predict",
    "http://127.0.0.1:8000/predict",
    "http://localhost:8000/predict"
  ];

  // Check for custom backend URL configured by user
  try {
    const config = await chrome.storage.local.get("custom_api_url");
    if (config?.custom_api_url) {
      endpoints.unshift(config.custom_api_url.replace(/\/+$/, "") + "/predict");
    }
  } catch (e) {}

  let scanSuccess = false;

  for (const endpoint of endpoints) {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 6000);

      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, source: "extension" }),
        signal: controller.signal
      });

      clearTimeout(timeoutId);

      if (res.ok) {
        const data = await res.json();
        const payload = {
          url: data.url,
          prediction: data.prediction,
          result: data.result,
          risk_level: data.risk_level,
          confidence: data.confidence,
          phishing_probability: data.phishing_probability,
          warning: data.warning,
          model_version: data.model_version,
          checkedAt: Date.now()
        };

        if (activeTabId) {
          await chrome.storage.local.set({
            [`result_${activeTabId}`]: payload,
            [`error_${activeTabId}`]: null
          });
        }

        renderResult(payload);
        scanSuccess = true;
        break;
      }
    } catch (e) {
      // Fallback to next endpoint
    }
  }

  if (!scanSuccess) {
    renderError("Unable to connect to SafeURL API (http://127.0.0.1:8000). Ensure the backend service is running.");
  }

  setLoadingState(false);
}

function renderResult(data) {
  statusContainer.replaceChildren();

  const isPhishing = data.prediction === 1;
  const card = document.createElement("div");
  card.className = `status-card ${isPhishing ? "status-danger" : "status-safe"}`;

  const titleDiv = document.createElement("div");
  titleDiv.className = "status-title";

  const iconSpan = document.createElement("span");
  iconSpan.textContent = isPhishing ? "⚠️" : "🛡️";

  const titleText = document.createElement("span");
  titleText.textContent = isPhishing
    ? "POTENTIAL PHISHING DETECTED"
    : "CANDIDATE LEGITIMATE URL";

  titleDiv.append(iconSpan, titleText);

  const descDiv = document.createElement("div");
  descDiv.className = "status-desc";
  descDiv.textContent = isPhishing
    ? "Heuristic models flagged suspicious lexical traits, obfuscated patterns, or high-risk domain structures."
    : "No dominant phishing indicators were detected across lexical, domain, or structural features.";

  card.append(titleDiv, descDiv);
  statusContainer.appendChild(card);

  // Metrics
  metricsContainer.style.display = "grid";
  riskLevelEl.textContent = data.risk_level || (isPhishing ? "High" : "Low");
  riskLevelEl.style.color = isPhishing ? "#EF4444" : "#10B981";

  const confPercent = Math.round((data.confidence || 0) * 100);
  confidenceValEl.textContent = `${confPercent}%`;

  try {
    const u = new URL(data.url);
    schemeValEl.textContent = u.protocol.replace(":", "").toUpperCase();
  } catch {
    schemeValEl.textContent = "HTTP";
  }

  const timeStr = data.checkedAt ? new Date(data.checkedAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "Just now";
  timestampValEl.textContent = timeStr;
}

function renderError(message) {
  showNoticeCard("offline", "API Service Unavailable", message);
  metricsContainer.style.display = "none";
}

function showNoticeCard(type, title, desc) {
  statusContainer.replaceChildren();

  const card = document.createElement("div");
  card.className = `status-card status-${type}`;

  const titleDiv = document.createElement("div");
  titleDiv.className = "status-title";

  const iconSpan = document.createElement("span");
  iconSpan.textContent = "⚡";

  const titleText = document.createElement("span");
  titleText.textContent = title;

  titleDiv.append(iconSpan, titleText);

  const descDiv = document.createElement("div");
  descDiv.className = "status-desc";
  descDiv.textContent = desc;

  card.append(titleDiv, descDiv);
  statusContainer.appendChild(card);
}

function setLoadingState(isLoading, text = "Scanning...") {
  if (isLoading) {
    rescanBtn.disabled = true;
    btnText.textContent = text;
    btnIcon.replaceChildren();
    const spinner = document.createElement("span");
    spinner.className = "loading-spinner";
    btnIcon.appendChild(spinner);
  } else {
    rescanBtn.disabled = false;
    btnText.textContent = "Re-Scan Active Tab";
    btnIcon.textContent = "🔄";
  }
}

rescanBtn.addEventListener("click", () => {
  if (currentTabUrl) {
    performScan(currentTabUrl);
  }
});

// Run initialization
initPopup();
