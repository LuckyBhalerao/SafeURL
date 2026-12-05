/**
 * SafeURL - Chrome Extension Background Service Worker (Manifest V3)
 * Monitors active tab navigations, coordinates real-time threat evaluations with the
 * FastAPI backend, manages per-tab risk badges, and prevents redundant requests.
 */

const API_ENDPOINTS = [
  "http://127.0.0.1:8001/predict",
  "http://localhost:8001/predict",
  "http://127.0.0.1:8000/predict",
  "http://localhost:8000/predict"
];

// In-memory cache of currently tracked URL and in-flight checks per tab
const tabCache = new Map();
const inFlightChecks = new Set();

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  // Only evaluate when the page has completed loading and has a valid URL
  if (changeInfo.status !== "complete" || !tab.url) return;
  evaluateUrl(tabId, tab.url);
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  tabCache.delete(tabId);
  try {
    await chrome.storage.local.remove([`result_${tabId}`, `error_${tabId}`]);
  } catch (err) {
    // Suppress storage removal errors for closed tabs
  }
});

/**
 * Attempts to analyze a URL using available local API endpoints with timeout.
 */
async function sendPredictionRequest(url) {
  for (const endpoint of API_ENDPOINTS) {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 6000);

      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, source: "extension" }),
        signal: controller.signal
      });

      clearTimeout(timeoutId);

      if (response.ok) {
        return await response.json();
      }
    } catch (err) {
      // Try next endpoint fallback
    }
  }
  throw new Error("Unable to reach SafeURL API server on localhost.");
}

/**
 * Evaluates website safety and updates extension state and UI badges.
 */
async function evaluateUrl(tabId, url) {
  // Filter out internal browser schemes (chrome://, about:, file:, edge:, etc.)
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return;
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }

  // Deduplication: Avoid re-checking if the URL on this tab has already been checked
  if (tabCache.get(tabId) === url) return;

  const flightKey = `${tabId}:${url}`;
  if (inFlightChecks.has(flightKey)) return;
  inFlightChecks.add(flightKey);

  try {
    const data = await sendPredictionRequest(url);

    // Stale check verification: Verify the user has not navigated away while awaiting response
    try {
      const currentTab = await chrome.tabs.get(tabId);
      if (!currentTab || currentTab.url !== url) return;
    } catch {
      return; // Tab was closed in the interim
    }

    // Cache verified URL for this tab
    tabCache.set(tabId, url);

    // Persist evaluation result for the popup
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

    await chrome.storage.local.set({
      [`result_${tabId}`]: payload,
      [`error_${tabId}`]: null
    });

    // Update browser action badge
    if (data.prediction === 1) {
      // Phishing Warning Badge
      chrome.action.setBadgeText({ tabId, text: "!" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#DC2626" });
    } else {
      // Clean / Candidate Legitimate Badge
      chrome.action.setBadgeText({ tabId, text: "OK" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#16A34A" });
    }
  } catch (error) {
    // Record API error state so popup can notify user
    await chrome.storage.local.set({
      [`error_${tabId}`]: {
        url,
        message: "API server offline. Please start the backend service.",
        checkedAt: Date.now()
      }
    });
    chrome.action.setBadgeText({ tabId, text: "?" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#64748B" });
  } finally {
    inFlightChecks.delete(flightKey);
  }
}

// Listen for messages from popup (e.g. manual re-scan triggers)
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "TRIGGER_SCAN" && message.tabId && message.url) {
    tabCache.delete(message.tabId);
    evaluateUrl(message.tabId, message.url).then(() => {
      sendResponse({ status: "completed" });
    });
    return true; // Keep channel open for async response
  }
});
