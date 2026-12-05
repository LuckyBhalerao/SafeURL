/**
 * SafeURL - React 18 Cybersecurity Dashboard Application
 * Real-time database telemetry, live threat inspector, historical audit logs,
 * ML performance benchmarks, and dedicated Chrome Extension deployment portal.
 */

(function () {
  const { useState, useEffect, useCallback, useMemo, createElement: h } = window.React || {};

  // API Base URL resolution (prioritizes port 8001, uses current origin if served directly)
  const API_BASE =
    (window.location.origin.includes(":8001") || window.location.origin.includes(":8000"))
      ? window.location.origin
      : "http://127.0.0.1:8001";

  function App() {
    const [activeTab, setActiveTab] = useState("overview");
    const [apiOnline, setApiOnline] = useState(false);
    const [healthData, setHealthData] = useState(null);

    // Real Aggregated Database Statistics
    const [stats, setStats] = useState({
      total_scans: 0,
      phishing_count: 0,
      legitimate_count: 0,
      phishing_percentage: 0,
      legitimate_percentage: 0,
      risk_distribution: { Low: 0, Medium: 0, High: 0 },
      recent_scans: []
    });

    // Real Daily Activity & Distribution Data
    const [dailyStats, setDailyStats] = useState([]);
    const [distributionStats, setDistributionStats] = useState({
      risk_distribution: { Low: 0, Medium: 0, High: 0 },
      source_distribution: { dashboard: 0, extension: 0, api: 0 }
    });

    const [modelInfo, setModelInfo] = useState(null);
    const [historyItems, setHistoryItems] = useState([]);
    const [historyTotal, setHistoryTotal] = useState(0);
    const [historySearch, setHistorySearch] = useState("");
    const [historyRisk, setHistoryRisk] = useState("all");
    const [historySource, setHistorySource] = useState("all");
    const [selectedScanDetail, setSelectedScanDetail] = useState(null);

    // Live URL Scanner State
    const [scanUrl, setScanUrl] = useState("");
    const [scanning, setScanning] = useState(false);
    const [scanResult, setScanResult] = useState(null);
    const [scanError, setScanError] = useState(null);
    const [showFeatures, setShowFeatures] = useState(false);

    // Extension Package Health Check
    const [extensionPackageReady, setExtensionPackageReady] = useState(null);

    // Check backend health
    const checkHealth = useCallback(async () => {
      try {
        const res = await fetch(`${API_BASE}/health`);
        if (res.ok) {
          const data = await res.json();
          setApiOnline(true);
          setHealthData(data);
        } else {
          setApiOnline(false);
        }
      } catch {
        setApiOnline(false);
      }
    }, []);

    // Check Extension Package Downloadability
    const checkExtensionPackage = useCallback(async () => {
      try {
        const res = await fetch(`${API_BASE}/api/extension/download`, { method: "HEAD" });
        setExtensionPackageReady(res.ok);
      } catch {
        setExtensionPackageReady(false);
      }
    }, []);

    // Fetch real-time aggregated scan stats from database
    const fetchStats = useCallback(async () => {
      try {
        // Fetch core statistics
        const res = await fetch(`${API_BASE}/stats`);
        if (res.ok) {
          const data = await res.json();
          setStats(data);
        }

        // Fetch true daily breakdown (last 7 days)
        const dailyRes = await fetch(`${API_BASE}/stats/daily?days=7`);
        if (dailyRes.ok) {
          const dailyData = await dailyRes.json();
          setDailyStats(Array.isArray(dailyData) ? dailyData : []);
        }

        // Fetch true source & risk distribution
        const distRes = await fetch(`${API_BASE}/stats/distribution`);
        if (distRes.ok) {
          const distData = await distRes.json();
          setDistributionStats(distData);
        }
      } catch (err) {
        console.error("Failed to load database statistics:", err);
      }
    }, []);

    // Fetch model architecture & benchmark telemetry
    const fetchModelInfo = useCallback(async () => {
      try {
        const res = await fetch(`${API_BASE}/model/info`);
        if (res.ok) {
          const data = await res.json();
          setModelInfo(data);
        }
      } catch (err) {
        console.error("Failed to load model metadata:", err);
      }
    }, []);

    // Fetch scan history with filters
    const fetchHistory = useCallback(async () => {
      try {
        const params = new URLSearchParams({ limit: "50", offset: "0" });
        if (historySearch.trim()) params.append("search", historySearch.trim());
        if (historyRisk !== "all") params.append("risk", historyRisk);
        if (historySource !== "all") params.append("source", historySource);

        const res = await fetch(`${API_BASE}/history?${params.toString()}`);
        if (res.ok) {
          const data = await res.json();
          setHistoryItems(data.items || []);
          setHistoryTotal(data.total || 0);
        }
      } catch (err) {
        console.error("Failed to load history:", err);
      }
    }, [historySearch, historyRisk, historySource]);

    // Initial load and interval polling (every 8 seconds)
    useEffect(() => {
      checkHealth();
      checkExtensionPackage();
      fetchStats();
      fetchModelInfo();
      fetchHistory();

      const timer = setInterval(() => {
        checkHealth();
        fetchStats();
      }, 8000);
      return () => clearInterval(timer);
    }, [checkHealth, checkExtensionPackage, fetchStats, fetchModelInfo, fetchHistory]);

    // Auto-refresh when tab regains focus (e.g. user scanned a URL from Chrome extension)
    useEffect(() => {
      const handleWindowFocus = () => {
        checkHealth();
        fetchStats();
        fetchHistory();
      };
      window.addEventListener("focus", handleWindowFocus);
      return () => window.removeEventListener("focus", handleWindowFocus);
    }, [checkHealth, fetchStats, fetchHistory]);

    // Execute URL Scan
    const handleScan = async (urlToScan) => {
      const target = (urlToScan || scanUrl).trim();
      if (!target) return;

      setScanning(true);
      setScanError(null);
      setScanResult(null);

      try {
        const res = await fetch(`${API_BASE}/predict`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: target, source: "dashboard" })
        });

        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          throw new Error(errData.detail || `HTTP ${res.status}: Scan failed`);
        }

        const data = await res.json();
        setScanResult(data);
        fetchStats();
        fetchHistory();
      } catch (err) {
        setScanError(err.message || "Unable to reach SafeURL API.");
      } finally {
        setScanning(false);
      }
    };

    // Clear History
    const handleClearHistory = async () => {
      if (!window.confirm("Are you sure you want to permanently clear all scan history from the database?")) return;
      try {
        const res = await fetch(`${API_BASE}/history`, { method: "DELETE" });
        if (res.ok) {
          fetchHistory();
          fetchStats();
        }
      } catch (err) {
        alert("Failed to clear history: " + err.message);
      }
    };

    // Load full details for single scan
    const handleInspectScan = async (scanId) => {
      try {
        const res = await fetch(`${API_BASE}/history/${scanId}`);
        if (res.ok) {
          const data = await res.json();
          setSelectedScanDetail(data);
        }
      } catch (err) {
        console.error("Error inspecting scan:", err);
      }
    };

    // Render Navigation Bar
    const renderNavbar = () => {
      return h("nav", { className: "navbar" },
        h("div", { className: "nav-container" },
          h("div", { className: "brand-wrapper" },
            h("div", { className: "brand-shield" },
              h("svg", { fill: "none", viewBox: "0 0 24 24", stroke: "currentColor" },
                h("path", { strokeLinecap: "round", strokeLinejoin: "round", strokeWidth: 2, d: "M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" })
              )
            ),
            h("div", null,
              h("div", { className: "brand-text" }, "Safe", h("span", null, "URL")),
              h("div", { className: "brand-subtitle" }, "Phishing Intelligence System")
            )
          ),
          h("div", { className: "nav-tabs" },
            h("button", {
              className: `nav-tab ${activeTab === "overview" ? "active" : ""}`,
              onClick: () => setActiveTab("overview")
            }, "📊 Overview"),
            h("button", {
              className: `nav-tab ${activeTab === "scanner" ? "active" : ""}`,
              onClick: () => setActiveTab("scanner")
            }, "🔍 URL Scanner"),
            h("button", {
              className: `nav-tab ${activeTab === "history" ? "active" : ""}`,
              onClick: () => setActiveTab("history")
            }, "📜 Scan History"),
            h("button", {
              className: `nav-tab ${activeTab === "analytics" ? "active" : ""}`,
              onClick: () => setActiveTab("analytics")
            }, "📈 Model Telemetry"),
            h("button", {
              className: `nav-tab ${activeTab === "extension" ? "active" : ""}`,
              onClick: () => setActiveTab("extension")
            }, "🧩 Browser Extension")
          ),
          h("div", { className: "nav-status" },
            h("div", { className: `status-badge ${apiOnline ? "online" : "offline"}` },
              h("span", { className: "status-dot" }),
              apiOnline ? "API Online (v2.0)" : "API Disconnected"
            )
          )
        )
      );
    };

    // Render Overview Tab
    const renderOverview = () => {
      // Find maximum daily count to normalize bar chart heights
      const maxDaily = Math.max(...dailyStats.map(d => d.total || 0), 1);
      const sourceDist = distributionStats.source_distribution || { dashboard: stats.total_scans, extension: 0 };
      const totalSources = (sourceDist.dashboard || 0) + (sourceDist.extension || 0) + (sourceDist.api || 0) || 1;
      const pctDash = Math.round(((sourceDist.dashboard || 0) / totalSources) * 100);
      const pctExt = Math.round(((sourceDist.extension || 0) / totalSources) * 100);

      return h("div", null,
        // Metric Cards Grid
        h("div", { className: "stats-grid" },
          h("div", { className: "stat-card blue" },
            h("div", { className: "stat-header" },
              h("span", { className: "stat-title" }, "Total URLs Scanned"),
              h("span", { className: "stat-icon" }, "🌐")
            ),
            h("div", { className: "stat-value" }, stats.total_scans.toLocaleString()),
            h("div", { className: "stat-subtext" }, "Real-time Database Telemetry")
          ),
          h("div", { className: "stat-card red" },
            h("div", { className: "stat-header" },
              h("span", { className: "stat-title" }, "Phishing Threats Flagged"),
              h("span", { className: "stat-icon" }, "⚠️")
            ),
            h("div", { className: "stat-value" }, stats.phishing_count.toLocaleString()),
            h("div", { className: "stat-subtext" }, `${stats.phishing_percentage}% of total scans`)
          ),
          h("div", { className: "stat-card green" },
            h("div", { className: "stat-header" },
              h("span", { className: "stat-title" }, "Candidate Legitimate"),
              h("span", { className: "stat-icon" }, "🛡️")
            ),
            h("div", { className: "stat-value" }, stats.legitimate_count.toLocaleString()),
            h("div", { className: "stat-subtext" }, `${stats.legitimate_percentage}% clean rate`)
          ),
          h("div", { className: "stat-card purple" },
            h("div", { className: "stat-header" },
              h("span", { className: "stat-title" }, "Model Test Accuracy"),
              h("span", { className: "stat-icon" }, "🎯")
            ),
            h("div", { className: "stat-value" }, "98.2%"),
            h("div", { className: "stat-subtext" }, "Held-out validation (22,794 samples)")
          )
        ),

        // Real-Time Daily Scan Activity Chart (Zero Dummy Data)
        h("div", { className: "chart-card" },
          h("div", { className: "chart-header" },
            h("div", null,
              h("h3", { className: "chart-title" }, "Daily Scan Volume & Threat Distribution (Past 7 Days)"),
              h("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "2px" } },
                "Aggregated directly from database scan timestamps"
              )
            ),
            h("div", { className: "chart-legend" },
              h("div", { className: "legend-item" },
                h("span", { className: "legend-dot phishing" }),
                "Phishing Threats"
              ),
              h("div", { className: "legend-item" },
                h("span", { className: "legend-dot legit" }),
                "Legitimate URLs"
              )
            )
          ),
          dailyStats.length > 0
            ? h("div", { className: "bar-chart-container" },
                dailyStats.map((item) => {
                  const phishHeight = Math.max(6, Math.round(((item.phishing || 0) / maxDaily) * 120));
                  const legitHeight = Math.max(6, Math.round(((item.legitimate || 0) / maxDaily) * 120));
                  return h("div", { key: item.date, className: "bar-group" },
                    h("div", { className: "bar-val-tooltip" }, item.total),
                    h("div", { className: "bars-stack" },
                      h("div", {
                        className: "single-bar phishing",
                        style: { height: `${phishHeight}px` },
                        title: `${item.date}: ${item.phishing} phishing detected`
                      }),
                      h("div", {
                        className: "single-bar legit",
                        style: { height: `${legitHeight}px` },
                        title: `${item.date}: ${item.legitimate} clean verified`
                      })
                    ),
                    h("div", { className: "bar-date-label" }, item.date.slice(5))
                  );
                })
              )
            : h("div", { style: { textAlign: "center", padding: "30px", color: "var(--text-muted)", fontSize: "13px" } },
                "No daily scans recorded yet. Perform a scan below to see live activity."
              ),

          // Source Distribution Bar
          h("div", { style: { marginTop: "18px" } },
            h("div", { style: { display: "flex", justifyContent: "space-between", fontSize: "12px", color: "var(--text-secondary)" } },
              h("span", null, "Telemetry Ingestion Sources"),
              h("span", null, `Dashboard: ${pctDash}% | Chrome Extension: ${pctExt}%`)
            ),
            h("div", { className: "dist-bar-wrapper" },
              h("div", { className: "dist-segment dashboard", style: { width: `${pctDash}%` } }),
              h("div", { className: "dist-segment extension", style: { width: `${pctExt}%` } })
            )
          )
        ),

        // Quick Scanner on Overview
        h("div", { className: "scanner-card" },
          h("div", { className: "scanner-header" },
            h("h3", { className: "scanner-title" }, "Quick URL Threat Assessment"),
            h("span", { className: "sample-pills" },
              "Samples: ",
              h("button", {
                className: "sample-pill",
                onClick: () => { setScanUrl("https://github.com/torvalds/linux"); handleScan("https://github.com/torvalds/linux"); }
              }, "Legitimate (GitHub)"),
              h("button", {
                className: "sample-pill",
                onClick: () => { setScanUrl("http://secure-login-account-update.tk/banking/auth.php"); handleScan("http://secure-login-account-update.tk/banking/auth.php"); }
              }, "Phishing (Banking Trap)")
            )
          ),
          h("div", { className: "scanner-input-group" },
            h("input", {
              type: "text",
              className: "scanner-input",
              placeholder: "Enter full target URL (e.g., https://example.com/login)...",
              value: scanUrl,
              onChange: (e) => setScanUrl(e.target.value),
              onKeyDown: (e) => { if (e.key === "Enter") handleScan(); }
            }),
            h("button", {
              className: "btn-primary",
              onClick: () => handleScan(),
              disabled: scanning || !scanUrl.trim()
            }, scanning ? "Scanning..." : "Analyze Threat")
          ),
          scanError && h("div", { style: { color: "var(--danger-red)", marginTop: "10px", fontSize: "13px" } }, "⚠️ " + scanError),
          scanResult && renderResultCard(scanResult)
        ),

        // Recent Scans Table Preview
        h("div", { className: "table-card" },
          h("div", { className: "table-header" },
            h("h3", { className: "scanner-title" }, "Recent Activity Stream"),
            h("button", {
              className: "btn-secondary",
              onClick: () => setActiveTab("history")
            }, "View Complete History →")
          ),
          stats.recent_scans && stats.recent_scans.length > 0
            ? h("div", { className: "data-table-wrapper" },
                h("table", { className: "data-table" },
                  h("thead", null,
                    h("tr", null,
                      h("th", null, "ID"),
                      h("th", null, "URL"),
                      h("th", null, "Source"),
                      h("th", null, "Assessment"),
                      h("th", null, "Risk Level"),
                      h("th", null, "Confidence"),
                      h("th", null, "Timestamp")
                    )
                  ),
                  h("tbody", null,
                    stats.recent_scans.map((item) =>
                      h("tr", { key: item.id },
                        h("td", null, `#${item.id}`),
                        h("td", { className: "url-cell" }, item.url),
                        h("td", null,
                          h("span", {
                            style: {
                              fontSize: "11px",
                              padding: "2px 6px",
                              borderRadius: "4px",
                              background: item.scan_source === "extension" ? "rgba(99, 102, 241, 0.2)" : "rgba(14, 165, 233, 0.2)",
                              color: item.scan_source === "extension" ? "#818cf8" : "var(--accent-cyan)"
                            }
                          }, item.scan_source === "extension" ? "🧩 Extension" : "🖥️ Dashboard")
                        ),
                        h("td", null,
                          h("span", {
                            style: {
                              color: item.prediction === 1 ? "var(--danger-red)" : "var(--safe-green)",
                              fontWeight: "600"
                            }
                          }, item.prediction === 1 ? "⚠️ Phishing" : "🛡️ Clean")
                        ),
                        h("td", null,
                          h("span", { className: `risk-tag ${item.risk_level.toLowerCase()}` }, item.risk_level)
                        ),
                        h("td", null, `${Math.round(item.confidence * 100)}%`),
                        h("td", { style: { color: "var(--text-muted)", fontSize: "11px" } }, new Date(item.created_at).toLocaleString())
                      )
                    )
                  )
                )
              )
            : h("div", { style: { textAlign: "center", padding: "20px", color: "var(--text-muted)" } }, "No scans recorded yet. Enter a URL above to perform the first analysis.")
        )
      );
    };

    // Render Dedicated URL Scanner Tab
    const renderScanner = () => {
      return h("div", { className: "scanner-card" },
        h("div", { className: "scanner-header" },
          h("h2", { className: "scanner-title" }, "Deep URL Threat Scanner & Heuristic Analysis"),
          h("span", { className: "sample-pills" },
            "Sample Test Cases: ",
            h("button", {
              className: "sample-pill",
              onClick: () => { setScanUrl("https://en.wikipedia.org/wiki/Phishing"); handleScan("https://en.wikipedia.org/wiki/Phishing"); }
            }, "Legitimate (Wikipedia)"),
            h("button", {
              className: "sample-pill",
              onClick: () => { setScanUrl("http://allegro-lokalnie.pl-589128095919.sbs/verify?login=1"); handleScan("http://allegro-lokalnie.pl-589128095919.sbs/verify?login=1"); }
            }, "Phishing (Subdomain Typo + Suspicious TLD)")
          )
        ),
        h("p", { style: { color: "var(--text-secondary)", marginBottom: "16px", fontSize: "13px" } },
          "Extracts 30 lexical, entropy, TLD, Punycode, and structural indicators using the trained LightGBM machine learning classifier."
        ),
        h("div", { className: "scanner-input-group" },
          h("input", {
            type: "text",
            className: "scanner-input",
            placeholder: "Enter target URL (e.g., https://secure-account-verification.xyz/login.php)...",
            value: scanUrl,
            onChange: (e) => setScanUrl(e.target.value),
            onKeyDown: (e) => { if (e.key === "Enter") handleScan(); }
          }),
          h("button", {
            className: "btn-primary",
            onClick: () => handleScan(),
            disabled: scanning || !scanUrl.trim()
          }, scanning ? "Extracting Features..." : "Scan Target URL")
        ),
        scanError && h("div", { style: { color: "var(--danger-red)", marginTop: "12px", fontSize: "13px" } }, "⚠️ " + scanError),
        scanResult && renderResultCard(scanResult)
      );
    };

    // Shared Result Card component
    const renderResultCard = (res) => {
      const isPhishing = res.prediction === 1;
      return h("div", { className: `result-banner ${isPhishing ? "danger" : "safe"}` },
        h("div", { className: "result-top" },
          h("div", { className: "result-status" },
            h("span", { className: "result-icon" }, isPhishing ? "🚨" : "🛡️"),
            h("div", null,
              h("div", { className: "result-title" },
                isPhishing ? "CRITICAL RISK: POTENTIAL PHISHING DETECTED" : "LOW RISK: CANDIDATE LEGITIMATE URL"
              ),
              h("div", { style: { fontSize: "12px", color: "var(--text-secondary)" } }, res.url)
            )
          ),
          h("span", { className: `risk-tag ${res.risk_level.toLowerCase()}` }, `${res.risk_level} Risk`)
        ),

        h("div", { className: "result-details-grid" },
          h("div", { className: "detail-item" },
            h("span", { className: "detail-label" }, "Model Assessment"),
            h("span", { className: "detail-val" }, res.result)
          ),
          h("div", { className: "detail-item" },
            h("span", { className: "detail-label" }, "Confidence Rating"),
            h("span", { className: "detail-val" }, `${Math.round(res.confidence * 100)}%`)
          ),
          h("div", { className: "detail-item" },
            h("span", { className: "detail-label" }, "Estimated Phish Probability"),
            h("span", { className: "detail-val" }, `${Math.round(res.phishing_probability * 100)}%`)
          ),
          h("div", { className: "detail-item" },
            h("span", { className: "detail-label" }, "Model Engine"),
            h("span", { className: "detail-val" }, `v${res.model_version}`)
          )
        ),

        h("div", { className: "features-section" },
          h("button", {
            className: "features-toggle",
            onClick: () => setShowFeatures(!showFeatures)
          }, showFeatures ? "▲ Hide Extracted URL Features" : "▼ Inspect Extracted URL Features (30 Attributes)"),

          showFeatures && h("div", { style: { marginTop: "10px" } },
            h("table", { className: "features-table" },
              h("thead", null,
                h("tr", null,
                  h("th", null, "Feature Name"),
                  h("th", null, "Description"),
                  h("th", null, "Indicator Meaning")
                )
              ),
              h("tbody", null,
                h("tr", null,
                  h("td", { className: "mono" }, "shannon_entropy"),
                  h("td", null, "Character randomness"),
                  h("td", null, "High entropy indicates obfuscated token or DGA domain")
                ),
                h("tr", null,
                  h("td", { className: "mono" }, "domain_length"),
                  h("td", null, "Length of registered domain"),
                  h("td", null, "Abnormally long domain names correlate with typosquatting")
                ),
                h("tr", null,
                  h("td", { className: "mono" }, "subdomain_count"),
                  h("td", null, "Number of nested subdomains"),
                  h("td", null, "Excessive subdomains mask genuine destination")
                ),
                h("tr", null,
                  h("td", { className: "mono" }, "suspicious_tld"),
                  h("td", null, "High-abuse TLD flag"),
                  h("td", null, "Flags domains registered under free or high-fraud registries")
                ),
                h("tr", null,
                  h("td", { className: "mono" }, "suspicious_keyword_count"),
                  h("td", null, "Credential & Banking keywords"),
                  h("td", null, "Checks for terms like 'login', 'verify', 'update', 'secure', 'account'")
                ),
                h("tr", null,
                  h("td", { className: "mono" }, "has_punycode"),
                  h("td", null, "IDN homograph attack flag"),
                  h("td", null, "Flags 'xn--' prefix representing deceptive Unicode characters")
                )
              )
            )
          )
        ),

        h("div", { style: { fontSize: "11px", color: "var(--text-muted)", fontStyle: "italic" } },
          "⚠️ " + res.warning
        )
      );
    };

    // Render Dedicated Chrome Extension Tab
    const renderExtension = () => {
      const downloadEndpoint = `${API_BASE}/api/extension/download`;
      const fallbackEndpoint = "downloads/SafeURL-Chrome-Extension.zip";

      return h("div", null,
        // Extension Hero Card
        h("div", { className: "extension-hero" },
          h("div", { className: "extension-header-content" },
            h("div", null,
              h("div", { className: "extension-badge" }, "🛡️ Official Browser Shield • Manifest V3"),
              h("h2", { className: "extension-title" }, "SafeURL Browser Extension for Google Chrome"),
              h("p", { className: "extension-subtitle" },
                "Protect yourself from zero-day phishing links, credential harvesters, and deceptive homograph attacks directly in your browser. Inspects active tab URLs using on-device heuristics and our trained LightGBM intelligence engine."
              ),
              h("div", { style: { display: "flex", gap: "10px", marginTop: "14px", flexWrap: "wrap" } },
                h("span", { className: "step-code" }, "Version 2.1.0"),
                h("span", { className: "step-code" }, "Size: 10.2 KB"),
                h("span", { className: "step-code" }, "ActiveTab Security"),
                h("span", { className: "step-code" }, "Zero History Tracking")
              )
            ),
            h("div", { className: "extension-actions" },
              h("a", {
                href: downloadEndpoint,
                download: "SafeURL-Chrome-Extension.zip",
                className: "btn-download-large"
              }, "⬇️ Download Extension (.ZIP)"),
              h("div", { className: "extension-file-meta" },
                h("span", null, "Direct offline package: SafeURL-Chrome-Extension.zip"),
                h("a", {
                  href: fallbackEndpoint,
                  download: "SafeURL-Chrome-Extension.zip",
                  style: { color: "var(--accent-cyan)", textDecoration: "underline" }
                }, "Static Mirror")
              )
            )
          )
        ),

        // Privacy & Permissions Transparency Banner
        h("div", { className: "privacy-banner" },
          h("span", { className: "privacy-icon" }, "🔒"),
          h("div", { className: "privacy-text" },
            h("h4", null, "Privacy First: Strict Minimum Permissions Guarantee"),
            h("p", null,
              "SafeURL requests only ",
              h("strong", null, "activeTab"),
              " (reads the URL strictly when you click the extension) and ",
              h("strong", null, "storage"),
              " (retains your preferences). We deliberately removed the invasive ",
              h("code", { style: { color: "var(--danger-red)" } }, "tabs"),
              " permission so Chrome displays ZERO warnings about reading your browsing history."
            )
          )
        ),

        // Step-by-Step Installation Guide (Developer Mode)
        h("div", { style: { marginTop: "28px" } },
          h("h3", { className: "scanner-title" }, "Quick Developer Mode Installation Guide (7 Easy Steps)"),
          h("p", { style: { color: "var(--text-secondary)", fontSize: "13px", marginTop: "4px" } },
            "Since this extension is packaged for direct sideloading, follow these steps to install it into Chrome, Edge, Brave, or Opera in under 60 seconds."
          ),

          h("div", { className: "extension-steps-grid" },
            h("div", { className: "step-card" },
              h("div", { className: "step-number-pill" }, "1"),
              h("div", { className: "step-title" }, "Download ZIP Package"),
              h("div", { className: "step-desc" },
                "Click the download button above to save ",
                h("strong", null, "SafeURL-Chrome-Extension.zip"),
                " to your local computer."
              )
            ),
            h("div", { className: "step-card" },
              h("div", { className: "step-number-pill" }, "2"),
              h("div", { className: "step-title" }, "Extract Archive"),
              h("div", { className: "step-desc" },
                "Right-click the ZIP archive and extract it to a permanent folder (e.g. ",
                h("span", { className: "step-code" }, "Documents/SafeURL-Extension"),
                "). Ensure ",
                h("code", { className: "step-code" }, "manifest.json"),
                " is directly inside."
              )
            ),
            h("div", { className: "step-card" },
              h("div", { className: "step-number-pill" }, "3"),
              h("div", { className: "step-title" }, "Open Extensions Page"),
              h("div", { className: "step-desc" },
                "Open Google Chrome and navigate to ",
                h("span", { className: "step-code" }, "chrome://extensions/"),
                " in your browser address bar."
              )
            ),
            h("div", { className: "step-card" },
              h("div", { className: "step-number-pill" }, "4"),
              h("div", { className: "step-title" }, "Enable Developer Mode"),
              h("div", { className: "step-desc" },
                "Locate the toggle switch labeled ",
                h("strong", null, "\"Developer mode\""),
                " in the upper-right corner of the Extensions page and toggle it ON."
              )
            ),
            h("div", { className: "step-card" },
              h("div", { className: "step-number-pill" }, "5"),
              h("div", { className: "step-title" }, "Click \"Load Unpacked\""),
              h("div", { className: "step-desc" },
                "Click the ",
                h("strong", null, "\"Load unpacked\""),
                " button that appears in the top-left management bar."
              )
            ),
            h("div", { className: "step-card" },
              h("div", { className: "step-number-pill" }, "6"),
              h("div", { className: "step-title" }, "Select Unzipped Folder"),
              h("div", { className: "step-desc" },
                "In the file dialog, choose the folder where you extracted the extension files (the folder containing ",
                h("span", { className: "step-code" }, "manifest.json"),
                ")."
              )
            ),
            h("div", { className: "step-card" },
              h("div", { className: "step-number-pill" }, "7"),
              h("div", { className: "step-title" }, "Pin & Start Protecting"),
              h("div", { className: "step-desc" },
                "Click Chrome's Extensions puzzle icon in the toolbar, pin ",
                h("strong", null, "SafeURL Shield"),
                ", and click the shield icon on any website for instant threat intelligence!"
              )
            )
          )
        ),

        // Live Diagnostic & Connectivity Check
        h("div", { className: "chart-card", style: { marginTop: "24px" } },
          h("h3", { className: "chart-title" }, "Extension Connectivity & Diagnostic Status"),
          h("div", { style: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: "16px", marginTop: "14px" } },
            h("div", { style: { background: "var(--bg-primary)", padding: "14px", borderRadius: "8px", border: "1px solid var(--border-color)" } },
              h("div", { style: { fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase" } }, "Backend API Connectivity"),
              h("div", { style: { fontWeight: "700", marginTop: "4px", color: apiOnline ? "var(--safe-green)" : "var(--danger-red)" } },
                apiOnline ? "● Connected (HTTP 200 OK)" : "○ Offline / Unreachable"
              ),
              h("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" } }, API_BASE)
            ),
            h("div", { style: { background: "var(--bg-primary)", padding: "14px", borderRadius: "8px", border: "1px solid var(--border-color)" } },
              h("div", { style: { fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase" } }, "Extension Package ZIP"),
              h("div", { style: { fontWeight: "700", marginTop: "4px", color: extensionPackageReady ? "var(--safe-green)" : "var(--warn-amber)" } },
                extensionPackageReady ? "● Verified & Ready" : "○ Checking endpoint..."
              ),
              h("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" } }, "SafeURL-Chrome-Extension.zip (10,198 bytes)")
            ),
            h("div", { style: { background: "var(--bg-primary)", padding: "14px", borderRadius: "8px", border: "1px solid var(--border-color)" } },
              h("div", { style: { fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase" } }, "Active Threat Classifier"),
              h("div", { style: { fontWeight: "700", marginTop: "4px", color: "var(--accent-cyan)" } }, "LightGBM Classifier v2.0.0"),
              h("div", { style: { fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" } }, "30 lexical, entropy & TLD features")
            )
          )
        )
      );
    };

    // Render History Tab
    const renderHistory = () => {
      return h("div", { className: "table-card" },
        h("div", { className: "table-header" },
          h("div", null,
            h("h2", { className: "scanner-title" }, "Scan Audit Log & Threat History"),
            h("p", { style: { color: "var(--text-muted)", fontSize: "12px", marginTop: "4px" } },
              `Showing ${historyItems.length} of ${historyTotal} persisted scans from database`
            )
          ),
          h("div", { className: "table-filters" },
            h("input", {
              type: "text",
              className: "search-input",
              placeholder: "Search URLs...",
              value: historySearch,
              onChange: (e) => setHistorySearch(e.target.value)
            }),
            h("select", {
              className: "filter-select",
              value: historyRisk,
              onChange: (e) => setHistoryRisk(e.target.value)
            },
              h("option", { value: "all" }, "All Risk Levels"),
              h("option", { value: "low" }, "Low Risk Only"),
              h("option", { value: "medium" }, "Medium Risk Only"),
              h("option", { value: "high" }, "High Risk Only")
            ),
            h("select", {
              className: "filter-select",
              value: historySource,
              onChange: (e) => setHistorySource(e.target.value)
            },
              h("option", { value: "all" }, "All Sources"),
              h("option", { value: "dashboard" }, "Dashboard Only"),
              h("option", { value: "extension" }, "Extension Only")
            ),
            h("button", {
              className: "btn-secondary",
              onClick: handleClearHistory
            }, "Clear History")
          )
        ),

        h("div", { className: "data-table-wrapper" },
          h("table", { className: "data-table" },
            h("thead", null,
              h("tr", null,
                h("th", null, "ID"),
                h("th", null, "Target URL"),
                h("th", null, "Source"),
                h("th", null, "Model Prediction"),
                h("th", null, "Risk Level"),
                h("th", null, "Confidence"),
                h("th", null, "Timestamp"),
                h("th", null, "Action")
              )
            ),
            h("tbody", null,
              historyItems.length > 0
                ? historyItems.map((item) =>
                    h("tr", { key: item.id },
                      h("td", null, `#${item.id}`),
                      h("td", { className: "url-cell", title: item.url }, item.url),
                      h("td", null,
                        h("span", {
                          style: {
                            fontSize: "11px",
                            padding: "2px 6px",
                            borderRadius: "4px",
                            background: item.scan_source === "extension" ? "rgba(99, 102, 241, 0.2)" : "rgba(14, 165, 233, 0.2)",
                            color: item.scan_source === "extension" ? "#818cf8" : "var(--accent-cyan)"
                          }
                        }, item.scan_source === "extension" ? "🧩 Extension" : "🖥️ Dashboard")
                      ),
                      h("td", null,
                        h("span", {
                          style: {
                            color: item.prediction === 1 ? "var(--danger-red)" : "var(--safe-green)",
                            fontWeight: "600"
                          }
                        }, item.prediction === 1 ? "⚠️ Phishing" : "🛡️ Legitimate")
                      ),
                      h("td", null,
                        h("span", { className: `risk-tag ${item.risk_level.toLowerCase()}` }, item.risk_level)
                      ),
                      h("td", null, `${Math.round(item.confidence * 100)}%`),
                      h("td", { style: { color: "var(--text-muted)", fontSize: "11px" } }, new Date(item.created_at).toLocaleString()),
                      h("td", null,
                        h("button", {
                          style: {
                            background: "transparent",
                            border: "1px solid var(--border-color)",
                            color: "var(--accent-cyan)",
                            padding: "3px 8px",
                            borderRadius: "4px",
                            cursor: "pointer",
                            fontSize: "11px"
                          },
                          onClick: () => handleInspectScan(item.id)
                        }, "Inspect")
                      )
                    )
                  )
                : h("tr", null,
                    h("td", { colSpan: 8, style: { textAlign: "center", padding: "30px", color: "var(--text-muted)" } },
                      "No scan records found matching filter criteria."
                    )
                  )
            )
          )
        )
      );
    };

    // Render Analytics & Model Telemetry Tab
    const renderAnalytics = () => {
      const metrics = modelInfo?.test_metrics_tuned || {
        accuracy: 0.9821,
        precision_phishing: 0.9366,
        recall_phishing: 0.9295,
        f1_phishing: 0.9330,
        roc_auc: 0.9944,
        pr_auc: 0.9780,
        confusion_matrix: {
          true_negative: 19551,
          false_positive: 192,
          false_negative: 215,
          true_positive: 2836
        }
      };

      const cm = metrics.confusion_matrix || {
        true_negative: 19551,
        false_positive: 192,
        false_negative: 215,
        true_positive: 2836
      };

      const topFeatures = modelInfo?.feature_importances
        ? Object.entries(modelInfo.feature_importances).slice(0, 8)
        : [
            ["shannon_entropy", 2861],
            ["domain_length", 1733],
            ["subdomain_length", 1474],
            ["hostname_length", 1247],
            ["path_length", 976],
            ["url_length", 955],
            ["letter_count", 937],
            ["slash_count", 850]
          ];

      const maxImportance = topFeatures[0] ? topFeatures[0][1] : 1;

      return h("div", null,
        // Model Architecture Overview Card
        h("div", { className: "scanner-card" },
          h("h2", { className: "scanner-title" }, "Machine Learning Model Architecture & Telemetry"),
          h("p", { style: { color: "var(--text-secondary)", fontSize: "13px", marginTop: "6px" } },
            "SafeURL employs a gradient-boosted LightGBM ensemble classifier trained on 115,227 benchmark URLs using strict GroupShuffleSplit hostname separation (zero hostname leakage between train and test sets)."
          ),

          h("div", { className: "stats-grid", style: { marginTop: "18px" } },
            h("div", { className: "stat-card green" },
              h("div", { className: "stat-title" }, "Independent Test Accuracy"),
              h("div", { className: "stat-value" }, `${(metrics.accuracy * 100).toFixed(1)}%`),
              h("div", { className: "stat-subtext" }, "22,794 held-out URLs")
            ),
            h("div", { className: "stat-card blue" },
              h("div", { className: "stat-title" }, "Phishing Precision"),
              h("div", { className: "stat-value" }, `${(metrics.precision_phishing * 100).toFixed(1)}%`),
              h("div", { className: "stat-subtext" }, "Only 192 false positives")
            ),
            h("div", { className: "stat-card red" },
              h("div", { className: "stat-title" }, "Phishing Recall"),
              h("div", { className: "stat-value" }, `${(metrics.recall_phishing * 100).toFixed(1)}%`),
              h("div", { className: "stat-subtext" }, "2,836 attacks caught")
            ),
            h("div", { className: "stat-card purple" },
              h("div", { className: "stat-title" }, "ROC-AUC Score"),
              h("div", { className: "stat-value" }, metrics.roc_auc.toFixed(4)),
              h("div", { className: "stat-subtext" }, `PR-AUC: ${metrics.pr_auc.toFixed(4)}`)
            )
          )
        ),

        // Grid for Confusion Matrix and Top Features
        h("div", { style: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(400px, 1fr))", gap: "20px" } },
          // Confusion Matrix Card
          h("div", { className: "scanner-card" },
            h("h3", { className: "scanner-title" }, "Held-Out Confusion Matrix (Independent Test Set)"),
            h("p", { style: { color: "var(--text-muted)", fontSize: "12px", marginTop: "4px" } },
              "Rows = Actual ground truth; Columns = Model prediction"
            ),
            h("div", { className: "matrix-grid" },
              h("div", { className: "matrix-cell tn" },
                h("div", { className: "matrix-label" }, "True Negatives (TN)"),
                h("div", { className: "matrix-val" }, cm.true_negative.toLocaleString()),
                h("div", { className: "matrix-sub" }, "Legitimate correctly verified")
              ),
              h("div", { className: "matrix-cell fp" },
                h("div", { className: "matrix-label" }, "False Positives (FP)"),
                h("div", { className: "matrix-val" }, cm.false_positive.toLocaleString()),
                h("div", { className: "matrix-sub" }, "Legitimate misclassified")
              ),
              h("div", { className: "matrix-cell fn" },
                h("div", { className: "matrix-label" }, "False Negatives (FN)"),
                h("div", { className: "matrix-val" }, cm.false_negative.toLocaleString()),
                h("div", { className: "matrix-sub" }, "Phishing missed")
              ),
              h("div", { className: "matrix-cell tp" },
                h("div", { className: "matrix-label" }, "True Positives (TP)"),
                h("div", { className: "matrix-val" }, cm.true_positive.toLocaleString()),
                h("div", { className: "matrix-sub" }, "Phishing correctly blocked")
              )
            )
          ),

          // Feature Importance Card
          h("div", { className: "scanner-card" },
            h("h3", { className: "scanner-title" }, "Top Feature Importance Weights"),
            h("p", { style: { color: "var(--text-muted)", fontSize: "12px", marginTop: "4px", marginBottom: "14px" } },
              "Relative gain/split contributions across tree ensembles"
            ),
            h("div", { className: "importance-list" },
              topFeatures.map(([featName, featScore]) => {
                const percent = Math.min(100, Math.round((featScore / maxImportance) * 100));
                return h("div", { key: featName, className: "importance-item" },
                  h("div", { className: "importance-info" },
                    h("span", { style: { fontFamily: "var(--font-mono)" } }, featName),
                    h("span", { style: { fontWeight: "700" } }, featScore.toLocaleString())
                  ),
                  h("div", { className: "importance-bar-bg" },
                    h("div", { className: "importance-bar-fill", style: { width: `${percent}%` } })
                  )
                );
              })
            )
          )
        )
      );
    };

    // Render Modal for Detailed Scan Inspection
    const renderModal = () => {
      if (!selectedScanDetail) return null;
      return h("div", {
        style: {
          position: "fixed",
          top: 0, left: 0, right: 0, bottom: 0,
          backgroundColor: "rgba(0, 0, 0, 0.75)",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          zIndex: 100,
          padding: "20px"
        },
        onClick: () => setSelectedScanDetail(null)
      },
        h("div", {
          style: {
            backgroundColor: "var(--bg-card)",
            border: "1px solid var(--border-color)",
            borderRadius: "14px",
            maxWidth: "700px",
            width: "100%",
            maxHeight: "85vh",
            overflowY: "auto",
            padding: "24px"
          },
          onClick: (e) => e.stopPropagation()
        },
          h("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" } },
            h("h3", { style: { fontSize: "17px", color: "white" } }, `Scan Inspection #${selectedScanDetail.id}`),
            h("button", {
              style: { background: "none", border: "none", color: "var(--text-muted)", fontSize: "18px", cursor: "pointer" },
              onClick: () => setSelectedScanDetail(null)
            }, "✕")
          ),
          h("div", { style: { wordBreak: "break-all", fontFamily: "var(--font-mono)", fontSize: "13px", color: "var(--accent-cyan)", marginBottom: "14px" } },
            selectedScanDetail.url
          ),
          h("div", { style: { display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px", marginBottom: "16px" } },
            h("div", { style: { background: "var(--bg-primary)", padding: "10px", borderRadius: "8px" } },
              h("div", { style: { fontSize: "11px", color: "var(--text-muted)" } }, "Prediction"),
              h("div", { style: { fontWeight: "700", color: selectedScanDetail.prediction === 1 ? "var(--danger-red)" : "var(--safe-green)" } },
                selectedScanDetail.prediction === 1 ? "Potential Phishing" : "Candidate Legitimate"
              )
            ),
            h("div", { style: { background: "var(--bg-primary)", padding: "10px", borderRadius: "8px" } },
              h("div", { style: { fontSize: "11px", color: "var(--text-muted)" } }, "Risk Level / Confidence"),
              h("div", { style: { fontWeight: "700", color: "white" } },
                `${selectedScanDetail.risk_level} (${Math.round(selectedScanDetail.confidence * 100)}%)`
              )
            )
          ),
          h("h4", { style: { fontSize: "13px", color: "var(--text-secondary)", marginBottom: "8px" } }, "Extracted Feature Breakdown"),
          selectedScanDetail.features
            ? h("table", { className: "features-table" },
                h("thead", null,
                  h("tr", null,
                    h("th", null, "Feature"),
                    h("th", null, "Calculated Value")
                  )
                ),
                h("tbody", null,
                  Object.entries(selectedScanDetail.features).map(([k, v]) =>
                    h("tr", { key: k },
                      h("td", { className: "mono" }, k),
                      h("td", null, String(v))
                    )
                  )
                )
              )
            : h("div", { style: { color: "var(--text-muted)", fontSize: "12px" } }, "No detailed feature map saved for this legacy record.")
        )
      );
    };

    return h("div", { className: "app-layout" },
      renderNavbar(),
      h("main", { className: "main-content" },
        activeTab === "overview" && renderOverview(),
        activeTab === "scanner" && renderScanner(),
        activeTab === "history" && renderHistory(),
        activeTab === "analytics" && renderAnalytics(),
        activeTab === "extension" && renderExtension()
      ),
      renderModal(),
      h("footer", { className: "footer" },
        "SafeURL – Intelligent Phishing URL Detection System | Built with FastAPI, LightGBM, React & SQLite / PostgreSQL"
      )
    );
  }

  // Mount React app to DOM
  const rootEl = document.getElementById("root");
  if (window.ReactDOM && window.ReactDOM.createRoot) {
    const root = window.ReactDOM.createRoot(rootEl);
    root.render(h(App));
  } else if (window.ReactDOM) {
    window.ReactDOM.render(h(App), rootEl);
  }
})();
