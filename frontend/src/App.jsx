
import { useEffect, useState } from "react";
import "./App.css";
import LiveEditor from "./LiveEditor";

const API_URL = "http://127.0.0.1:8000";

function App() {
  const [activePage, setActivePage] = useState("Dashboard");
  const [selectedFile, setSelectedFile] = useState(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  // Findings from the most recent scan
  const [findings, setFindings] = useState([]);
  const [latestScan, setLatestScan] = useState(null);

  // Data loaded from PostgreSQL
  const [scanHistory, setScanHistory] = useState([]);
  const [dashboardFindings, setDashboardFindings] = useState([]);
  const [dashboardLoading, setDashboardLoading] = useState(false);
const [selectedReportScan, setSelectedReportScan] = useState("");
const [reportLoading, setReportLoading] = useState(false);
const [reportMessage, setReportMessage] = useState("");
const [reportError, setReportError] = useState("");
 const navigation = [
  { name: "Dashboard", icon: "▦" },
  { name: "Upload Code", icon: "↑" },
  { name: "Live Code Editor", icon: "⚡" },
  { name: "Scan Results", icon: "⌕" },
  { name: "Reports", icon: "▤" },
];

  // Load all scans and their findings from the backend
  
  // Load all scans and their findings from the backend
  async function fetchScanHistory() {
    setDashboardLoading(true);

    try {
      const scansResponse = await fetch(`${API_URL}/api/scans`);
      const scansData = await scansResponse.json();

      if (!scansResponse.ok) {
        throw new Error(
          scansData.detail || "Failed to load scan history."
        );
      }

      const scans = scansData.scans || [];
      setScanHistory(scans);

      // Get findings for every saved scan
      const findingsResponses = await Promise.all(
        scans.map(async (scan) => {
          const response = await fetch(
            `${API_URL}/api/scans/${scan.id}/findings`
          );

          const data = await response.json();

          if (!response.ok) {
            throw new Error(
              data.detail || `Could not load findings for scan ${scan.id}.`
            );
          }

          return (data.findings || []).map((finding) => ({
            ...finding,
            id: finding.id,
            scan_id: scan.id,
            filename: scan.filename,
            language: scan.language,
          }));
        })
      );

      // Update Dashboard findings
      setDashboardFindings(findingsResponses.flat());

      // Load the latest saved scan into Scan Results page
      if (scans.length > 0) {
        setLatestScan(scans[0]);
        setFindings(findingsResponses[0] || []);
      } else {
        setLatestScan(null);
        setFindings([]);
      }

    } catch (err) {
      console.error("Error loading dashboard data:", err);
    } finally {
      setDashboardLoading(false);
    }
  }

  // Load dashboard data when the application opens
  useEffect(() => {
    fetchScanHistory();
  }, []);

  // Dashboard statistics
  const totalScans = scanHistory.length;

  const totalFindings = scanHistory.reduce(
    (total, scan) => total + (scan.total_findings || 0),
    0
  );

  const filesAnalyzed = new Set(
    scanHistory.map((scan) => scan.filename)
  ).size;

  const criticalIssues = dashboardFindings.filter(
    (finding) => finding.severity?.toLowerCase() === "critical"
  ).length;

  // =========================
  // File Validation
  // =========================

  function handleFileChange(event) {
    const file = event.target.files[0];

    setMessage("");
    setError("");

    if (!file) {
      setSelectedFile(null);
      return;
    }

    const allowedExtensions = [".py", ".js", ".jsx"];

    const isAllowed = allowedExtensions.some((extension) =>
      file.name.toLowerCase().endsWith(extension)
    );

    if (!isAllowed) {
      setSelectedFile(null);
      setError("Please upload a Python or JavaScript file.");
      return;
    }

    if (file.size > 1024 * 1024) {
      setSelectedFile(null);
      setError("File is too large. Maximum allowed size is 1 MB.");
      return;
    }

    setSelectedFile(file);
    setMessage("File selected successfully. Ready to scan.");
  }

  // =========================
  // Start Security Scan
  // =========================

  async function handleScan() {
    if (!selectedFile) {
      setError("Please select a source code file first.");
      return;
    }

    setLoading(true);
    setError("");
    setMessage("Scanning your code. Please wait...");

    try {
      const formData = new FormData();
      formData.append("file", selectedFile);

      const response = await fetch(`${API_URL}/api/scans`, {
        method: "POST",
        body: formData,
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail || "The security scan failed. Please try again."
        );
      }

      setFindings(
        (data.findings || []).map((finding, index) => ({
          ...finding,
          id: `${finding.rule_id || "finding"}-${finding.line || 0}-${index}`,
          language: data.language || "Unknown",
        }))
      );

      setLatestScan(data);

      setMessage(
        `Scan completed! ${data.total_findings} finding(s) detected.`
      );

      // Refresh dashboard data from PostgreSQL
      await fetchScanHistory();

      setSelectedFile(null);
      setActivePage("Scan Results");

    } catch (err) {
      setError(err.message || "Could not connect to the backend.");
      setMessage("");
    } finally {
      setLoading(false);
    }
  }

// =========================
// Download PDF Security Report
// =========================

async function handleDownloadReport() {
  if (!selectedReportScan) {
    setReportError("Please select a scan first.");
    setReportMessage("");
    return;
  }

  setReportLoading(true);
  setReportError("");
  setReportMessage("Generating your PDF report...");

  try {
    const response = await fetch(
      `${API_URL}/api/scans/${selectedReportScan}/report`
    );

    if (!response.ok) {
      let errorMessage = "Failed to generate PDF report.";

      try {
        const errorData = await response.json();
        errorMessage = errorData.detail || errorMessage;
      } catch {
        // Keep the default error message
      }

      throw new Error(errorMessage);
    }

    const blob = await response.blob();

    const downloadUrl = window.URL.createObjectURL(blob);

    const link = document.createElement("a");
    link.href = downloadUrl;
    link.download = `security_report_${selectedReportScan}.pdf`;

    document.body.appendChild(link);
    link.click();
    link.remove();

    window.URL.revokeObjectURL(downloadUrl);

    setReportMessage("PDF report downloaded successfully!");
  } catch (err) {
    setReportError(err.message || "Could not download the report.");
    setReportMessage("");
  } finally {
    setReportLoading(false);
  }
}

  // =========================
  // Render Pages
  // =========================

  function renderContent() {

    if (activePage === "Live Code Editor") {
  return <LiveEditor />;
}
    // =========================
    // Upload Code Page
    // =========================

    if (activePage === "Upload Code") {
      return (
        <section className="content-section">

          <div className="page-heading">
            <div>
              <h2>Upload Source Code</h2>
              <p>
                Upload your Python or JavaScript file for security analysis.
              </p>
            </div>
          </div>

          <div className="upload-card">

            <div className="upload-icon">↑</div>

            <h3>Choose your source code file</h3>
            <p>Supported formats: .py, .js, .jsx</p>

            <label className="primary-button file-button">
              Browse Files

              <input
                type="file"
                accept=".py,.js,.jsx"
                onChange={handleFileChange}
                hidden
              />
            </label>

            {selectedFile && (
              <div className="selected-file">
                <span>📄 {selectedFile.name}</span>
                <span>
                  {(selectedFile.size / 1024).toFixed(1)} KB
                </span>
              </div>
            )}

            {message && (
              <p className="status-message">{message}</p>
            )}

            {error && (
              <p
                className="status-message"
                style={{ color: "#ff6b6b" }}
              >
                {error}
              </p>
            )}

            <button
              className="primary-button"
              disabled={!selectedFile || loading}
              onClick={handleScan}
            >
              {loading ? "Scanning..." : "Start Security Scan"}
            </button>

          </div>
        </section>
      );
    }

    // =========================
    // Scan Results Page
    // =========================

    if (activePage === "Scan Results") {
      return (
        <section className="content-section">

          <div className="page-heading">
            <div>
              <h2>Scan Results</h2>
              <p>Review vulnerabilities detected by Semgrep.</p>
            </div>
          </div>

          {latestScan && (
            <div
              className="panel"
              style={{ marginBottom: "20px" }}
            >
              <h3>Latest Scan</h3>

              <p>
                <strong>File:</strong> {latestScan.filename}
              </p>

              <p>
                <strong>Language:</strong> {latestScan.language}
              </p>

              <p>
                <strong>Total Findings:</strong>{" "}
                {latestScan.total_findings}
              </p>

              <p>
                <strong>Scanner:</strong> {latestScan.scanner}
              </p>

              <p>{latestScan.message}</p>

              {latestScan.scanner_errors?.length > 0 && (
                <div>
                  <strong>Scanner warnings/errors:</strong>

                  <pre style={{ whiteSpace: "pre-wrap" }}>
                    {JSON.stringify(
                      latestScan.scanner_errors,
                      null,
                      2
                    )}
                  </pre>
                </div>
              )}
            </div>
          )}

          <FindingsTable findings={findings} />

        </section>
      );
    }

    // =========================
    // Reports Page
    // =========================

    
// =========================
// Reports Page
// =========================

if (activePage === "Reports") {
  return (
    <section className="content-section">

      <div className="page-heading">
        <div>
          <h2>Security Reports</h2>
          <p>
            View and download your security analysis reports.
          </p>
        </div>
      </div>

      <div className="panel">

        <h3>Generate PDF Report</h3>

        <p>
          Select a completed security scan to generate its PDF report.
        </p>

        {scanHistory.length === 0 ? (
          <div className="empty-card">
            <div className="empty-icon">▤</div>

            <h3>No scans available</h3>

            <p>
              Upload and scan a source code file first.
            </p>

            <button
              className="primary-button"
              onClick={() => setActivePage("Upload Code")}
            >
              Upload Code
            </button>
          </div>
        ) : (

          <div style={{ marginTop: "20px" }}>

            <label
              htmlFor="report-scan"
              style={{
                display: "block",
                marginBottom: "10px",
                fontWeight: "bold",
              }}
            >
              Select Scan
            </label>

            <select
              id="report-scan"
              value={selectedReportScan}
              onChange={(event) => {
                setSelectedReportScan(event.target.value);
                setReportMessage("");
                setReportError("");
              }}
              style={{
                width: "100%",
                padding: "12px",
                borderRadius: "8px",
                marginBottom: "20px",
              }}
            >
              <option value="">
                Choose a scan...
              </option>

              {scanHistory.map((scan) => (
                <option
                  key={scan.id}
                  value={scan.id}
                >
                  Scan #{scan.id} — {scan.filename} (
                  {scan.total_findings} findings)
                </option>
              ))}
            </select>

            <button
              className="primary-button"
              onClick={handleDownloadReport}
              disabled={!selectedReportScan || reportLoading}
            >
              {reportLoading
                ? "Generating Report..."
                : "↓ Download PDF Report"}
            </button>

            {reportMessage && (
              <p
                className="status-message"
                style={{ marginTop: "15px" }}
              >
                {reportMessage}
              </p>
            )}

            {reportError && (
              <p
                className="status-message"
                style={{
                  color: "#ff6b6b",
                  marginTop: "15px",
                }}
              >
                {reportError}
              </p>
            )}

          </div>
        )}

      </div>

      <div
        className="panel"
        style={{ marginTop: "20px" }}
      >
        <h3>Available Reports</h3>

        <div className="table-wrapper">

          <table className="findings-table">

            <thead>
              <tr>
                <th>Scan ID</th>
                <th>File</th>
                <th>Language</th>
                <th>Findings</th>
                <th>Scanner</th>
              </tr>
            </thead>

            <tbody>
              {scanHistory.map((scan) => (
                <tr key={scan.id}>
                  <td>#{scan.id}</td>
                  <td>{scan.filename}</td>
                  <td>{scan.language}</td>
                  <td>{scan.total_findings}</td>
                  <td>{scan.scanner}</td>
                </tr>
              ))}
            </tbody>

          </table>

        </div>
      </div>

    </section>
  );
}

    // =========================
    // Dashboard Page
    // =========================

    return (
      <section className="content-section">

        <div className="page-heading">

          <div>
            <span className="eyebrow">SECURITY OVERVIEW</span>

            <h2>Dashboard</h2>

            <p>
              Monitor your code security and vulnerability findings.
            </p>
          </div>

          <button
            className="primary-button"
            onClick={() => {
              setActivePage("Upload Code");
              setError("");
              setMessage("");
            }}
          >
            + New Scan
          </button>

        </div>

        {/* Dashboard Statistics */}

        <div className="stats-grid">

          <StatCard
            title="Total Scans"
            value={dashboardLoading ? "..." : totalScans}
            icon="⌕"
          />

          <StatCard
            title="Vulnerabilities"
            value={dashboardLoading ? "..." : totalFindings}
            icon="⚠"
          />

          <StatCard
            title="Critical Issues"
            value={dashboardLoading ? "..." : criticalIssues}
            icon="!"
          />

          <StatCard
            title="Files Analyzed"
            value={dashboardLoading ? "..." : filesAnalyzed}
            icon="▤"
          />

        </div>

        {/* Dashboard Content */}

        <div className="dashboard-grid">

          <div className="panel">

            <div className="panel-heading">

              <div>
                <h3>Recent Vulnerabilities</h3>
                <p>Findings from all saved scans</p>
              </div>

              <button
                className="text-button"
                onClick={() => setActivePage("Scan Results")}
              >
                View Latest →
              </button>

            </div>

            {dashboardLoading ? (
              <p>Loading vulnerabilities...</p>
            ) : (
              <FindingsTable
                findings={dashboardFindings}
                compact
              />
            )}

          </div>

          {/* Quick Actions */}

          <div className="panel quick-panel">

            <h3>Quick Actions</h3>
            <p>Start analyzing your source code.</p>

            <button
              className="quick-action"
              onClick={() => setActivePage("Upload Code")}
            >
              <span className="quick-icon">↑</span>

              <span>
                <strong>Upload Code</strong>
                <small>Choose a source code file</small>
              </span>

              <span className="arrow">→</span>
            </button>

            <button
              className="quick-action"
              onClick={() => setActivePage("Scan Results")}
            >
              <span className="quick-icon">⌕</span>

              <span>
                <strong>View Findings</strong>
                <small>Explore the latest scan results</small>
              </span>

              <span className="arrow">→</span>
            </button>

          </div>

        </div>

        {/* Scan History */}

        <div
          className="panel"
          style={{ marginTop: "20px" }}
        >

          <div className="panel-heading">

            <div>
              <h3>Scan History</h3>
              <p>Previous scans saved in the database</p>
            </div>

          </div>

          {dashboardLoading ? (
            <p>Loading scan history...</p>
          ) : scanHistory.length === 0 ? (
            <p>No scans have been saved yet.</p>
          ) : (

            <div className="table-wrapper">

              <table className="findings-table">

                <thead>
                  <tr>
                    <th>Scan ID</th>
                    <th>File</th>
                    <th>Language</th>
                    <th>Findings</th>
                    <th>Scanner</th>
                    <th>Date</th>
                  </tr>
                </thead>

                <tbody>
                  {scanHistory.map((scan) => (
                    <tr key={scan.id}>

                      <td>#{scan.id}</td>
                      <td>{scan.filename}</td>
                      <td>{scan.language}</td>
                      <td>{scan.total_findings}</td>
                      <td>{scan.scanner}</td>

                      <td>
                        {scan.created_at
                          ? new Date(
                              scan.created_at
                            ).toLocaleString()
                          : "—"}
                      </td>

                    </tr>
                  ))}
                </tbody>

              </table>

            </div>
          )}

        </div>

        {/* Security Information */}

        <div className="info-banner">

          <span>🔒</span>

          <div>
            <strong>
              Secure your code before deployment
            </strong>

            <p>
              This tool analyzes your source code without executing uploaded
              files.
            </p>
          </div>

        </div>

      </section>
    );
  }

  // =========================
  // Main Application Layout
  // =========================

  return (
    <div className="app-layout">

      <aside className="sidebar">

        <div className="brand">

          <div className="brand-icon">S</div>

          <div>
            <h1>SecureCode</h1>
            <span>SECURITY ASSISTANT</span>
          </div>

        </div>

        <div className="nav-label">MENU</div>

        <nav>

          {navigation.map((item) => (

            <button
              key={item.name}
              className={`nav-item ${
                activePage === item.name ? "active" : ""
              }`}
              onClick={() => {

                setActivePage(item.name);
                setMessage("");
                setError("");

                if (item.name === "Dashboard") {
                  fetchScanHistory();
                }

              }}
            >

              <span className="nav-icon">
                {item.icon}
              </span>

              {item.name}

            </button>

          ))}

        </nav>

        <div className="sidebar-bottom">

          <div className="security-status">

            <span className="online-dot"></span>

            <div>
              <strong>System Status</strong>
              <small>Backend connected</small>
            </div>

          </div>

          <p>Secure Coding Assistant v1.0</p>

        </div>

      </aside>

      <main className="main-area">

        <header className="topbar">

          <div className="breadcrumb">
            Workspace <span>/</span> {activePage}
          </div>

          <div className="user-profile">

            <div className="avatar">U</div>

            <div>
              <strong>Developer</strong>
              <small>Security Analyst</small>
            </div>

          </div>

        </header>

        {renderContent()}

      </main>

    </div>
  );
}

// =========================
// Dashboard Statistic Card
// =========================

function StatCard({ title, value, icon }) {
  return (
    <div className="stat-card">

      <div className="stat-top">
        <span>{title}</span>
        <span className="stat-icon">{icon}</span>
      </div>

      <h2>{value}</h2>

      <small>Based on completed scans</small>

    </div>
  );
}

// =========================
// Findings Table
// =========================

function FindingsTable({ findings = [], compact = false }) {

  const displayedFindings = compact
    ? findings.slice(0, 3)
    : findings;

  if (displayedFindings.length === 0) {
    return (
      <div className="empty-card">

        <div className="empty-icon">✓</div>

        <h3>No vulnerabilities to display</h3>

        <p>
          Upload a source code file and start a security scan.
        </p>

      </div>
    );
  }

  return (
    <div className="table-wrapper">

      <table className="findings-table">

        <thead>
          <tr>
            <th>Vulnerability</th>
            <th>Severity</th>
            <th>File</th>
            <th>Line</th>
          </tr>
        </thead>

        <tbody>

          {displayedFindings.map((finding, index) => (

            <tr
              key={
                finding.id ??
                `${finding.name}-${finding.line}-${index}`
              }
            >

              <td>

                <strong>{finding.name}</strong>

                <small className="finding-description">
                  {finding.description}
                </small>

              </td>

              <td>

                <span
                  className={`severity ${
                    finding.severity?.toLowerCase() || "medium"
                  }`}
                >
                  {finding.severity}
                </span>

              </td>

              <td>{finding.file}</td>

              <td>{finding.line}</td>

            </tr>

          ))}

        </tbody>

      </table>

      {!compact && (

        <div style={{ padding: "16px" }}>

          {displayedFindings.map((finding, index) => (

            <details
              key={`details-${finding.id ?? index}`}
              style={{ marginBottom: "14px" }}
            >

              <summary
                style={{
                  cursor: "pointer",
                  fontWeight: "bold",
                }}
              >
                {finding.name} — How to fix it
              </summary>

              <div style={{ padding: "12px 0" }}>

                <p>
                  <strong>Explanation:</strong>{" "}
                  {finding.description || "No explanation provided."}
                </p>

                <p>
                  <strong>Recommendation:</strong>{" "}
                  {finding.recommendation ||
                    "Review this code and apply secure coding practices."}
                </p>

                <p>
                  <strong>CWE:</strong>{" "}
                  {Array.isArray(finding.cwe)
                    ? finding.cwe.join(", ") || "Not specified"
                    : finding.cwe || "Not specified"}
                </p>

                {finding.code_snippet && (
                  <>

                    <strong>Code snippet:</strong>

                    <pre
                      style={{
                        whiteSpace: "pre-wrap",
                        overflowX: "auto",
                      }}
                    >
                      {finding.code_snippet}
                    </pre>

                  </>
                )}

              </div>

            </details>

          ))}

        </div>

      )}

    </div>
  );
}

export default App;
