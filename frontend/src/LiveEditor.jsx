
import { useEffect, useRef, useState } from "react";

const API_URL = "http://127.0.0.1:8000";

function LiveEditor() {
  const [language, setLanguage] = useState("python");
  const [code, setCode] = useState(
    "user_id = input('Enter ID: ')\n" +
    "cursor.execute(\"SELECT * FROM users WHERE id = \" + user_id)"
  );

  const [findings, setFindings] = useState([]);
  const [status, setStatus] = useState("Waiting for changes...");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const requestNumber = useRef(0);

  useEffect(() => {
    if (!code.trim()) {
      setFindings([]);
      setStatus("Enter code to start scanning.");
      setError("");
      setLoading(false);
      return;
    }

    if (new TextEncoder().encode(code).length > 1024 * 1024) {
      setError("Code is too large. Maximum size is 1 MB.");
      setStatus("Scan not started.");
      return;
    }

    const controller = new AbortController();
    const currentRequest = ++requestNumber.current;

    setStatus("Waiting for you to finish typing...");
    setError("");

    const timer = setTimeout(async () => {
      setLoading(true);
      setStatus("Scanning code with Semgrep...");

      try {
        const response = await fetch(`${API_URL}/api/live-scan`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            language,
            code,
          }),
          signal: controller.signal,
        });

        const data = await response.json();

        if (!response.ok) {
          throw new Error(data.detail || "Live scan failed.");
        }

        if (currentRequest !== requestNumber.current) return;

        setFindings(data.findings || []);
        setStatus(
          `Scan completed: ${data.total_findings} finding(s) detected.`
        );
      } catch (err) {
        if (err.name !== "AbortError" &&
            currentRequest === requestNumber.current) {
          setError(err.message || "Could not connect to the backend.");
          setStatus("Scan failed.");
        }
      } finally {
        if (currentRequest === requestNumber.current) {
          setLoading(false);
        }
      }
    }, 800);

    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [code, language]);

  return (
    <section className="content-section">
      <div className="page-heading">
        <div>
          <h2>Live Code Editor</h2>
          <p>
            Write code and detect security vulnerabilities automatically.
          </p>
        </div>
      </div>

      <div className="panel">
        <div style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: "15px",
          flexWrap: "wrap",
          marginBottom: "15px"
        }}>
          <strong>Source Code Editor</strong>

          <select
            value={language}
            onChange={(event) => setLanguage(event.target.value)}
            style={{
              padding: "10px",
              borderRadius: "8px"
            }}
          >
            <option value="python">Python</option>
            <option value="javascript">JavaScript</option>
          </select>
        </div>

        <textarea
          value={code}
          onChange={(event) => setCode(event.target.value)}
          spellCheck="false"
          placeholder="Write your code here..."
          style={{
            width: "100%",
            minHeight: "300px",
            padding: "18px",
            background: "#111827",
            color: "#e5e7eb",
            border: "1px solid #374151",
            borderRadius: "10px",
            fontFamily: "monospace",
            fontSize: "14px",
            lineHeight: "1.7",
            resize: "vertical",
            boxSizing: "border-box"
          }}
        />

        <div style={{
          display: "flex",
          alignItems: "center",
          gap: "10px",
          marginTop: "15px"
        }}>
          <span className="online-dot"></span>
          <strong>{loading ? "Scanning..." : status}</strong>
        </div>

        {error && (
          <p style={{ color: "#ff6b6b" }}>{error}</p>
        )}
      </div>

      <div className="panel" style={{ marginTop: "20px" }}>
        <h3>Detected Vulnerabilities</h3>

        {findings.length === 0 && !loading && !error ? (
          <p>No vulnerabilities detected.</p>
        ) : (
          findings.map((finding, index) => (
            <div
              key={`${finding.rule_id}-${finding.line}-${index}`}
              style={{
                padding: "15px",
                marginTop: "12px",
                border: "1px solid #374151",
                borderRadius: "8px"
              }}
            >
              <h4>{finding.name}</h4>

              <p>
                <strong>Severity:</strong> {finding.severity}
              </p>

              <p>
                <strong>Line:</strong> {finding.line}
              </p>

              <p>
                <strong>Explanation:</strong> {finding.description}
              </p>

              <p>
                <strong>Recommendation:</strong> {finding.recommendation}
              </p>

              <p>
                <strong>CWE:</strong>{" "}
                {Array.isArray(finding.cwe)
                  ? finding.cwe.join(", ")
                  : finding.cwe}
              </p>

              <pre style={{
                whiteSpace: "pre-wrap",
                overflowWrap: "anywhere",
                background: "#111827",
                color: "#e5e7eb",
                padding: "12px",
                borderRadius: "8px"
              }}>
                {finding.code_snippet}
              </pre>
            </div>
          ))
        )}
      </div>
    </section>
  );
}

export default LiveEditor;
