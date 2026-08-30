import { useEffect, useState } from "react";
import "./App.css";
import DashboardCharts from "./DashboardCharts";

const API_BASE_URL = "http://127.0.0.1:8000";

function App() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [isRegisterMode, setIsRegisterMode] = useState(false);

  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);

  const [loggedIn, setLoggedIn] = useState(
    Boolean(localStorage.getItem("access_token"))
  );

  const [scanLoading, setScanLoading] = useState(false);
  const [scanResults, setScanResults] = useState(null);
  const [scanError, setScanError] = useState("");
  const [remediationLoading, setRemediationLoading] = useState(false);
  const [remediationMessage, setRemediationMessage] = useState("");
const [activePage, setActivePage] = useState("dashboard");
const [auditLogs, setAuditLogs] = useState([]);
const [auditStats, setAuditStats] = useState(null);
const [auditLoading, setAuditLoading] = useState(false);
const [auditError, setAuditError] = useState("");
const [lastUpdated, setLastUpdated] = useState(null);
const [liveRefreshing, setLiveRefreshing] = useState(false);

  const loadLiveDashboard = async (showSpinner = false) => {
    if (showSpinner) {
      setLiveRefreshing(true);
    }

    try {
      const token = localStorage.getItem("access_token");

      const response = await fetch(
        `${API_BASE_URL}/dashboard/live`,
        {
          method: "GET",
          headers: {
            Authorization: `Bearer ${token}`,
          },
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail || "Failed to load live dashboard"
        );
      }

      setAuditStats(data.audit_stats);
      setLastUpdated(data.last_updated);

      if (data.scan) {
        setScanResults(data.scan.results);
      }
    } catch (error) {
      setAuditStats(null);
    } finally {
      if (showSpinner) {
        setLiveRefreshing(false);
      }
    }
  };

  useEffect(() => {
    if (!loggedIn) {
      return;
    }

    loadLiveDashboard();
    loadAuditLogs();

    const intervalId = window.setInterval(() => {
      loadLiveDashboard();
      loadAuditLogs();
    }, 10000);

    return () => {
      window.clearInterval(intervalId);
    };
  }, [loggedIn]);

  const handleLogin = async (event) => {
    event.preventDefault();

    setMessage("");
    setLoading(true);

    try {
      const formData = new URLSearchParams();

      formData.append("username", email);
      formData.append("password", password);

      const response = await fetch(
        `${API_BASE_URL}/auth/login`,
        {
          method: "POST",
          headers: {
            "Content-Type":
              "application/x-www-form-urlencoded",
          },
          body: formData,
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail || "Login failed"
        );
      }

      localStorage.setItem(
        "access_token",
        data.access_token
      );

      setMessage("Login successful!");
      setLoggedIn(true);
    } catch (error) {
      setMessage(error.message);
    } finally {
      setLoading(false);
    }
  };

  const handleRegister = async (event) => {
    event.preventDefault();

    setMessage("");
    setLoading(true);

    try {
      const response = await fetch(
        `${API_BASE_URL}/auth/register`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            full_name: fullName,
            email,
            password,
          }),
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail || "Registration failed"
        );
      }

      setMessage("Account created! You can sign in now.");
      setIsRegisterMode(false);
      setFullName("");
      setPassword("");
    } catch (error) {
      setMessage(error.message);
    } finally {
      setLoading(false);
    }
  };

  const runAwsScan = async () => {
    setScanLoading(true);
    setScanError("");

    try {
      const token =
        localStorage.getItem("access_token");

      const response = await fetch(
        `${API_BASE_URL}/aws/scan`,
        {
          method: "GET",
          headers: {
            Authorization: `Bearer ${token}`,
          },
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail || "AWS scan failed"
        );
      }

      setScanResults(data);
      await loadLiveDashboard();
      await loadAuditLogs();
    } catch (error) {
      setScanError(error.message);
    } finally {
      setScanLoading(false);
    }
  };
    const remediateFinding = async (finding) => {
    if (!finding.remediation_available) {
      return;
    }

    let endpoint;
    let confirmationMessage;

    if (finding.resource_type === "S3 Bucket") {
      endpoint = `/remediation/s3/${encodeURIComponent(
        finding.resource_name
      )}`;

      confirmationMessage =
        `Are you sure you want to remediate S3 bucket "${finding.resource_name}"?`;

    } else if (finding.resource_type === "IAM User") {
      const accessKeyMatch = finding.issue?.match(
        /access key ([A-Z0-9-]+) is \d+ days old/i
      );

      if (!accessKeyMatch) {
        setRemediationMessage(
          "Unable to determine the IAM access key from this finding."
        );
        return;
      }

      const accessKeyId = accessKeyMatch[1];

      endpoint =
        `/remediation/iam/access-key/${encodeURIComponent(
          finding.resource_name
        )}/${encodeURIComponent(accessKeyId)}`;

      confirmationMessage =
        `Are you sure you want to deactivate IAM access key "${accessKeyId}" for user "${finding.resource_name}"?`;

    } else if (finding.resource_type === "Security Group") {
      if (
        !finding.resource_id ||
        finding.from_port == null ||
        finding.to_port == null ||
        !finding.protocol
      ) {
        setRemediationMessage(
          "Security Group remediation data is incomplete."
        );
        return;
      }

      endpoint =
        `/remediation/security-group/${encodeURIComponent(
          finding.resource_id
        )}?from_port=${encodeURIComponent(
          finding.from_port
        )}&to_port=${encodeURIComponent(
          finding.to_port
        )}&protocol=${encodeURIComponent(
          finding.protocol
        )}`;

      confirmationMessage =
        `Are you sure you want to revoke internet access for port ${finding.from_port}-${finding.to_port} on security group "${finding.resource_name}"?`;

    } else {
      setRemediationMessage(
        "Remediation is not supported for this finding."
      );
      return;
    }

    const confirmed = window.confirm(
      confirmationMessage
    );

    if (!confirmed) {
      return;
    }

    setRemediationLoading(true);
    setRemediationMessage("");

    try {
      const token =
        localStorage.getItem("access_token");

      const response = await fetch(
        `${API_BASE_URL}${endpoint}`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
          },
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail || "Remediation failed"
        );
      }

      setRemediationMessage(
        data.action ||
          `Successfully remediated ${finding.resource_name}`
      );

      await runAwsScan();
      await loadLiveDashboard();
      await loadAuditLogs();

    } catch (error) {
      setRemediationMessage(
        `Remediation failed: ${error.message}`
      );

    } finally {
      setRemediationLoading(false);
    }
  };

const loadAuditStats = async () => {
  try {
    const token = localStorage.getItem("access_token");

    const response = await fetch(
      `${API_BASE_URL}/audit/stats`,
      {
        method: "GET",
        headers: {
          Authorization: `Bearer ${token}`,
        },
      }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(
        data.detail || "Failed to load audit stats"
      );
    }

    setAuditStats(data);
  } catch (error) {
    setAuditStats(null);
  }
};

const loadAuditLogs = async () => {
  setAuditLoading(true);
  setAuditError("");

  try {
    const token = localStorage.getItem("access_token");

    const response = await fetch(
      `${API_BASE_URL}/audit/logs`,
      {
        method: "GET",
        headers: {
          Authorization: `Bearer ${token}`,
        },
      }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(
        data.detail || "Failed to load audit logs"
      );
    }

    setAuditLogs(data);
  } catch (error) {
    setAuditError(error.message);
  } finally {
    setAuditLoading(false);
  }
};
  const logout = () => {
    localStorage.removeItem("access_token");

    setLoggedIn(false);
    setScanResults(null);
    setAuditLogs([]);
    setAuditStats(null);
    setLastUpdated(null);
    setEmail("");
    setPassword("");
    setMessage("");
  };

  const getAllFindings = () => {
    if (!scanResults) {
      return [];
    }

    return [
      ...(scanResults.s3 || []),
      ...(scanResults.iam || []),
      ...(scanResults.ec2 || []),
      ...(scanResults.security_groups || []),
    ];
  };

  const getRiskCount = (risk) => {
    return getAllFindings().filter(
      (finding) =>
        finding.risk === risk ||
        finding.ml_risk === risk
    ).length;
  };

  const getResourceCount = (resourceType) => {
    if (!scanResults) {
      return 0;
    }

    const keyMap = {
      S3: "s3",
      IAM: "iam",
      EC2: "ec2",
      "Security Group": "security_groups",
    };

    return (scanResults[keyMap[resourceType]] || [])
      .length;
  };

  if (loggedIn) {
    const findings = getAllFindings();

    return (
      <div className="dashboard-page">

        <header className="topbar">
          <div className="topbar-brand">
            <div className="small-shield">
              ACS
            </div>

            <div>
              <h2>
                Autonomous Cloud Security
              </h2>

              <span>
                Cloud Security Intelligence
              </span>
            </div>
          </div>

          <div className="topbar-user">
            <span>{email}</span>

            <button
              className="logout-button"
              onClick={logout}
            >
              Logout
            </button>
          </div>
        </header>

        <div className="dashboard-layout">

          <aside className="sidebar">
<div
  className={`sidebar-item ${
    activePage === "dashboard" ? "active" : ""
  }`}
  onClick={() => setActivePage("dashboard")}
>
  Dashboard
</div>
<div
  className={`sidebar-item ${
    activePage === "scan" ? "active" : ""
  }`}
  onClick={() => {
    setActivePage("scan");

    if (!scanResults) {
      runAwsScan();
    }
  }}
>
  AWS Security Scan
</div>


            <div
  className={`sidebar-item ${
    activePage === "findings" ? "active" : ""
  }`}
  onClick={() => {
    setActivePage("findings");
  }}
>
  Findings
</div>

            <div
  className={`sidebar-item ${
    activePage === "remediation" ? "active" : ""
  }`}
  onClick={() => {
    setActivePage("remediation");
  }}
>
  Remediation
</div>

            <div
  className={`sidebar-item ${
    activePage === "audit" ? "active" : ""
  }`}
  onClick={() => {
    setActivePage("audit");
    loadAuditLogs();
    loadLiveDashboard(true);
  }}
>
  Audit Logs
</div>

          </aside>

<main className="dashboard-content">

  {activePage === "dashboard" && (
    <>
      <div className="page-heading">
              <div>
                <h1>
                  Security Overview
                </h1>

                <p>
                  Monitor AWS security posture,
                  risks and remediation status.
                </p>

                {lastUpdated && (
                  <p className="live-status">
                    Live data · Last updated{" "}
                    {new Date(lastUpdated).toLocaleTimeString()}
                    {liveRefreshing ? " · Refreshing..." : " · Auto-refresh every 10s"}
                  </p>
                )}
              </div>

              <button
                className="scan-button"
                onClick={runAwsScan}
                disabled={scanLoading}
              >
                {scanLoading
                  ? "Scanning AWS..."
                  : "Run AWS Security Scan"}
              </button>
            </div>

            {scanError && (
              <div className="scan-error">
                {scanError}
              </div>
            )}

            {scanResults?.scan_mode === "mock" && (
              <div className="scan-info">
                {scanResults.message ||
                  "Using demo scan data. Add AWS credentials to backend/.env for live scanning."}
              </div>
            )}

	    {remediationMessage && (
 		 <div className="remediation-message">
    			{remediationMessage}
		  </div>
	)}
            <section className="resource-grid">

              <div className="stat-card">
                <div className="stat-label">
                  S3 Buckets
                </div>

                <div className="stat-value">
                  {getResourceCount("S3")}
                </div>

                <div className="stat-description">
                  AWS S3 resources
                </div>
              </div>

              <div className="stat-card">
                <div className="stat-label">
                  IAM Findings
                </div>

                <div className="stat-value">
                  {getResourceCount("IAM")}
                </div>

                <div className="stat-description">
                  Identity security findings
                </div>
              </div>

              <div className="stat-card">
                <div className="stat-label">
                  EC2 Findings
                </div>

                <div className="stat-value">
                  {getResourceCount("EC2")}
                </div>

                <div className="stat-description">
                  Compute security findings
                </div>
              </div>

              <div className="stat-card">
                <div className="stat-label">
                  Security Groups
                </div>

                <div className="stat-value">
                  {getResourceCount(
                    "Security Group"
                  )}
                </div>

                <div className="stat-description">
                  Network security findings
                </div>
              </div>

            </section>

            <section className="risk-section">

              <div className="section-heading">
                <h2>
                  Risk Overview
                </h2>

                <span>
                  {findings.length} total findings
                </span>
              </div>

              <div className="risk-grid">

                <div className="risk-card low">
                  <span>LOW</span>
                  <strong>
                    {getRiskCount("LOW")}
                  </strong>
                </div>

                <div className="risk-card medium">
                  <span>MEDIUM</span>
                  <strong>
                    {getRiskCount("MEDIUM")}
                  </strong>
                </div>

                <div className="risk-card high">
                  <span>HIGH</span>
                  <strong>
                    {getRiskCount("HIGH")}
                  </strong>
                </div>

                <div className="risk-card critical">
                  <span>CRITICAL</span>
                  <strong>
                    {getRiskCount("CRITICAL")}
                  </strong>
                </div>

              </div>

            </section>

            <DashboardCharts
              findings={findings}
              auditStats={auditStats}
              lastUpdated={lastUpdated}
            />

            <section className="findings-section">

              <div className="section-heading">
                <h2>
                  Latest Security Findings
                </h2>
              </div>

              {!scanResults && (
                <div className="empty-state">
                  <div className="empty-icon">
                    ACS
                  </div>

                  <h3>
                    No scan performed yet
                  </h3>

                  <p>
                    Run an AWS security scan to
                    analyze your cloud resources.
                  </p>
                </div>
              )}

              {scanResults &&
                findings.length === 0 && (
                  <div className="empty-state success-state">
                    <h3>
                      No security findings
                    </h3>

                    <p>
                      Your current AWS scan did
                      not detect any configured
                      security findings.
                    </p>
                  </div>
                )}

              {findings.length > 0 && (
                <div className="findings-table-wrapper">

                  <table className="findings-table">

                    <thead>
                      <tr>
                        <th>
                          Resource
                        </th>

                        <th>
                          Name
                        </th>

                        <th>
                          Issue
                        </th>

                        <th>
                          Rule Risk
                        </th>

                        <th>
                          ML Risk
                        </th>

                        <th>
                          Remediation
                        </th>
                      </tr>
                    </thead>

                    <tbody>

                      {findings.map(
                        (finding, index) => (
                          <tr key={index}>

                            <td>
                              {finding.resource_type}
                            </td>

                            <td>
                              {finding.resource_name}
                            </td>

                            <td>
                              {finding.issue ||
                                "No issue detected"}
                            </td>

                            <td>
                              <span
                                className={`risk-badge ${(
                                  finding.risk || ""
                                ).toLowerCase()}`}
                              >
                                {finding.risk}
                              </span>
                            </td>

                            <td>
                              <span
                                className={`risk-badge ${(
                                  finding.ml_risk || ""
                                ).toLowerCase()}`}
                              >
                                {finding.ml_risk ||
                                  "N/A"}
                              </span>
                            </td>

                            <td>
  {finding.remediation_available ? (
    <button
      className="remediate-button"
      onClick={() =>
        remediateFinding(finding)
      }
      disabled={remediationLoading}
    >
      {remediationLoading
        ? "Remediating..."
        : "Remediate"}
    </button>
  ) : (
    <span className="not-required">
      Not required
    </span>
  )}
</td>

                          </tr>
                        )
                      )}

                    </tbody>

                  </table>

                </div>
              )}

            </section>
    </>
  )}

  {activePage === "scan" && (
    <>
      <div className="page-heading">
        <div>
          <h1>AWS Security Scan</h1>

          <p>
            Analyze your AWS environment for security
            misconfigurations and risks.
          </p>
        </div>

        <button
          className="scan-button"
          onClick={runAwsScan}
          disabled={scanLoading}
        >
          {scanLoading
            ? "Scanning AWS..."
            : "Run New Security Scan"}
        </button>
      </div>

      {scanError && (
        <div className="scan-error">
          {scanError}
        </div>
      )}

      {remediationMessage && (
        <div className="remediation-message">
          {remediationMessage}
        </div>
      )}

      {!scanResults && !scanLoading && (
        <section className="findings-section">
          <div className="empty-state">
            <div className="empty-icon">
              ACS
            </div>

            <h3>
              No scan performed yet
            </h3>

            <p>
              Run an AWS security scan to analyze
              your cloud resources.
            </p>
          </div>
        </section>
      )}

      {scanLoading && (
        <section className="findings-section">
          <div className="empty-state">
            <h3>
              Scanning AWS environment...
            </h3>

            <p>
              Checking S3, IAM, EC2 and Security
              Group configurations.
            </p>
          </div>
        </section>
      )}

      {scanResults && (
        <>
          <section className="resource-grid">

            <div className="stat-card">
              <div className="stat-label">
                S3 Resources
              </div>

              <div className="stat-value">
                {getResourceCount("S3")}
              </div>

              <div className="stat-description">
                AWS S3 resources analyzed
              </div>
            </div>

            <div className="stat-card">
              <div className="stat-label">
                IAM Findings
              </div>

              <div className="stat-value">
                {getResourceCount("IAM")}
              </div>

              <div className="stat-description">
                Identity security findings
              </div>
            </div>

            <div className="stat-card">
              <div className="stat-label">
                EC2 Findings
              </div>

              <div className="stat-value">
                {getResourceCount("EC2")}
              </div>

              <div className="stat-description">
                Compute security findings
              </div>
            </div>

            <div className="stat-card">
              <div className="stat-label">
                Security Groups
              </div>

              <div className="stat-value">
                {getResourceCount("Security Group")}
              </div>

              <div className="stat-description">
                Network security findings
              </div>
            </div>

          </section>

          <section className="risk-section">

            <div className="section-heading">
              <h2>Risk Summary</h2>

              <span>
                {findings.length} total findings
              </span>
            </div>

            <div className="risk-grid">

              <div className="risk-card low">
                <span>LOW</span>
                <strong>
                  {getRiskCount("LOW")}
                </strong>
              </div>

              <div className="risk-card medium">
                <span>MEDIUM</span>
                <strong>
                  {getRiskCount("MEDIUM")}
                </strong>
              </div>

              <div className="risk-card high">
                <span>HIGH</span>
                <strong>
                  {getRiskCount("HIGH")}
                </strong>
              </div>

              <div className="risk-card critical">
                <span>CRITICAL</span>
                <strong>
                  {getRiskCount("CRITICAL")}
                </strong>
              </div>

            </div>

          </section>

          <section className="findings-section">

            <div className="section-heading">
              <div>
                <h2>Scan Results</h2>

                <span>
                  Detailed AWS security analysis
                </span>
              </div>
            </div>

            {findings.length === 0 ? (
              <div className="empty-state success-state">

                <div className="empty-icon">
                  ✓
                </div>

                <h3>
                  No security findings detected
                </h3>

                <p>
                  Your AWS environment passed the
                  configured security checks.
                </p>

              </div>
            ) : (
              <div className="findings-table-wrapper">

                <table className="findings-table">

                  <thead>
                    <tr>
                      <th>Resource</th>
                      <th>Name</th>
                      <th>Issue</th>
                      <th>Rule Risk</th>
                      <th>ML Risk</th>
                      <th>Remediation</th>
                    </tr>
                  </thead>

                  <tbody>

                    {findings.map(
                      (finding, index) => (
                        <tr key={index}>

                          <td>
                            {finding.resource_type}
                          </td>

                          <td>
                            {finding.resource_name}
                          </td>

                          <td>
                            {finding.issue ||
                              "No issue detected"}
                          </td>

                          <td>
                            <span
                              className={`risk-badge ${(
                                finding.risk || ""
                              ).toLowerCase()}`}
                            >
                              {finding.risk}
                            </span>
                          </td>

                          <td>
                            <span
                              className={`risk-badge ${(
                                finding.ml_risk || ""
                              ).toLowerCase()}`}
                            >
                              {finding.ml_risk ||
                                "N/A"}
                            </span>
                          </td>

                          <td>
                            {finding.remediation_available ? (
                              <button
                                className="remediate-button"
                                onClick={() =>
                                  remediateFinding(
                                    finding
                                  )
                                }
                                disabled={
                                  remediationLoading
                                }
                              >
                                {remediationLoading
                                  ? "Remediating..."
                                  : "Remediate"}
                              </button>
                            ) : (
                              <span className="not-required">
                                Not required
                              </span>
                            )}
                          </td>

                        </tr>
                      )
                    )}

                  </tbody>

                </table>

              </div>
            )}

          </section>
        </>
      )}
</>
)}
{activePage === "findings" && (
  <section className="findings-section">
    <div className="section-heading">
      <div>
        <h2>Security Findings</h2>
        <span>Detected AWS security risks</span>
      </div>
    </div>

    {!scanResults ? (
      <div className="empty-state">
        <h3>No scan performed yet</h3>
        <p>
          Run an AWS security scan to detect security findings.
        </p>
      </div>
    ) : findings.length === 0 ? (
      <div className="empty-state success-state">
        <h3>No security findings</h3>
        <p>
          Your AWS environment passed the configured security checks.
        </p>
      </div>
    ) : (
      <div className="findings-table-wrapper">
        <table className="findings-table">
          <thead>
            <tr>
              <th>Resource</th>
              <th>Name</th>
              <th>Issue</th>
              <th>Rule Risk</th>
              <th>ML Risk</th>
              <th>Remediation</th>
            </tr>
          </thead>

          <tbody>
            {findings.map((finding, index) => (
              <tr key={index}>
                <td>{finding.resource_type}</td>

                <td>{finding.resource_name}</td>

                <td>
                  {finding.issue || "No issue detected"}
                </td>

                <td>
                  <span
                    className={`risk-badge ${
                      (finding.risk || "").toLowerCase()
                    }`}
                  >
                    {finding.risk || "N/A"}
                  </span>
                </td>

                <td>
                  <span
                    className={`risk-badge ${
                      (finding.ml_risk || "").toLowerCase()
                    }`}
                  >
                    {finding.ml_risk || "N/A"}
                  </span>
                </td>

                <td>
                  {finding.remediation_available ? (
                    <button
                      className="remediate-button"
                      onClick={() => remediateFinding(finding)}
                      disabled={remediationLoading}
                    >
                      {remediationLoading
                        ? "Remediating..."
                        : "Remediate"}
                    </button>
                  ) : (
                    <span className="not-required">
                      Not required
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    )}
  </section>
)}

{activePage === "remediation" && (
  <section className="findings-section">
    <div className="section-heading">
      <div>
        <h2>Remediation</h2>
        <span>Automatically fix supported security issues</span>
      </div>
    </div>

    {!scanResults ? (
      <div className="empty-state">
        <h3>No scan performed yet</h3>
        <p>
          Run an AWS security scan to identify resources that
          can be remediated.
        </p>
      </div>
    ) : findings.filter(
        (finding) => finding.remediation_available
      ).length === 0 ? (
      <div className="empty-state success-state">
        <h3>No remediation required</h3>
        <p>
          No currently detected findings have an available
          automatic remediation.
        </p>
      </div>
    ) : (
      <div className="findings-table-wrapper">
        <table className="findings-table">
          <thead>
            <tr>
              <th>Resource</th>
              <th>Name</th>
              <th>Issue</th>
              <th>Risk</th>
              <th>Action</th>
            </tr>
          </thead>

          <tbody>
            {findings
              .filter(
                (finding) => finding.remediation_available
              )
              .map((finding, index) => (
                <tr key={index}>
                  <td>{finding.resource_type}</td>

                  <td>{finding.resource_name}</td>

                  <td>
                    {finding.issue || "Security issue detected"}
                  </td>

                  <td>
                    <span
                      className={`risk-badge ${
                        (finding.risk || "").toLowerCase()
                      }`}
                    >
                      {finding.risk || "N/A"}
                    </span>
                  </td>

                  <td>
                    <button
                      className="remediate-button"
                      onClick={() => remediateFinding(finding)}
                      disabled={remediationLoading}
                    >
                      {remediationLoading
                        ? "Remediating..."
                        : "Remediate"}
                    </button>
                  </td>
                </tr>
              ))}
          </tbody>
        </table>
      </div>
    )}
  </section>
)}

{activePage === "audit" && (
    <section className="findings-section">
      <div className="section-heading">
        <div>
          <h2>Audit Logs</h2>
          <span>
            Security and remediation activity
          </span>
        </div>
      </div>

      {auditLoading && (
        <div className="empty-state">
          <h3>Loading audit logs...</h3>
          <p>
            Fetching security activity from the backend.
          </p>
        </div>
      )}

      {auditError && (
        <div className="scan-error">
          {auditError}
        </div>
      )}

      {!auditLoading &&
        !auditError &&
        auditLogs.length === 0 && (
          <div className="empty-state">
            <h3>No audit logs found</h3>
            <p>
              Security activity will appear here.
            </p>
          </div>
        )}

      {!auditLoading &&
        !auditError &&
        auditLogs.length > 0 && (
          <div className="findings-table-wrapper">
            <table className="findings-table">
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Resource</th>
                  <th>Name</th>
                  <th>Status</th>
                  <th>Details</th>
                  <th>Time</th>
                </tr>
              </thead>

              <tbody>
                {auditLogs.map((log) => (
                  <tr key={log.id}>
                    <td>{log.action}</td>

                    <td>
                      {log.resource_type || "-"}
                    </td>

                    <td>
                      {log.resource_name || "-"}
                    </td>

                    <td>
                      <span
                        className={`risk-badge ${
                          log.status.toLowerCase()
                        }`}
                      >
                        {log.status}
                      </span>
                    </td>

                    <td>
                      {log.details || "-"}
                    </td>

                    <td>
                      {new Date(
                        log.created_at
                      ).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
    </section>
  )}
          </main>
        </div>
      </div>
    );
  }

  return (
    <div className="login-page">

      <div className="login-card">

        <div className="brand">

          <div className="brand-icon">
            ACS
          </div>

          <h1>
            Autonomous Cloud Security
          </h1>

          <p>
            AI-powered cloud security
            detection and remediation
          </p>

        </div>

        <form onSubmit={isRegisterMode ? handleRegister : handleLogin}>

          {isRegisterMode && (
            <div className="form-group">

              <label htmlFor="fullName">
                Full Name
              </label>

              <input
                id="fullName"
                type="text"
                placeholder="Enter your full name"
                value={fullName}
                onChange={(event) =>
                  setFullName(event.target.value)
                }
                required
              />

            </div>
          )}

          <div className="form-group">

            <label htmlFor="email">
              Email
            </label>

            <input
              id="email"
              type="email"
              placeholder="Enter your email"
              value={email}
              onChange={(event) =>
                setEmail(event.target.value)
              }
              required
            />

          </div>

          <div className="form-group">

            <label htmlFor="password">
              Password
            </label>

            <input
              id="password"
              type="password"
              placeholder="Enter your password"
              value={password}
              onChange={(event) =>
                setPassword(event.target.value)
              }
              required
            />

          </div>

          <button
            type="submit"
            disabled={loading}
          >
            {loading
              ? isRegisterMode
                ? "Creating account..."
                : "Signing in..."
              : isRegisterMode
                ? "Create Account"
                : "Sign In"}
          </button>

        </form>

        <button
          type="button"
          className="auth-toggle"
          onClick={() => {
            setIsRegisterMode(!isRegisterMode);
            setMessage("");
          }}
        >
          {isRegisterMode
            ? "Already have an account? Sign in"
            : "Need an account? Create one"}
        </button>

        {message && (
          <div
            className={
              message === "Login successful!" ||
              message === "Account created! You can sign in now."
                ? "message success"
                : "message error"
            }
          >
            {message}
          </div>
        )}

        <div className="login-footer">
          Protected cloud security platform
        </div>

      </div>

    </div>
  );
}

export default App;