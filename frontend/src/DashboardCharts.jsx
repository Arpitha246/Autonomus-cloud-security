import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

const RISK_COLORS = {
  LOW: "#22c55e",
  MEDIUM: "#eab308",
  HIGH: "#f97316",
  CRITICAL: "#ef4444",
};

const STATUS_COLORS = {
  SUCCESS: "#22c55e",
  FAILED: "#ef4444",
};

const ACTION_COLORS = [
  "#3b82f6",
  "#8b5cf6",
  "#06b6d4",
  "#f59e0b",
  "#ec4899",
  "#14b8a6",
];

const chartTooltipStyle = {
  backgroundColor: "#0f172a",
  border: "1px solid #334155",
  borderRadius: "8px",
  color: "#f8fafc",
};

function ChartCard({ title, subtitle, children, emptyMessage }) {
  return (
    <div className="chart-card">
      <div className="chart-card-header">
        <h3>{title}</h3>
        {subtitle && <span>{subtitle}</span>}
      </div>

      {emptyMessage ? (
        <div className="chart-empty">{emptyMessage}</div>
      ) : (
        children
      )}
    </div>
  );
}

function DashboardCharts({ findings, auditStats, lastUpdated }) {
  const riskData = ["LOW", "MEDIUM", "HIGH", "CRITICAL"].map(
    (risk) => ({
      name: risk,
      count: findings.filter(
        (finding) =>
          finding.risk === risk ||
          finding.ml_risk === risk
      ).length,
    })
  );

  const resourceData = [
    "S3 Bucket",
    "IAM User",
    "EC2 Instance",
    "Security Group",
  ]
    .map((resourceType) => ({
      name: resourceType.replace(" Instance", ""),
      count: findings.filter(
        (finding) =>
          finding.resource_type === resourceType
      ).length,
    }))
    .filter((item) => item.count > 0);

  const activityData = (auditStats?.activity_by_day || []).map(
    (item) => ({
      date: item.label.slice(5),
      events: item.value,
    })
  );

  const actionData = (auditStats?.actions_by_type || []).map(
    (item) => ({
      name: item.label.replace(/_/g, " "),
      value: item.value,
    })
  );

  const statusData = (auditStats?.status_breakdown || []).map(
    (item) => ({
      name: item.label,
      value: item.value,
    })
  );

  const hasRiskData = riskData.some((item) => item.count > 0);
  const hasResourceData = resourceData.length > 0;
  const hasActivityData = activityData.length > 0;
  const hasActionData = actionData.length > 0;
  const hasStatusData = statusData.length > 0;

  return (
    <section className="charts-section">
      <div className="section-heading">
        <h2>Security Analytics</h2>
        <span>
          {lastUpdated
            ? `Live data · ${new Date(lastUpdated).toLocaleTimeString()}`
            : "Visual insights from scans and audit activity"}
        </span>
      </div>

      <div className="charts-grid">
        <ChartCard
          title="Risk Severity Distribution"
          subtitle="Rule and ML risk levels"
          emptyMessage={
            hasRiskData
              ? null
              : "Run an AWS scan to populate risk charts."
          }
        >
          {hasRiskData && (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={riskData}>
                <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                <XAxis dataKey="name" stroke="#94a3b8" />
                <YAxis allowDecimals={false} stroke="#94a3b8" />
                <Tooltip contentStyle={chartTooltipStyle} />
                <Bar dataKey="count" radius={[8, 8, 0, 0]}>
                  {riskData.map((entry) => (
                    <Cell
                      key={entry.name}
                      fill={RISK_COLORS[entry.name]}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </ChartCard>

        <ChartCard
          title="Findings by Resource"
          subtitle="Affected AWS services"
          emptyMessage={
            hasResourceData
              ? null
              : "No findings yet. Run a scan to see resource breakdown."
          }
        >
          {hasResourceData && (
            <ResponsiveContainer width="100%" height={260}>
              <PieChart>
                <Pie
                  data={resourceData}
                  dataKey="count"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  outerRadius={88}
                  label={({ name, count }) =>
                    `${name}: ${count}`
                  }
                >
                  {resourceData.map((entry, index) => (
                    <Cell
                      key={entry.name}
                      fill={
                        ACTION_COLORS[
                          index % ACTION_COLORS.length
                        ]
                      }
                    />
                  ))}
                </Pie>
                <Tooltip contentStyle={chartTooltipStyle} />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          )}
        </ChartCard>

        <ChartCard
          title="Audit Activity Trend"
          subtitle="Security events over time"
          emptyMessage={
            hasActivityData
              ? null
              : "No audit activity yet. Run seed_data.py or perform scans."
          }
        >
          {hasActivityData && (
            <ResponsiveContainer width="100%" height={260}>
              <LineChart data={activityData}>
                <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                <XAxis dataKey="date" stroke="#94a3b8" />
                <YAxis allowDecimals={false} stroke="#94a3b8" />
                <Tooltip contentStyle={chartTooltipStyle} />
                <Line
                  type="monotone"
                  dataKey="events"
                  stroke="#3b82f6"
                  strokeWidth={3}
                  dot={{ fill: "#3b82f6", r: 4 }}
                  activeDot={{ r: 6 }}
                />
              </LineChart>
            </ResponsiveContainer>
          )}
        </ChartCard>

        <ChartCard
          title="Audit Actions & Status"
          subtitle="Remediation and scan outcomes"
          emptyMessage={
            hasActionData || hasStatusData
              ? null
              : "Audit charts will appear after security activity is logged."
          }
        >
          {(hasActionData || hasStatusData) && (
            <div className="dual-chart-layout">
              {hasActionData && (
                <ResponsiveContainer width="100%" height={220}>
                  <BarChart data={actionData} layout="vertical">
                    <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                    <XAxis type="number" allowDecimals={false} stroke="#94a3b8" />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={120}
                      stroke="#94a3b8"
                    />
                    <Tooltip contentStyle={chartTooltipStyle} />
                    <Bar dataKey="value" fill="#8b5cf6" radius={[0, 8, 8, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              )}

              {hasStatusData && (
                <ResponsiveContainer width="100%" height={220}>
                  <PieChart>
                    <Pie
                      data={statusData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={50}
                      outerRadius={80}
                      label={({ name, value }) =>
                        `${name}: ${value}`
                      }
                    >
                      {statusData.map((entry) => (
                        <Cell
                          key={entry.name}
                          fill={
                            STATUS_COLORS[entry.name] ||
                            "#64748b"
                          }
                        />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={chartTooltipStyle} />
                  </PieChart>
                </ResponsiveContainer>
              )}
            </div>
          )}
        </ChartCard>
      </div>
    </section>
  );
}

export default DashboardCharts;
