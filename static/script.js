/**
 * Cloud Access Misconfiguration Detection via Zero-Trust Policy Enforcement Modeling
 * Site-wide Live Controller: Theme-Aware Chart.js Graphs, Real-Time PDP Streaming,
 * Attack Simulation & Dynamic Remediation
 */

let chartInstances = {};
let latestMetricsCache = null;

let isStreamingActive = true;
let streamTimer = null;
let selectedAttackType = "S3_PII_EXFILTRATION";

const CHART_IDS = [
    "riskDoughnutChart",
    "cloudBarChart",
    "pdpPieChart",
    "costComparisonChart",
    "postureTrendChart",
    "trustHistogramChart",
    "pillarRadarChart",
    "homeCloudSeverityChart",
    "homePostureRadarChart",
    "alertsCloudSeverityChart",
    "alertsStatusChart",
    "alertsPillarChart",
    "reportsHistoryChart",
    "reportsRoiChart",
    "reportsCostFindingChart"
];

function hasAnyChartCanvas() {
    return CHART_IDS.some(id => Boolean(document.getElementById(id)));
}

function getChartTheme() {
    const isLight = (window.getCloudZtaTheme ? window.getCloudZtaTheme() : document.documentElement.getAttribute("data-theme")) === "light";
    return {
        isLight,
        text: isLight ? "#334155" : "#cbd5e1",
        muted: isLight ? "#64748b" : "#94a3b8",
        grid: isLight ? "rgba(15, 23, 42, 0.08)" : "rgba(255, 255, 255, 0.07)",
        border: isLight ? "#ffffff" : "#151d2f",
        angleLines: isLight ? "rgba(15, 23, 42, 0.12)" : "rgba(255, 255, 255, 0.12)",
        tooltipBg: isLight ? "#0f172a" : "#1e293b",
        tooltipText: "#f8fafc",
        cyan: isLight ? "#0284c7" : "#06b6d4",
        purple: isLight ? "#7c3aed" : "#8b5cf6",
        emerald: isLight ? "#059669" : "#10b981",
        amber: isLight ? "#d97706" : "#f59e0b",
        orange: isLight ? "#ea580c" : "#f97316",
        crimson: isLight ? "#dc2626" : "#ef4444"
    };
}

function destroyChart(key) {
    if (chartInstances[key]) {
        chartInstances[key].destroy();
        delete chartInstances[key];
    }
}

document.addEventListener("DOMContentLoaded", function () {
    if (hasAnyChartCanvas() && typeof Chart !== "undefined") {
        loadSiteMetrics();
    }
    if (document.getElementById("ztLogsTableBody")) {
        startLiveStream();
    }
});

// Dynamically re-render all visible charts when user toggles Light / Dark mode
window.addEventListener("themechange", function () {
    if (latestMetricsCache && typeof Chart !== "undefined") {
        renderAllChartsForPage(latestMetricsCache);
    }
});

// --- Dynamic Multi-Cloud Scan Trigger ---
function triggerScan(btn) {
    const modal = document.getElementById("scanModal");
    const progressBar = document.getElementById("scanProgressBar");
    const stepsList = document.getElementById("scanStepsList");

    if (modal) modal.classList.add("show");

    const steps = [
        { pct: 15, text: "Connecting to AWS APIs (S3, IAM, EC2, CloudTrail, EBS)..." },
        { pct: 35, text: "Auditing Azure Resource Manager & Entra ID Conditional Access..." },
        { pct: 55, text: "Inspecting GCP Cloud Storage ACLs, IAM Bindings & GKE Clusters..." },
        { pct: 75, text: "Evaluating NIST SP 800-207 Zero-Trust Policy Decision Point (PDP)..." },
        { pct: 90, text: "Executing Cost-Aware Adaptive Security Policy Optimization Model..." },
        { pct: 100, text: "Streaming Prometheus / ELK telemetry and generating PDF report..." }
    ];

    let currentStep = 0;
    if (stepsList) stepsList.innerHTML = "";

    const stepInterval = setInterval(() => {
        if (currentStep < steps.length) {
            const step = steps[currentStep];
            if (progressBar) progressBar.style.width = step.pct + "%";

            if (stepsList) {
                const prev = stepsList.querySelector("li.active");
                if (prev) {
                    prev.className = "completed";
                    prev.innerHTML = `<i class="fa-solid fa-check text-success"></i> ` + prev.textContent.trim();
                }

                const li = document.createElement("li");
                li.className = "active";
                li.innerHTML = `<i class="fa-solid fa-spinner fa-spin text-cyan"></i> ${step.text}`;
                stepsList.appendChild(li);
            }
            currentStep++;
        } else {
            clearInterval(stepInterval);
        }
    }, 450);

    fetch("/scan/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" }
    })
    .then(response => response.json())
    .then(data => {
        setTimeout(() => {
            if (modal) modal.classList.remove("show");
            if (data.success) {
                showToast("Multi-cloud Zero-Trust Scan completed successfully!", "success");
                setTimeout(() => window.location.reload(), 800);
            } else {
                showToast("Scan encountered an error: " + (data.error || "Unknown"), "danger");
            }
        }, 3000);
    })
    .catch(err => {
        setTimeout(() => {
            if (modal) modal.classList.remove("show");
            showToast("Network error executing scan: " + err, "danger");
        }, 1500);
    });
}

// --- Live Dynamic Remediation with Real-time Chart & KPI Updates ---
function remediateIssueLive(issueId, btn) {
    if (!confirm("Enforce Zero-Trust Policy and apply automated remediation to this cloud resource?")) {
        return;
    }

    const originalHtml = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Enforcing...`;

    fetch(`/remediate/${issueId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
    })
    .then(res => res.json())
    .then(data => {
        if (data.success) {
            showToast(`Zero-Trust Enforced: Prevented $${Number(data.prevented_loss).toLocaleString()} in potential breach liability!`, "success");

            const statusBadge = document.getElementById(`status-badge-${issueId}`);
            if (statusBadge) {
                statusBadge.className = "status-indicator status-remediated";
                statusBadge.textContent = "Remediated";
            }

            btn.parentElement.innerHTML = `<span class="text-success font-bold text-xs"><i class="fa-solid fa-circle-check"></i> Enforced</span>`;

            const k = data.updated_kpis;
            if (k) {
                const kpiRisk = document.getElementById("kpi-risk-score");
                if (kpiRisk) kpiRisk.textContent = `${k.risk_score}/100`;

                const kpiTrust = document.getElementById("kpi-trust-score");
                if (kpiTrust) kpiTrust.textContent = `${k.trust_score}%`;

                const kpiHealth = document.getElementById("kpi-health-index");
                if (kpiHealth) kpiHealth.textContent = `${k.health_index}%`;

                const kpiMisconfigs = document.getElementById("kpi-misconfigs-count");
                if (kpiMisconfigs) kpiMisconfigs.textContent = k.active_count;

                const countCrit = document.getElementById("count-crit");
                if (countCrit) countCrit.textContent = k.critical_count;
                const countHigh = document.getElementById("count-high");
                if (countHigh) countHigh.textContent = k.high_count;
                const countMed = document.getElementById("count-med");
                if (countMed) countMed.textContent = k.medium_count;

                const kpiSub = document.getElementById("kpi-counts-sub");
                if (kpiSub) kpiSub.textContent = `${k.active_count} Active | ${k.remediated_count} Remediated`;

                if (chartInstances.riskDoughnutChart) {
                    chartInstances.riskDoughnutChart.data.datasets[0].data = [k.critical_count, k.high_count, k.medium_count, k.low_count];
                    chartInstances.riskDoughnutChart.update();
                }

                if (chartInstances.alertsStatusChart) {
                    chartInstances.alertsStatusChart.data.datasets[0].data = [k.active_count, k.remediated_count];
                    chartInstances.alertsStatusChart.update();
                }
            }
        } else {
            btn.disabled = false;
            btn.innerHTML = originalHtml;
            showToast("Failed to remediate: " + data.error, "danger");
        }
    })
    .catch(err => {
        btn.disabled = false;
        btn.innerHTML = originalHtml;
        showToast("Error enforcing remediation: " + err, "danger");
    });
}

// Backward-compatible alias
function remediateIssue(issueId, btn) {
    remediateIssueLive(issueId, btn);
}

// --- Live Real-Time Telemetry Stream ---
function startLiveStream() {
    if (streamTimer) clearInterval(streamTimer);
    streamTimer = setInterval(() => {
        if (!isStreamingActive) return;
        fetchLiveStreamEvent();
    }, 5500);
}

function toggleLiveTraffic() {
    isStreamingActive = !isStreamingActive;
    const dot = document.getElementById("streamDot");
    const text = document.getElementById("streamStatusText");

    if (isStreamingActive) {
        if (dot) dot.style.backgroundColor = "var(--accent-cyan)";
        if (text) text.textContent = "Live Traffic: ACTIVE";
        showToast("Live access stream resumed.", "success");
    } else {
        if (dot) dot.style.backgroundColor = "var(--text-muted)";
        if (text) text.textContent = "Live Traffic: PAUSED";
        showToast("Live access stream paused.", "warning");
    }
}

function fetchLiveStreamEvent() {
    fetch("/api/stream-event")
        .then(res => res.json())
        .then(event => appendLiveLogRow(event))
        .catch(() => {});
}

function appendLiveLogRow(event) {
    const tbody = document.getElementById("ztLogsTableBody");
    if (!tbody) return;

    const streamCount = document.getElementById("pdpStreamCount");
    if (streamCount) {
        streamCount.textContent = parseInt(streamCount.textContent || "0") + 1;
    }

    const tr = document.createElement("tr");
    tr.className = "row-new-highlight";

    const badgeClass = event.decision === "ALLOW"
        ? "badge-success"
        : (event.decision === "DENY" ? "badge-danger" : (event.decision === "QUARANTINE_DEVICE" ? "badge-purple" : "badge-warning"));

    const badgeIcon = event.decision === "ALLOW" ? "fa-check" : (event.decision === "DENY" ? "fa-ban" : "fa-shield-virus");

    tr.innerHTML = `
        <td>
            <div class="identity-cell">
                <i class="fa-solid ${event.identity.includes('@') ? 'fa-user-astronaut' : 'fa-microchip'}"></i>
                <div>
                    <span class="identity-name">${event.identity}</span>
                    <span class="cloud-badge cloud-${event.cloud.toLowerCase()}">${event.cloud}</span>
                </div>
            </div>
        </td>
        <td><span class="role-text">${event.role}</span></td>
        <td><code class="code-pill">${event.resource}</code></td>
        <td>
            <span class="badge ${event.is_mdm ? 'badge-success' : 'badge-danger'}">
                <i class="fa-solid ${event.is_mdm ? 'fa-circle-check' : 'fa-triangle-exclamation'}"></i>
                ${event.is_mdm ? 'Compliant MDM' : 'Unmanaged BYOD'}
            </span>
            <div class="device-sub">${event.device}</div>
        </td>
        <td>
            <div class="context-cell">
                <span><i class="fa-solid fa-location-dot"></i> ${event.location}</span>
                <span class="ip-sub">${event.ip}</span>
            </div>
        </td>
        <td>
            <div class="trust-meter">
                <span class="trust-val font-bold ${event.trust_score >= 80 ? 'text-success' : (event.trust_score >= 55 ? 'text-warning' : 'text-danger')}">
                    ${event.trust_score}%
                </span>
            </div>
        </td>
        <td>
            <span class="badge ${badgeClass}"><i class="fa-solid ${badgeIcon}"></i> ${event.decision}</span>
        </td>
        <td class="reason-cell">${event.reasoning}</td>
    `;

    tbody.insertBefore(tr, tbody.firstChild);

    if (tbody.children.length > 10) {
        tbody.removeChild(tbody.lastChild);
    }
}

// --- Interactive Zero-Trust PDP Live Sandbox Evaluator ---
function evaluateInteractivePDP() {
    const identity = document.getElementById("pdpInputIdentity").value;
    const resRaw = document.getElementById("pdpInputResource").value.split("|");
    const resource_name = resRaw[0];
    const cloud = resRaw[1];
    const sensitivity = resRaw[2];

    const is_mdm_enrolled = document.getElementById("pdpToggleMdm").checked;
    const disk_encrypted = document.getElementById("pdpToggleDisk").checked;
    const mfa_verified = document.getElementById("pdpToggleMfa").checked;
    const is_vpn = document.getElementById("pdpToggleVpn").checked;

    const payload = {
        identity: identity,
        role: identity.includes("admin") ? "Cloud Infrastructure Lead" : (identity.includes("intern") ? "Junior Intern" : (identity.includes("contractor") ? "External Contractor" : "Automated Service")),
        cloud_provider: cloud,
        resource_name: resource_name,
        sensitivity: sensitivity,
        action: "cloud:AccessResource",
        is_mdm_enrolled: is_mdm_enrolled,
        disk_encrypted: disk_encrypted,
        antivirus_active: is_mdm_enrolled,
        os_patched: is_mdm_enrolled,
        mfa_verified: mfa_verified,
        network_type: is_vpn ? "Corporate Zero-Trust VPN" : "Public Coffee Shop Wi-Fi",
        geo_location: is_vpn ? "United States" : "Unknown Remote IP"
    };

    fetch("/api/evaluate-custom", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
    })
    .then(res => res.json())
    .then(data => {
        if (!data.success) return;
        const e = data.evaluation;

        const scoreElem = document.getElementById("pdpCompositeScore");
        if (scoreElem) scoreElem.textContent = `${e.composite_trust_score}%`;

        const badge = document.getElementById("pdpDecisionBadge");
        if (badge) {
            badge.textContent = e.decision;
            badge.className = `badge ${e.decision === 'ALLOW' ? 'badge-success' : (e.decision === 'DENY' ? 'badge-danger' : (e.decision === 'QUARANTINE_DEVICE' ? 'badge-purple' : 'badge-warning'))} text-base`;
        }

        document.getElementById("vecIdScore").textContent = `${e.identity_score}%`;
        document.getElementById("vecIdBar").style.width = `${e.identity_score}%`;
        document.getElementById("vecRoleScore").textContent = `${e.role_score}%`;
        document.getElementById("vecRoleBar").style.width = `${e.role_score}%`;
        document.getElementById("vecDevScore").textContent = `${e.device_score}%`;
        document.getElementById("vecDevBar").style.width = `${e.device_score}%`;
        document.getElementById("vecCtxScore").textContent = `${e.context_score}%`;
        document.getElementById("vecCtxBar").style.width = `${e.context_score}%`;
        document.getElementById("pdpReasoningText").textContent = e.reasoning;

        showToast(`Zero-Trust Evaluation: ${e.decision} (${e.composite_trust_score}%)`, e.decision === "ALLOW" ? "success" : "danger");
    })
    .catch(err => showToast("Error running PDP evaluation: " + err, "danger"));
}

// --- Cyber Attack Simulation Modal Controller ---
function openAttackModal() {
    const modal = document.getElementById("attackModal");
    if (modal) modal.classList.add("show");
    const trace = document.getElementById("attackLiveTrace");
    if (trace) trace.style.display = "none";
}

function closeAttackModal() {
    const modal = document.getElementById("attackModal");
    if (modal) modal.classList.remove("show");
}

function selectAttack(elem, type) {
    document.querySelectorAll(".attack-option").forEach(el => el.classList.remove("selected"));
    elem.classList.add("selected");
    selectedAttackType = type;
}

function executeAttackSimulation() {
    const btn = document.getElementById("btnLaunchAttack");
    btn.disabled = true;
    btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Executing Attack Scenario...`;

    const traceBox = document.getElementById("attackLiveTrace");
    const traceList = document.getElementById("attackTraceSteps");
    traceBox.style.display = "block";
    traceList.innerHTML = "";

    fetch("/api/simulate-attack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ attack_type: selectedAttackType })
    })
    .then(res => res.json())
    .then(data => {
        const steps = data.details.steps;
        let idx = 0;
        const interval = setInterval(() => {
            if (idx < steps.length) {
                const li = document.createElement("li");
                if (idx === steps.length - 1) {
                    li.className = "trace-alert";
                    li.innerHTML = `<i class="fa-solid fa-shield-halved text-cyan"></i> ` + steps[idx];
                } else {
                    li.innerHTML = `<i class="fa-solid fa-chevron-right text-muted"></i> ` + steps[idx];
                }
                traceList.appendChild(li);
                idx++;
            } else {
                clearInterval(interval);
                btn.disabled = false;
                btn.innerHTML = `<i class="fa-solid fa-play"></i> Re-test Attack Scenario`;
                showToast(`Zero-Trust Automated Interception: Saved $${Number(data.prevented_loss).toLocaleString()}!`, "success");
            }
        }, 600);
    })
    .catch(err => {
        btn.disabled = false;
        btn.innerHTML = `<i class="fa-solid fa-play"></i> Launch Attack`;
        showToast("Simulation error: " + err, "danger");
    });
}

// --- Site-Wide Chart.js Visualizations (Theme-Aware) ---
function loadSiteMetrics() {
    fetch("/api/metrics")
        .then(res => res.json())
        .then(data => {
            if (data.error) return;
            latestMetricsCache = data;
            renderAllChartsForPage(data);
        })
        .catch(err => console.error("Error loading metrics API for charts:", err));
}

function renderAllChartsForPage(data) {
    const t = getChartTheme();

    // Dashboard charts
    renderRiskDoughnut(data.risk_levels, t);
    renderCloudBar(data.cloud_providers, t);
    renderPdpPie(data.pdp_decisions, t);
    renderCostChart(data.financials, t);
    renderPostureTrend(data.scan_history || [], t);
    renderTrustHistogram(data.trust_histogram || {}, t);
    renderPillarBar("pillarRadarChart", data.pillars || {}, t);

    // Home / Overview page charts
    renderCloudSeverityStacked("homeCloudSeverityChart", data.cloud_severity || {}, t);
    renderHomePostureRadar(data, t);

    // Alerts page charts
    renderCloudSeverityStacked("alertsCloudSeverityChart", data.cloud_severity || {}, t);
    renderAlertsStatusDoughnut(data.status_counts || {}, t);
    renderPillarBar("alertsPillarChart", data.pillars || {}, t);

    // Reports page charts
    renderReportsHistoryChart(data.scan_history || [], t);
    renderReportsRoiChart(data.roi_by_cloud || {}, t);
    renderReportsCostFindingChart(data.cost_by_finding || [], t);
}

function baseTooltip(t) {
    return {
        backgroundColor: t.tooltipBg,
        titleColor: t.tooltipText,
        bodyColor: t.tooltipText,
        padding: 10,
        cornerRadius: 8
    };
}

function renderRiskDoughnut(risks, t) {
    const ctx = document.getElementById("riskDoughnutChart");
    if (!ctx) return;
    destroyChart("riskDoughnutChart");

    chartInstances.riskDoughnutChart = new Chart(ctx, {
        type: "doughnut",
        data: {
            labels: ["Critical", "High", "Medium", "Low"],
            datasets: [{
                data: [risks.Critical || 0, risks.High || 0, risks.Medium || 0, risks.Low || 0],
                backgroundColor: [t.crimson, t.orange, t.amber, "#0284c7"],
                borderColor: t.border,
                borderWidth: 3,
                hoverOffset: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: "bottom", labels: { color: t.text, font: { family: "Inter", size: 11 } } },
                tooltip: baseTooltip(t)
            },
            cutout: "66%"
        }
    });
}

function renderCloudBar(clouds, t) {
    const ctx = document.getElementById("cloudBarChart");
    if (!ctx) return;
    destroyChart("cloudBarChart");

    chartInstances.cloudBarChart = new Chart(ctx, {
        type: "bar",
        data: {
            labels: ["AWS (Amazon)", "Azure (Microsoft)", "GCP (Google)"],
            datasets: [{
                label: "Detected Misconfigurations",
                data: [clouds.AWS || 0, clouds.Azure || 0, clouds.GCP || 0],
                backgroundColor: ["#ff9900", "#0078d4", "#ea4335"],
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false }, tooltip: baseTooltip(t) },
            scales: {
                y: { beginAtZero: true, ticks: { color: t.muted, stepSize: 1 }, grid: { color: t.grid } },
                x: { ticks: { color: t.text }, grid: { display: false } }
            }
        }
    });
}

function renderPdpPie(pdp, t) {
    const ctx = document.getElementById("pdpPieChart");
    if (!ctx) return;
    destroyChart("pdpPieChart");

    chartInstances.pdpPieChart = new Chart(ctx, {
        type: "pie",
        data: {
            labels: ["ALLOW", "CHALLENGE MFA", "QUARANTINE", "DENY"],
            datasets: [{
                data: [pdp.ALLOW || 0, pdp.CHALLENGE_MFA || 0, pdp.QUARANTINE_DEVICE || 0, pdp.DENY || 0],
                backgroundColor: [t.emerald, t.amber, t.purple, t.crimson],
                borderColor: t.border,
                borderWidth: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: "bottom", labels: { color: t.text, font: { family: "Inter", size: 11 } } },
                tooltip: baseTooltip(t)
            }
        }
    });
}

function renderCostChart(financials, t) {
    const ctx = document.getElementById("costComparisonChart");
    if (!ctx) return;
    destroyChart("costComparisonChart");

    chartInstances.costComparisonChart = new Chart(ctx, {
        type: "bar",
        data: {
            labels: ["Expected Breach Loss", "Remediation Cost", "Net Financial Protection"],
            datasets: [{
                label: "USD ($)",
                data: [financials.breach_loss || 0, financials.remediation_cost || 0, financials.net_savings || 0],
                backgroundColor: [t.amber, "#0284c7", t.emerald],
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                tooltip: Object.assign(baseTooltip(t), {
                    callbacks: { label: ctx => "$" + Number(ctx.raw).toLocaleString() }
                })
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: { color: t.muted, callback: v => "$" + (v / 1000).toFixed(0) + "k" },
                    grid: { color: t.grid }
                },
                x: { ticks: { color: t.text }, grid: { display: false } }
            }
        }
    });
}

function renderPostureTrend(history, t) {
    const ctx = document.getElementById("postureTrendChart");
    if (!ctx) return;
    destroyChart("postureTrendChart");

    const labels = history.length ? history.map(h => h.label) : ["Baseline"];
    const trustData = history.length ? history.map(h => h.trust_score) : [0];
    const riskData = history.length ? history.map(h => h.risk_score) : [0];
    const healthData = history.length ? history.map(h => h.health_index) : [0];

    chartInstances.postureTrendChart = new Chart(ctx, {
        type: "line",
        data: {
            labels,
            datasets: [
                {
                    label: "Trust Score (%)",
                    data: trustData,
                    borderColor: t.cyan,
                    backgroundColor: "rgba(6, 182, 212, 0.14)",
                    fill: true,
                    tension: 0.35,
                    borderWidth: 2.5,
                    pointRadius: 4
                },
                {
                    label: "Health Index (%)",
                    data: healthData,
                    borderColor: t.emerald,
                    backgroundColor: "rgba(16, 185, 129, 0.1)",
                    fill: false,
                    tension: 0.35,
                    borderWidth: 2.5,
                    pointRadius: 4
                },
                {
                    label: "Risk Score",
                    data: riskData,
                    borderColor: t.crimson,
                    backgroundColor: "rgba(239, 68, 68, 0.1)",
                    fill: false,
                    tension: 0.35,
                    borderWidth: 2.5,
                    borderDash: [5, 4],
                    pointRadius: 4
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: "bottom", labels: { color: t.text, font: { size: 11 } } },
                tooltip: baseTooltip(t)
            },
            scales: {
                y: { min: 0, max: 105, ticks: { color: t.muted }, grid: { color: t.grid } },
                x: { ticks: { color: t.text }, grid: { display: false } }
            }
        }
    });
}

function renderTrustHistogram(hist, t) {
    const ctx = document.getElementById("trustHistogramChart");
    if (!ctx) return;
    destroyChart("trustHistogramChart");

    const buckets = ["0-20", "21-40", "41-60", "61-80", "81-100"];
    chartInstances.trustHistogramChart = new Chart(ctx, {
        type: "bar",
        data: {
            labels: buckets.map(b => b + "%"),
            datasets: [{
                label: "Access Evaluations",
                data: buckets.map(b => hist[b] || 0),
                backgroundColor: [t.crimson, t.orange, t.amber, t.cyan, t.emerald],
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false }, tooltip: baseTooltip(t) },
            scales: {
                y: { beginAtZero: true, ticks: { color: t.muted }, grid: { color: t.grid } },
                x: { ticks: { color: t.text }, grid: { display: false } }
            }
        }
    });
}

function renderPillarBar(canvasId, pillars, t) {
    const ctx = document.getElementById(canvasId);
    if (!ctx) return;
    destroyChart(canvasId);

    const entries = Object.entries(pillars).sort((a, b) => b[1] - a[1]);
    const labels = entries.map(e => e[0]);
    const values = entries.map(e => e[1]);
    const palette = [t.cyan, t.purple, t.emerald, t.amber, t.orange, t.crimson, "#3b82f6", "#ec4899", "#14b8a6", "#6366f1"];

    chartInstances[canvasId] = new Chart(ctx, {
        type: "bar",
        data: {
            labels,
            datasets: [{
                label: "Findings",
                data: values,
                backgroundColor: labels.map((_, i) => palette[i % palette.length]),
                borderRadius: 5
            }]
        },
        options: {
            indexAxis: "y",
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false }, tooltip: baseTooltip(t) },
            scales: {
                x: { beginAtZero: true, ticks: { color: t.muted, stepSize: 1 }, grid: { color: t.grid } },
                y: { ticks: { color: t.text, font: { size: 11 } }, grid: { display: false } }
            }
        }
    });
}

function renderCloudSeverityStacked(canvasId, cloudSeverity, t) {
    const ctx = document.getElementById(canvasId);
    if (!ctx) return;
    destroyChart(canvasId);

    const clouds = ["AWS", "Azure", "GCP"];
    chartInstances[canvasId] = new Chart(ctx, {
        type: "bar",
        data: {
            labels: clouds,
            datasets: [
                { label: "Critical", data: clouds.map(c => (cloudSeverity[c] || {}).Critical || 0), backgroundColor: t.crimson, borderRadius: 4 },
                { label: "High", data: clouds.map(c => (cloudSeverity[c] || {}).High || 0), backgroundColor: t.orange, borderRadius: 4 },
                { label: "Medium", data: clouds.map(c => (cloudSeverity[c] || {}).Medium || 0), backgroundColor: t.amber, borderRadius: 4 },
                { label: "Low", data: clouds.map(c => (cloudSeverity[c] || {}).Low || 0), backgroundColor: "#0284c7", borderRadius: 4 }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: "bottom", labels: { color: t.text, font: { size: 11 } } },
                tooltip: baseTooltip(t)
            },
            scales: {
                x: { stacked: true, ticks: { color: t.text }, grid: { display: false } },
                y: { stacked: true, beginAtZero: true, ticks: { color: t.muted, stepSize: 1 }, grid: { color: t.grid } }
            }
        }
    });
}

function renderHomePostureRadar(data, t) {
    const ctx = document.getElementById("homePostureRadarChart");
    if (!ctx) return;
    destroyChart("homePostureRadarChart");

    const scores = data.scores || {};
    const status = data.status_counts || {};
    const totalIssues = (status.Active || 0) + (status.Remediated || 0);
    const remediationRate = totalIssues > 0 ? Math.round(((status.Remediated || 0) / totalIssues) * 100) : 100;

    const pdp = data.pdp_decisions || {};
    const totalPdp = (pdp.ALLOW || 0) + (pdp.CHALLENGE_MFA || 0) + (pdp.QUARANTINE_DEVICE || 0) + (pdp.DENY || 0);
    const enforcementRate = totalPdp > 0 ? Math.round((((pdp.DENY || 0) + (pdp.QUARANTINE_DEVICE || 0) + (pdp.CHALLENGE_MFA || 0)) / totalPdp) * 100) : 0;

    const roiScore = Math.min(100, Math.round((data.financials && data.financials.roi ? data.financials.roi : 0) / 100));

    chartInstances.homePostureRadarChart = new Chart(ctx, {
        type: "radar",
        data: {
            labels: ["Trust Score", "Health Index", "Risk Exposure", "PDP Enforcement", "Remediation %", "Cost Efficiency"],
            datasets: [{
                label: "Current Posture",
                data: [
                    scores.trust_score || 0,
                    scores.health_index || 0,
                    scores.risk_score || 0,
                    enforcementRate,
                    remediationRate,
                    roiScore
                ],
                borderColor: t.cyan,
                backgroundColor: "rgba(6, 182, 212, 0.22)",
                pointBackgroundColor: t.cyan,
                borderWidth: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false }, tooltip: baseTooltip(t) },
            scales: {
                r: {
                    beginAtZero: true,
                    max: 100,
                    ticks: { color: t.muted, backdropColor: "transparent", stepSize: 25 },
                    grid: { color: t.grid },
                    angleLines: { color: t.angleLines },
                    pointLabels: { color: t.text, font: { size: 11, weight: "600" } }
                }
            }
        }
    });
}

function renderAlertsStatusDoughnut(statusCounts, t) {
    const ctx = document.getElementById("alertsStatusChart");
    if (!ctx) return;
    destroyChart("alertsStatusChart");

    chartInstances.alertsStatusChart = new Chart(ctx, {
        type: "doughnut",
        data: {
            labels: ["Active", "Remediated"],
            datasets: [{
                data: [statusCounts.Active || 0, statusCounts.Remediated || 0],
                backgroundColor: [t.crimson, t.emerald],
                borderColor: t.border,
                borderWidth: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: "65%",
            plugins: {
                legend: { position: "bottom", labels: { color: t.text, font: { size: 11 } } },
                tooltip: baseTooltip(t)
            }
        }
    });
}

function renderReportsHistoryChart(history, t) {
    const ctx = document.getElementById("reportsHistoryChart");
    if (!ctx) return;
    destroyChart("reportsHistoryChart");

    const labels = history.map(h => h.label);
    chartInstances.reportsHistoryChart = new Chart(ctx, {
        type: "bar",
        data: {
            labels,
            datasets: [
                {
                    type: "bar",
                    label: "Net Savings ($k)",
                    data: history.map(h => Math.round((h.net_savings || 0) / 1000)),
                    backgroundColor: t.emerald,
                    borderRadius: 6,
                    yAxisID: "y"
                },
                {
                    type: "line",
                    label: "Misconfigurations",
                    data: history.map(h => h.misconfigs || 0),
                    borderColor: t.crimson,
                    backgroundColor: t.crimson,
                    borderWidth: 2.5,
                    tension: 0.3,
                    pointRadius: 5,
                    yAxisID: "y1"
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: "bottom", labels: { color: t.text, font: { size: 11 } } },
                tooltip: baseTooltip(t)
            },
            scales: {
                y: {
                    beginAtZero: true,
                    position: "left",
                    ticks: { color: t.muted, callback: v => "$" + v + "k" },
                    grid: { color: t.grid }
                },
                y1: {
                    beginAtZero: true,
                    position: "right",
                    ticks: { color: t.crimson, stepSize: 5 },
                    grid: { drawOnChartArea: false }
                },
                x: { ticks: { color: t.text }, grid: { display: false } }
            }
        }
    });
}

function renderReportsRoiChart(roiByCloud, t) {
    const ctx = document.getElementById("reportsRoiChart");
    if (!ctx) return;
    destroyChart("reportsRoiChart");

    const clouds = ["AWS", "Azure", "GCP"];
    chartInstances.reportsRoiChart = new Chart(ctx, {
        type: "bar",
        data: {
            labels: clouds,
            datasets: [{
                label: "ROI (%)",
                data: clouds.map(c => (roiByCloud[c] || {}).roi || 0),
                backgroundColor: ["#ff9900", "#0078d4", "#ea4335"],
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                tooltip: Object.assign(baseTooltip(t), {
                    callbacks: { label: ctx => Number(ctx.raw).toLocaleString() + "% ROI" }
                })
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: { color: t.muted, callback: v => v.toLocaleString() + "%" },
                    grid: { color: t.grid }
                },
                x: { ticks: { color: t.text }, grid: { display: false } }
            }
        }
    });
}

function renderReportsCostFindingChart(items, t) {
    const ctx = document.getElementById("reportsCostFindingChart");
    if (!ctx) return;
    destroyChart("reportsCostFindingChart");

    chartInstances.reportsCostFindingChart = new Chart(ctx, {
        type: "bar",
        data: {
            labels: items.map(i => `${i.name} (${i.cloud})`),
            datasets: [
                {
                    label: "Expected Breach Loss ($)",
                    data: items.map(i => i.ebl || 0),
                    backgroundColor: t.amber,
                    borderRadius: 4
                },
                {
                    label: "Remediation Cost ($)",
                    data: items.map(i => i.rc || 0),
                    backgroundColor: t.cyan,
                    borderRadius: 4
                }
            ]
        },
        options: {
            indexAxis: "y",
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: "bottom", labels: { color: t.text, font: { size: 11 } } },
                tooltip: Object.assign(baseTooltip(t), {
                    callbacks: { label: ctx => `${ctx.dataset.label}: $${Number(ctx.raw).toLocaleString()}` }
                })
            },
            scales: {
                x: {
                    beginAtZero: true,
                    ticks: { color: t.muted, callback: v => "$" + (v / 1000).toFixed(0) + "k" },
                    grid: { color: t.grid }
                },
                y: { ticks: { color: t.text, font: { size: 11 } }, grid: { display: false } }
            }
        }
    });
}

// --- Toast Notification Helper ---
function showToast(message, type = "success") {
    let toast = document.getElementById("toastNotification");
    if (!toast) {
        toast = document.createElement("div");
        toast.id = "toastNotification";
        toast.className = "toast";
        document.body.appendChild(toast);
    }

    const icon = type === "success"
        ? `<i class="fa-solid fa-circle-check text-success"></i>`
        : (type === "warning" ? `<i class="fa-solid fa-triangle-exclamation text-warning"></i>` : `<i class="fa-solid fa-circle-exclamation text-danger"></i>`);

    toast.innerHTML = `${icon} <span>${message}</span>`;
    toast.className = `toast show toast-${type}`;

    setTimeout(() => {
        toast.classList.remove("show");
    }, 4000);
}


/* =========================================================
   CLOUD ZTA SOC DASHBOARD: ELK + CHROMOSYNTHESIS + MAP
   ========================================================= */

let socSummaryCache = null;
let elkLogSearchTimer = null;

function initSocClock() {
    const timeEl = document.getElementById("socClockTime");
    const dateEl = document.getElementById("socClockDate");
    if (!timeEl || !dateEl) return;

    function tick() {
        const now = new Date();
        timeEl.textContent = now.toLocaleTimeString("en-GB", { hour12: false });
        dateEl.textContent = now.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
    }
    tick();
    setInterval(tick, 1000);
}

document.addEventListener("DOMContentLoaded", function () {
    initSocClock();
    if (document.getElementById("accessTrendsChart")) {
        loadSocDashboardSummary();
        loadElkLogs();
    }
});

window.addEventListener("themechange", function () {
    if (socSummaryCache && typeof Chart !== "undefined") {
        renderSocCharts(socSummaryCache);
    }
});

function loadSocDashboardSummary() {
    fetch("/api/dashboard-summary")
        .then(res => res.json())
        .then(data => {
            if (data.error) return;
            socSummaryCache = data;
            updateSocKpis(data);
            updateElkStatusPanel(data.elk_status || {});
            updateChromosynthesisPanel(data.chromosynthesis || {});
            updateTopThreatSources(data.top_threats || []);
            if (typeof Chart !== "undefined") {
                renderSocCharts(data);
            }
        })
        .catch(err => console.error("Error loading SOC dashboard summary:", err));
}

function updateSocKpis(data) {
    const k = data.kpis || {};
    const elTotal = document.getElementById("socKpiTotalEvents");
    const elOk = document.getElementById("socKpiSuccessLogins");
    const elFail = document.getElementById("socKpiFailedLogins");
    const elAlerts = document.getElementById("kpi-misconfigs-count");

    if (elTotal) elTotal.textContent = Number(k.total_events || 0).toLocaleString();
    if (elOk) elOk.textContent = Number(k.successful_logins || 0).toLocaleString();
    if (elFail) elFail.textContent = Number(k.failed_logins || 0).toLocaleString();
    if (elAlerts) elAlerts.textContent = Number(k.security_alerts || 0).toLocaleString();

    const clouds = data.cloud_events || {};
    const totalClouds = (clouds.AWS || 0) + (clouds.Azure || 0) + (clouds.GCP || 0);
    const centerCloudEl = document.getElementById("multiCloudCenterTotal");
    if (centerCloudEl) centerCloudEl.textContent = totalClouds;

    if (totalClouds > 0) {
        const pAws = Math.round(((clouds.AWS || 0) / totalClouds) * 100);
        const pAzure = Math.round(((clouds.Azure || 0) / totalClouds) * 100);
        const pGcp = Math.max(0, 100 - pAws - pAzure);
        const elAws = document.getElementById("pctAws");
        const elAz = document.getElementById("pctAzure");
        const elGc = document.getElementById("pctGcp");
        if (elAws) elAws.textContent = `${pAws}%`;
        if (elAz) elAz.textContent = `${pAzure}%`;
        if (elGc) elGc.textContent = `${pGcp}%`;
    }
}

function updateElkStatusPanel(elk) {
    const badge = document.getElementById("elkOverallBadge");
    if (badge) {
        const status = elk.overall_status || "Not Configured";
        badge.textContent = status;
        badge.className = "soc-status-pill " + (status === "Online" ? "pill-online" : (status === "Offline" ? "pill-offline" : "pill-unconfigured"));
    }

    const applySvc = (svc, textId, dotId, uptimeId) => {
        const textEl = document.getElementById(textId);
        const dotEl = document.getElementById(dotId);
        const upEl = document.getElementById(uptimeId);
        const state = (svc && svc.status) || "Not Configured";
        if (textEl) {
            textEl.textContent = state;
            textEl.style.color = state === "Healthy" ? "var(--accent-emerald)" : (state === "Offline" ? "var(--accent-crimson)" : "var(--accent-amber)");
        }
        if (dotEl) {
            dotEl.className = "elk-dot " + (state === "Healthy" ? "ok" : (state === "Offline" ? "err" : "warn"));
        }
        if (upEl) upEl.textContent = (svc && svc.uptime) || "N/A";
    };

    applySvc(elk.elasticsearch, "esStatusText", "esStatusDot", "esUptimeText");
    applySvc(elk.logstash, "lsStatusText", "lsStatusDot", "lsUptimeText");
    applySvc(elk.kibana, "kbStatusText", "kbStatusDot", "kbUptimeText");

    const kbLink = document.getElementById("kibanaDashboardLink");
    if (kbLink) {
        if (elk.kibana && elk.kibana.dashboard_url) {
            kbLink.href = elk.kibana.dashboard_url;
            kbLink.style.display = "inline-flex";
        } else {
            kbLink.style.display = "none";
        }
    }
}

function updateChromosynthesisPanel(chromo) {
    const verdictEl = document.getElementById("chromoVerdictText");
    const indexEl = document.getElementById("chromoIndexPill");
    const iconEl = document.getElementById("chromoVerdictIcon");
    if (verdictEl) verdictEl.textContent = chromo.anomaly_state || "No Threats Found";
    if (indexEl) indexEl.textContent = `Index: ${chromo.avg_anomaly_index ?? "--"}`;
    if (iconEl) {
        iconEl.innerHTML = chromo.is_clean
            ? `<i class="fa-solid fa-circle-check"></i>`
            : `<i class="fa-solid fa-triangle-exclamation text-warning"></i>`;
    }
}

function updateTopThreatSources(threats) {
    const container = document.getElementById("topThreatSourcesList");
    if (!container) return;
    if (!threats.length) {
        container.innerHTML = `<div class="text-muted text-xs">No active threat sources recorded.</div>`;
        return;
    }
    const colors = ["#ef4444", "#3b82f6", "#8b5cf6", "#64748b"];
    container.innerHTML = threats.map((t, i) => `
        <div class="threat-bar-row">
            <span class="threat-country" title="${t.label}">${t.label}</span>
            <div class="threat-track">
                <div class="threat-fill" style="width:${Math.max(8, t.pct)}%; background:${colors[i % colors.length]};"></div>
            </div>
            <span class="threat-pct">${t.pct}%</span>
        </div>
    `).join("");
}

function debouncedLoadElkLogs() {
    clearTimeout(elkLogSearchTimer);
    elkLogSearchTimer = setTimeout(loadElkLogs, 220);
}

function loadElkLogs() {
    const q = encodeURIComponent((document.getElementById("elkLogSearchInput") || {}).value || "");
    const cat = encodeURIComponent((document.getElementById("elkCategoryFilter") || {}).value || "all");
    const cloud = encodeURIComponent((document.getElementById("elkCloudFilter") || {}).value || "all");

    fetch(`/api/elk/logs?q=${q}&category=${cat}&cloud=${cloud}`)
        .then(res => res.json())
        .then(data => {
            const list = document.getElementById("recentSecurityLogsList");
            if (!list) return;
            const logs = data.logs || [];
            if (!logs.length) {
                list.innerHTML = `<div class="text-muted text-xs">No security logs match the current filter.</div>`;
                return;
            }
            const dotColor = badge => badge === "danger" ? "#ef4444" : (badge === "success" ? "#10b981" : (badge === "purple" ? "#8b5cf6" : (badge === "warning" ? "#f59e0b" : "#38bdf8")));
            list.innerHTML = logs.slice(0, 12).map(ev => {
                const shortTime = (ev.timestamp || "").slice(11, 16) || ev.timestamp || "";
                return `
                    <div class="recent-log-row">
                        <div class="recent-log-left">
                            <span class="dot-legend" style="background:${dotColor(ev.badge)}; flex-shrink:0;"></span>
                            <span class="recent-log-msg" title="${ev.actor} | ${ev.source_ip}">${ev.message}</span>
                        </div>
                        <span class="recent-log-time">${shortTime}</span>
                    </div>
                `;
            }).join("");
        })
        .catch(() => {});
}

function renderSocSparkline(canvasId, points, color, fillRgba) {
    const ctx = document.getElementById(canvasId);
    if (!ctx) return;
    destroyChart(canvasId);
    chartInstances[canvasId] = new Chart(ctx, {
        type: "line",
        data: {
            labels: points.map((_, i) => i),
            datasets: [{
                data: points,
                borderColor: color,
                backgroundColor: fillRgba,
                fill: true,
                tension: 0.4,
                borderWidth: 2,
                pointRadius: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false }, tooltip: { enabled: false } },
            scales: { x: { display: false }, y: { display: false } }
        }
    });
}

function renderSocCharts(data) {
    const t = getChartTheme();

    // 4 KPI Sparklines
    renderSocSparkline("sparkTotalEvents", [14, 19, 17, 23, 21, 28, 32], t.cyan, "rgba(6, 182, 212, 0.2)");
    renderSocSparkline("sparkSuccessLogins", [10, 13, 12, 18, 17, 22, 26], "#38bdf8", "rgba(56, 189, 248, 0.2)");
    renderSocSparkline("sparkFailedLogins", [5, 7, 6, 9, 8, 11, 9], t.crimson, "rgba(239, 68, 68, 0.2)");
    renderSocSparkline("sparkSecurityAlerts", [8, 9, 11, 10, 13, 14, 12], t.purple, "rgba(139, 92, 246, 0.22)");

    // Access Trends Dual Area Chart
    const trendsCtx = document.getElementById("accessTrendsChart");
    if (trendsCtx) {
        destroyChart("accessTrendsChart");
        const tr = data.access_trends || {};
        chartInstances.accessTrendsChart = new Chart(trendsCtx, {
            type: "line",
            data: {
                labels: tr.labels || [],
                datasets: [
                    {
                        label: "Successful",
                        data: tr.successful || [],
                        borderColor: t.emerald,
                        backgroundColor: "rgba(16, 185, 129, 0.16)",
                        fill: true,
                        tension: 0.35,
                        borderWidth: 2.5,
                        pointRadius: 4
                    },
                    {
                        label: "Failed",
                        data: tr.failed || [],
                        borderColor: t.crimson,
                        backgroundColor: "rgba(239, 68, 68, 0.14)",
                        fill: true,
                        tension: 0.35,
                        borderWidth: 2.5,
                        pointRadius: 4
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false }, tooltip: baseTooltip(t) },
                scales: {
                    y: { beginAtZero: true, ticks: { color: t.muted }, grid: { color: t.grid } },
                    x: { ticks: { color: t.text }, grid: { display: false } }
                }
            }
        });
    }

    // Multi-Cloud Donut
    const cloudCtx = document.getElementById("multiCloudDonutChart");
    if (cloudCtx) {
        destroyChart("multiCloudDonutChart");
        const c = data.cloud_events || {};
        chartInstances.multiCloudDonutChart = new Chart(cloudCtx, {
            type: "doughnut",
            data: {
                labels: ["AWS", "Azure", "GCP"],
                datasets: [{
                    data: [c.AWS || 0, c.Azure || 0, c.GCP || 0],
                    backgroundColor: ["#f59e0b", "#0ea5e9", "#8b5cf6"],
                    borderColor: t.border,
                    borderWidth: 3
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: "70%",
                plugins: { legend: { display: false }, tooltip: baseTooltip(t) }
            }
        });
    }

    // Event Severity Donut
    const sevCtx = document.getElementById("eventSeverityDonutChart");
    if (sevCtx) {
        destroyChart("eventSeverityDonutChart");
        const s = data.severity || {};
        chartInstances.eventSeverityDonutChart = new Chart(sevCtx, {
            type: "doughnut",
            data: {
                labels: ["Critical", "High", "Medium", "Low"],
                datasets: [{
                    data: [s.Critical || 0, s.High || 0, s.Medium || 0, s.Low || 0],
                    backgroundColor: [t.crimson, t.orange, t.amber, "#0ea5e9"],
                    borderColor: t.border,
                    borderWidth: 3
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: "70%",
                plugins: { legend: { display: false }, tooltip: baseTooltip(t) }
            }
        });
    }

    // Chromosynthesis Wave Chart
    const chromoCtx = document.getElementById("chromosynthesisChart");
    if (chromoCtx) {
        destroyChart("chromosynthesisChart");
        const ch = data.chromosynthesis || {};
        chartInstances.chromosynthesisChart = new Chart(chromoCtx, {
            type: "line",
            data: {
                labels: ch.labels || [],
                datasets: [{
                    label: "Chromosynthesis Index",
                    data: ch.series || [],
                    borderColor: "#a855f7",
                    backgroundColor: "rgba(168, 85, 247, 0.24)",
                    fill: true,
                    tension: 0.42,
                    borderWidth: 2.5,
                    pointRadius: 3,
                    pointBackgroundColor: "#c084fc"
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false }, tooltip: baseTooltip(t) },
                scales: {
                    y: { min: 0, max: 100, ticks: { color: t.muted, stepSize: 25 }, grid: { color: t.grid } },
                    x: { ticks: { color: t.text, font: { size: 10 } }, grid: { display: false } }
                }
            }
        });
    }
}
