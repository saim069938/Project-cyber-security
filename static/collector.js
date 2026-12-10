const comparisonCodeStorageKey = "fingerprint-mirror-comparison-code";
let visitHistory = [];

function collectBasicSignals() {
  let webglRenderer = "unknown";

  try {
    const canvas = document.createElement("canvas");
    const context = canvas.getContext("webgl");
    if (context) {
      const rendererInfo = context.getExtension("WEBGL_debug_renderer_info");
      const renderer = rendererInfo
        ? context.getParameter(rendererInfo.UNMASKED_RENDERER_WEBGL)
        : context.getParameter(context.RENDERER) || "unknown";
      webglRenderer = renderer || "unknown";
    }
  } catch (error) {
    console.warn("WebGL renderer information is unavailable:", error);
  }

  return {
    screenResolution: `${window.screen.width}x${window.screen.height}`,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    cpuCores: navigator.hardwareConcurrency || "unknown",
    deviceMemory: navigator.deviceMemory || "unknown",
    language: navigator.language,
    platform: navigator.platform,
    webglRenderer
  };
}

async function computeSHA256(str) {
  const bytes = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

function createComparisonCode() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), byte =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

function renderDashboard(data) {
  const card = document.getElementById("dashboard-card");
  card.replaceChildren();

  const summary = document.createElement("div");
  summary.className = "visitor-summary";
  const label = document.createElement("p");
  label.className = "label";
  label.textContent = "Visitor ID";
  const visitorId = document.createElement("p");
  visitorId.className = "visitor-id";
  visitorId.textContent = data.visitor_id;
  summary.append(label, visitorId);
  card.append(summary);

  const details = document.createElement("div");
  details.className = "details";
  const sections = [
    ["Request details", [
      ["Visitor Hash", data.visitor_hash],
      ["IP address", data.ip_address],
      ["User-Agent", data.user_agent]
    ]],
    ["Device signals", Object.entries(data.signals)]
  ];

  for (const [title, entries] of sections) {
    const heading = document.createElement("h2");
    heading.textContent = title;
    const list = document.createElement("dl");
    list.className = "details-list";

    for (const [key, value] of entries) {
      const row = document.createElement("div");
      row.className = "detail-row";
      const term = document.createElement("dt");
      term.textContent = key;
      const description = document.createElement("dd");
      description.textContent = String(value ?? "unknown");
      row.append(term, description);
      list.append(row);
    }

    details.append(heading, list);
  }

  card.append(details);
  card.setAttribute("aria-busy", "false");

  const notice = document.getElementById("anomaly-notice");
  const anomalyList = document.getElementById("anomaly-list");
  anomalyList.replaceChildren();
  for (const anomaly of data.anomalies) {
    const item = document.createElement("li");
    item.textContent = anomaly;
    anomalyList.append(item);
  }
  notice.hidden = data.anomalies.length === 0;
}

function renderVisitHistory(visits) {
  visitHistory = visits;
  const visitA = document.getElementById("visit-a");
  const visitB = document.getElementById("visit-b");
  visitA.replaceChildren();
  visitB.replaceChildren();

  for (const visit of visits) {
    const date = new Date(visit.created_at).toLocaleString();
    const label = `${date} — ${visit.visitor_id}`;
    for (const select of [visitA, visitB]) {
      const option = document.createElement("option");
      option.value = String(visit.record_id);
      option.textContent = label;
      select.append(option);
    }
  }

  if (visits.length > 1) {
    visitA.value = String(visits[1].record_id);
    visitB.value = String(visits[0].record_id);
  }
  document.getElementById("compare-visits").disabled = visits.length < 2;
  renderComparison();
}

function renderComparison() {
  const results = document.getElementById("comparison-results");
  results.replaceChildren();
  const visitAId = document.getElementById("visit-a").value;
  const visitBId = document.getElementById("visit-b").value;
  const visitA = visitHistory.find(visit => String(visit.record_id) === visitAId);
  const visitB = visitHistory.find(visit => String(visit.record_id) === visitBId);

  if (!visitA || !visitB || visitA.record_id === visitB.record_id) {
    const empty = document.createElement("p");
    empty.className = "comparison-empty";
    empty.textContent = visitHistory.length < 2
      ? "A second visit is needed to compare snapshots."
      : "Choose two different visits to compare.";
    results.append(empty);
    return;
  }

  const notes = [...(visitB.anomalies || [])];
  if (
    /Android|iPhone|iPad|iPod|Mobile/i.test(visitB.user_agent) &&
    !/Android|iPhone|iPad|iPod|Mobile/i.test(visitA.user_agent) &&
    visitA.signals.webglRenderer &&
    visitA.signals.webglRenderer !== "unknown" &&
    visitA.signals.webglRenderer === visitB.signals.webglRenderer
  ) {
    notes.push("User-Agent changed to mobile while the WebGL renderer stayed unchanged.");
  }

  if (notes.length > 0) {
    const note = document.createElement("p");
    note.className = "comparison-note";
    note.textContent = `Potential mismatch: ${[...new Set(notes)].join(" ")}`;
    results.append(note);
  }

  const tableWrap = document.createElement("div");
  tableWrap.className = "comparison-table-wrap";
  const table = document.createElement("table");
  table.className = "comparison-table";
  const thead = document.createElement("thead");
  const headerRow = document.createElement("tr");
  for (const heading of ["Field", "Visit A", "Visit B"]) {
    const cell = document.createElement("th");
    cell.scope = "col";
    cell.textContent = heading;
    headerRow.append(cell);
  }
  thead.append(headerRow);
  table.append(thead);

  const fields = [
    ["Visitor ID", visitA.visitor_id, visitB.visitor_id],
    ["Visitor Hash", visitA.visitor_hash, visitB.visitor_hash],
    ["IP address", visitA.ip_address, visitB.ip_address],
    ["User-Agent", visitA.user_agent, visitB.user_agent]
  ];
  const signalNames = new Set([
    ...Object.keys(visitA.signals),
    ...Object.keys(visitB.signals)
  ]);
  for (const name of signalNames) {
    fields.push([name, visitA.signals[name], visitB.signals[name]]);
  }

  const tbody = document.createElement("tbody");
  for (const [name, valueA, valueB] of fields) {
    const row = document.createElement("tr");
    const changed = JSON.stringify(valueA ?? "unknown") !== JSON.stringify(valueB ?? "unknown");
    if (changed) {
      row.className = "changed";
    }

    for (const value of [name, valueA ?? "unknown", valueB ?? "unknown"]) {
      const cell = document.createElement("td");
      cell.textContent = String(value);
      row.append(cell);
    }
    tbody.append(row);
  }
  table.append(tbody);
  tableWrap.append(table);
  results.append(tableWrap);
}

function showLoadError(card, error) {
  const message = document.createElement("p");
  message.className = "error-message";
  message.textContent = "Device information could not be loaded. Please try again.";
  card.replaceChildren(message);
  card.setAttribute("aria-busy", "false");
  console.error("Unable to load device information:", error);
}

async function postFingerprint(payload) {
  const response = await fetch("/api/fingerprint", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || `Request failed with status ${response.status}`);
  }
  return data;
}

async function loadVisitHistory(code) {
  const response = await fetch("/api/visits", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ comparison_code: code })
  });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || `Request failed with status ${response.status}`);
  }
  return data.visits;
}

window.onload = async () => {
  const card = document.getElementById("dashboard-card");
  const codeInput = document.getElementById("comparison-code");
  const codeStatus = document.getElementById("code-status");
  let activeCode;
  let fingerprint;
  try {
    activeCode = localStorage.getItem(comparisonCodeStorageKey);
    if (!/^[A-Za-z0-9_-]{12,128}$/.test(activeCode || "")) {
      activeCode = createComparisonCode();
      localStorage.setItem(comparisonCodeStorageKey, activeCode);
    }

    const signals = collectBasicSignals();
    const fingerprintHash = await computeSHA256(JSON.stringify(signals));
    fingerprint = { fingerprint_hash: fingerprintHash, signals };
  } catch (error) {
    showLoadError(card, error);
    return;
  }
  codeInput.value = activeCode;

  document.getElementById("compare-visits").addEventListener("click", renderComparison);
  document.getElementById("visit-a").addEventListener("change", renderComparison);
  document.getElementById("visit-b").addEventListener("change", renderComparison);

  document.getElementById("copy-code").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(activeCode);
      codeStatus.textContent = "Comparison code copied.";
    } catch (error) {
      codeStatus.textContent = "Could not copy the code. Select and copy it manually.";
      console.error("Unable to copy the comparison code:", error);
    }
  });

  document.getElementById("use-code").addEventListener("click", async () => {
    const requestedCode = codeInput.value.trim();
    if (!/^[A-Za-z0-9_-]{12,128}$/.test(requestedCode)) {
      codeStatus.textContent = "Enter a code containing 12-128 letters, digits, underscores, or hyphens.";
      return;
    }

    try {
      if (requestedCode === activeCode) {
        renderVisitHistory(await loadVisitHistory(activeCode));
      } else {
        const result = await postFingerprint({
          comparison_code: requestedCode,
          ...fingerprint
        });
        activeCode = requestedCode;
        localStorage.setItem(comparisonCodeStorageKey, activeCode);
        renderDashboard(result.current_visit);
        renderVisitHistory(result.visits);
      }
      codeStatus.textContent = "Using this private comparison history.";
    } catch (error) {
      codeStatus.textContent = `Could not load comparison history: ${error.message}`;
      console.error("Unable to use comparison code:", error);
    }
  });

  try {
    codeStatus.textContent = "Only browsers with this code can retrieve these visit records.";
    const result = await postFingerprint({
      comparison_code: activeCode,
      ...fingerprint
    });
    renderDashboard(result.current_visit);
    renderVisitHistory(result.visits);
  } catch (error) {
    showLoadError(card, error);
  }
};
