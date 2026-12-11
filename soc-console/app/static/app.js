"use strict";

const byId = (id) => document.getElementById(id);
const esc = (value) => String(value ?? "—").replace(/[&<>"']/g, (c) =>
  ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"})[c]);
const number = (n) => n == null ? "—" : new Intl.NumberFormat("vi-VN", {maximumFractionDigits: 3}).format(n);
const when = (s) => s ? new Date(s).toLocaleString("vi-VN") : "—";
const list = (items) => Array.isArray(items) && items.length ? items.join(", ") : (items || "—");
const bands = {critical: "Nghiêm trọng", high: "Cao", elevated: "Nâng cao", normal: "Bình thường"};
const states = {new: "Mới", in_progress: "Đang xử lý", resolved: "Đã xử lý", false_positive: "Dương tính giả"};
const agentStates = {active: "Hoạt động", disconnected: "Mất kết nối", pending: "Đang chờ", never_connected: "Chưa kết nối"};
const healthLabels = {ok: "Ổn định", warning: "Cảnh báo", critical: "Nghiêm trọng", stale: "Health đã cũ", unavailable: "Chưa đọc được"};
const features = {
  s_families: "Độ đa dạng nhóm hành vi, log(1 + số nhóm).",
  s_ports: "Độ đa dạng cổng đích, log(1 + số cổng).",
  s_stage_max: "Giai đoạn hành vi cao nhất mà phiên đã đạt.",
  s_burst: "Số alert cao nhất trong 60 giây chia cho tốc độ alert/phút của phiên.",
  s_max_rank5: "Phân vị hoạt động 5 phút cao nhất của host trong phiên.",
};
const titles = {
  overview: ["Tổng quan", "Trạng thái agent và service AI được lấy tại thời điểm tải."],
  incidents: ["Hàng đợi AI", "Ưu tiên điều tra incident theo cấu hình G."],
  actors: ["Tác nhân", "Theo dõi nguồn, host và giai đoạn hành vi đã quan sát."],
  metrics: ["Chỉ số triage", "Thời gian xử lý và tỷ lệ dương tính giả theo thứ tự G."],
  alerts: ["Tìm alert", "Tìm cảnh báo Wazuh gốc bằng bộ lọc có cấu trúc."],
  agents: ["Agent", "Trạng thái kết nối, cảnh báo gần nhất và kết quả SCA."],
  rules: ["Luật & MITRE", "Luật tùy chỉnh của lab và số cảnh báo đã kích hoạt."],
  holdout: ["Holdout lab", "So sánh baseline A với cấu hình G trên các bước đã ghi nhận."],
};

let csrf = "";
const charts = [];
let activeRequest;
let user;
let filterMemory = {};
let routeGeneration = 0;

async function api(path, options = {}) {
  const headers = {};
  if (options.method === "POST") {
    headers["X-CSRF-Token"] = csrf;
    headers["Content-Type"] = "application/json";
  }
  const response = await fetch(path, {cache: "no-store", ...options, headers});
  if (response.status === 401 && !["/api/login", "/api/session"].includes(path)) {
    await refreshSession();
    throw new Error("Phiên đăng nhập đã hết hạn.");
  }
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(data.detail || "Không thể hoàn thành yêu cầu.");
  }
  if (options.download) return response.blob();
  return response.status === 204 ? null : response.json();
}

function error(message, target = byId("error")) {
  target.textContent = message || "";
  target.hidden = !message;
}

function busy(button, action) {
  button.disabled = true;
  return Promise.resolve().then(action).catch((failure) => {
    if (failure.name !== "AbortError" && button.isConnected) error(failure.message);
  }).finally(() => { button.disabled = false; });
}

async function refreshSession() {
  const data = await api("/api/session");
  const wasLoggedIn = Boolean(user);
  user = data.user;
  csrf = data.csrf;
  byId("login-view").hidden = Boolean(user);
  byId("console").hidden = !user;
  byId("account").textContent = user || "";
  if (user) {
    updateTabTitle();
    navigate();
  }
  else {
    activeRequest?.abort();
    document.title = "SOC Console";
    warningIncidents.clear();
    observedThrough = changeCursor = null;
    drawWarnings();
    if (wasLoggedIn) filterMemory = {};
  }
}

byId("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.submitter;
  button.disabled = true;
  error("", byId("login-error"));
  try {
    const data = Object.fromEntries(new FormData(event.currentTarget));
    await api("/api/login", {method: "POST", body: JSON.stringify(data)});
    event.target.reset();
    await refreshSession();
  } catch (failure) {
    error(failure.message, byId("login-error"));
    await refreshSession().catch(() => {});
  } finally {
    button.disabled = false;
  }
});

byId("logout").addEventListener("click", (event) => busy(event.currentTarget, async () => {
  await api("/api/logout", {method: "POST", body: "{}"});
  await refreshSession();
}));

function badge(value, labels) {
  return `<span class="tag ${Object.hasOwn(labels, value) ? esc(value) : ""}">${esc(labels[value] || value || "—")}</span>`;
}

function table(headers, rows) {
  if (!rows.length) return '<div class="table-wrap"><p class="empty">Không có kết quả.</p></div>';
  return `<div class="table-wrap"><table><thead><tr>${headers.map((h) => `<th scope="col">${esc(h)}</th>`).join("")}
    </tr></thead><tbody>${rows.map((row) => `<tr>${row.map((cell) => `<td>${cell}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}

function fields(pairs) {
  return `<dl>${pairs.map(([name, value]) => `<dt>${esc(name)}</dt><dd>${esc(value)}</dd>`).join("")}</dl>`;
}

function options(values, empty) {
  return `${empty ? `<option value="">${esc(empty)}</option>` : ""}${Object.entries(values)
    .map(([key, name]) => `<option value="${esc(key)}">${esc(name)}</option>`).join("")}`;
}

function download(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function localInput(date) {
  const rebased = new Date(date.valueOf() - date.getTimezoneOffset() * 60000);
  return rebased.toISOString().slice(0, 16);
}

function readTime(form, key) {
  return new Date(form.elements[key].value).toISOString();
}

function timeInputs() {
  return `<label>Từ (giờ máy)<input name="start" type="datetime-local" required></label>
    <label>Đến (giờ máy)<input name="end" type="datetime-local" required></label>`;
}

function setTimes(form) {
  const now = Date.now();
  form.elements.start.value = localInput(new Date(now - 86400000));
  form.elements.end.value = localInput(new Date(now + 60000));
}

function pager(container, index, next, onPage, capped = false) {
  container.innerHTML = `<div class="pager">
    <button type="button" data-step="-1" ${index === 0 ? "disabled" : ""}>Trang trước</button>
    <span class="muted">Trang ${index + 1}</span>
    <button type="button" data-step="1" ${next ? "" : "disabled"}>Trang sau</button>
    ${capped ? '<span class="notice">Đã đạt giới hạn 10.000 kết quả.</span>' : ""}
    </div>`;
  for (const button of container.querySelectorAll("button")) {
    button.onclick = () => busy(button, () => onPage(index + Number(button.dataset.step)));
  }
}

function alertTable(items) {
  const hasLinks = items.some((item) => item.discover_url);
  return table(["Thời gian", "Agent", "Luật", "Level", "IP nguồn", "MITRE", "Log gốc", ...(hasLinks ? ["Discover"] : [])], items.map((a) => [
    esc(when(a.timestamp)), esc(a.agent?.name || a.agent?.id), esc([a.rule?.id, a.rule?.description].filter(Boolean).join(" · ")),
    esc(a.rule?.level), esc(a.data?.srcip || a.data?.src_ip), esc(list(a.rule?.mitre?.id)),
    a.full_log ? `<details><summary>Xem log</summary><pre>${esc(a.full_log)}</pre></details>` : "—",
    ...(hasLinks ? [discoverLink(a.discover_url)] : []),
  ]));
}

function incidentTable(items) {
  return table(["Chọn", "Band", "Level tối đa", "Điểm phiên", "Nguồn → host", "Nhóm hành vi", "Số alert", "Thời gian", "Triage"],
    items.map((i) => [
      `<input type="checkbox" data-incident="${esc(i.campaign_id)}" data-revision="${esc(i.triage.revision)}" aria-label="Chọn ${esc(i.campaign_id)}">`,
      `<span title="${esc(`Level Wazuh ${i.severity_max} · Điểm bất thường ${number(i.session_anomaly_max)}. Mở incident để xem phân vị.`)}">${badge(i.ai?.priority_band, bands)}</span>
        ${unreadIncidents.has(i.campaign_id) ? '<span class="tag unread">MỚI</span>' : ""}`,
      esc(i.severity_max), esc(number(i.session_anomaly_max)),
      `<a href="${esc(incidentHref(i.campaign_id))}">${esc(i.src || "Chi tiết incident")}</a><br>${esc(list(i.hosts))}`,
      esc(list(i.families)), esc(number(i.members)), `${esc(when(i.first_seen))}<br><span class="muted">${esc(when(i.last_seen))}</span>`,
      `${badge(i.triage.state, states)}<br>${esc(i.triage.assignee)}`,
    ]));
}

async function resultsView(root, name, signal) {
  const isIncident = name === "incidents";
  root.innerHTML = `${isIncident ? '<div class="live-controls" data-realtime></div>' : ""}
    <form class="panel filters">${timeInputs()}
    ${isIncident ? `<label>Band<select name="band">${options(bands, "Tất cả")}</select></label>
    <label>Host<input name="host" maxlength="128"></label>
    <label>Trạng thái triage<select name="triage">${options(states, "Tất cả")}</select></label>
    <label class="check"><input type="checkbox" name="mine" value="true">Của tôi</label>` :
    `<label>Agent (ID hoặc tên)<input name="agent" maxlength="128"></label>
    <label>ID luật<input name="rule_id" inputmode="numeric" pattern="[0-9]{1,12}"></label>
    <label>Level tối thiểu<input name="level" type="number" min="0" max="16"></label>
    <label>ID MITRE<input name="mitre" placeholder="T1059.004" maxlength="9"></label>
    <label>Cụm từ trong log<input name="keyword" maxlength="200"></label>`}
    <label>IP nguồn<input name="src" maxlength="45"></label>
    <div class="actions"><button type="submit" class="primary">Áp dụng bộ lọc</button>
    <button type="button" data-export title="Xuất tối đa 10.000 dòng theo bộ lọc đã áp dụng">Xuất CSV</button></div></form>
    ${isIncident ? `<form class="panel filters" data-bulk hidden>
    <label>Trạng thái<select name="state">${options(states, "Giữ trạng thái")}</select></label>
    <label>Người phụ trách<input name="assignee" maxlength="64"></label>
    <label>Ghi chú<textarea name="note" maxlength="2000"></textarea></label>
    <div class="actions"><button type="submit" class="primary" data-bulk-submit>Lưu triage hàng loạt</button>
      <span data-selected class="muted"></span></div></form>` : '<div data-discover class="actions"></div>'}
    <div data-results></div><div data-pager></div>`;
  const form = root.querySelector("form");
  const output = root.querySelector("[data-results]");
  const controls = root.querySelector("[data-pager]");
  const exportButton = root.querySelector("[data-export]");
  const submitButton = form.querySelector('[type="submit"]');
  setTimes(form);
  for (const [key, value] of Object.entries(filterMemory[name] || {})) {
    if (key === "mine") form.elements[key].checked = value === "true";
    else form.elements[key].value = value;
  }

  let base = new URLSearchParams();
  let cursors = [null];
  let loading = false;
  let currentPage = 0;
  const selected = new Map();
  const bulk = root.querySelector("[data-bulk]");
  const markUpdated = isIncident ? realtimeControls(root, signal, () => loadPage(currentPage), () => loading || selected.size) : null;
  function readFilters(rolling = false) {
    for (const [key, value] of new FormData(form)) {
      const date = ["start", "end"].includes(key);
      if (value !== "" && !(rolling && date)) base.set(key, date ? readTime(form, key) : value.trim());
    }
    if (!rolling) filterMemory[name] = Object.fromEntries(new FormData(form));
  }

  function selectionChanged() {
    if (!bulk) return;
    bulk.hidden = !selected.size;
    bulk.querySelector("[data-selected]").textContent = `Đã chọn ${selected.size} incident`;
  }

  async function loadPage(index) {
    if (loading) return;
    loading = true;
    error("");
    submitButton.disabled = exportButton.disabled = true;
    try {
      const params = new URLSearchParams(base);
      if (cursors[index]) params.set("cursor", cursors[index]);
      const data = await api(`/api/${name}?${params}`, {signal});
      if (signal.aborted) return;
      currentPage = index;
      if (data.current_cursor) cursors[index] = data.current_cursor;
      cursors[index + 1] = data.next_cursor;
      selected.clear();
      selectionChanged();
      if (isIncident) noteUnseen(data.items);
      output.innerHTML = isIncident ? incidentTable(data.items) : alertTable(data.items);
      if (!isIncident) root.querySelector("[data-discover]").innerHTML = discoverLink(data.discover_url);
      markUpdated?.();
      pager(controls, index, data.next_cursor, loadPage, data.capped);
    } finally {
      submitButton.disabled = exportButton.disabled = false;
      loading = false;
    }
  }

  if (bulk) {
    output.onchange = (event) => {
      const input = event.target;
      if (!input.matches("[data-incident]")) return;
      if (input.checked) selected.set(input.dataset.incident, Number(input.dataset.revision));
      else selected.delete(input.dataset.incident);
      selectionChanged();
    };
    bulk.onsubmit = (event) => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const changes = Object.fromEntries([...new FormData(bulk)].filter(([, value]) => value.trim()));
        if (!Object.keys(changes).length) throw new Error("Chọn trạng thái, người phụ trách hoặc nhập ghi chú.");
        const items = [...selected].map(([campaign_id, revision]) => ({campaign_id, revision, ...changes}));
        await api("/api/incidents/bulk-triage", {method: "POST", body: JSON.stringify({items}), signal});
        bulk.reset();
        await loadPage(currentPage);
      });
    };
  }

  form.onsubmit = (event) => {
    event.preventDefault();
    busy(submitButton, async () => {
      base = new URLSearchParams();
      cursors = [null];
      output.replaceChildren();
      controls.replaceChildren();
      readFilters();
      await loadPage(0);
    });
  };
  exportButton.onclick = () => busy(exportButton, async () => {
    const blob = await api(`/api/${name}.csv?${base}`, {download: true, signal});
    download(blob, `${name}.csv`);
  });
  readFilters(isIncident && !filterMemory[name]);
  await loadPage(0);
}

function chart(canvas, labels, values, colors) {
  if (!window.Chart) return;
  charts.push(new Chart(canvas, {
    type: "bar",
    data: {labels, datasets: [{data: values, backgroundColor: colors, borderRadius: 5}]},
    options: {responsive: true, maintainAspectRatio: false, animation: false, plugins: {legend: {display: false}},
      scales: {x: {ticks: {color: "#b9c9dc"}, grid: {display: false}},
        y: {beginAtZero: true, ticks: {precision: 0, color: "#b9c9dc"}, grid: {color: "#26374c"}}}},
  }));
}

function clearCharts() {
  charts.splice(0).forEach((instance) => instance.destroy());
}

function renderOverview(output, d, pipeline) {
  const h = d.health;
  const metrics = [["Alert Wazuh", number(d.alerts_total)], ["Incident AI G", number(d.incidents_total)],
    ["Mức giảm alert → incident", d.reduction == null ? "—" : `${number(d.reduction * 100)}%`],
    ["Agent hoạt động", number(d.agents.active)], ["Agent mất kết nối", number(d.agents.disconnected)]];
  output.innerHTML = `<p class="notice">Khoảng đã áp dụng <strong>${esc(d.window.map(when).join(" – "))}</strong></p>
    <div class="metrics">${metrics.map(([label, value]) => `<article class="panel">
    <h2>${esc(label)}</h2><p class="metric">${esc(value)}</p></article>`).join("")}</div>
    <div class="charts"><article class="panel"><h2>Alert theo level</h2>
    <div class="chart"><canvas data-levels role="img" aria-label="Số alert theo level"></canvas></div></article>
    <article class="panel"><h2>Incident theo band</h2>
    <div class="chart"><canvas data-bands role="img" aria-label="Số incident theo band"></canvas></div></article></div>
    <article class="panel health ${esc(Object.hasOwn(healthLabels, h.status) ? h.status : "unavailable")}">
      <h2>Service AI · ${esc(healthLabels[h.status])}</h2>${fields([
      ["Health cập nhật cách đây (giây)", number(h.age_s)],
      ["Độ trễ sự kiện (giây)", number(h.event_lag_s)], ["Đang chờ gửi", number(h.pending)],
      ["p95 đọc → gửi (ms)", number(h.p95_ms)],
      ["Bản ghi lỗi bulk", number(h.bulk_errors)], ["Bản ghi dead letter", number(h.dead_letter)],
    ])}</article><div data-pipeline></div>`;
  const levelNames = Object.keys(d.levels);
  chart(output.querySelector("[data-levels]"), levelNames, levelNames.map((k) => d.levels[k]), "#68ddc0");
  const bandNames = Object.keys(bands);
  chart(output.querySelector("[data-bands]"), bandNames.map((k) => bands[k]),
    bandNames.map((k) => d.incidents_total == null ? null : (d.bands[k] || 0)), ["#f28798", "#efa86b", "#e1c975", "#68ddc0"]);
  if (pipeline) renderPipeline(output.querySelector("[data-pipeline]"), pipeline);
  error(d.errors.join("\n"));
}

async function overview(root, signal) {
  root.innerHTML = `<div class="live-controls" data-realtime></div><form class="panel overview-picker">
    <label>Khoảng thời gian<select name="period">
      <option value="1h">1 giờ gần nhất</option>
      <option value="24h" selected>24 giờ gần nhất</option>
      <option value="7d">7 ngày gần nhất</option>
      <option value="custom">Tùy chọn</option>
    </select></label>
    <fieldset data-custom aria-label="Khoảng tùy chọn" hidden disabled>${timeInputs()}</fieldset>
    <button class="primary" type="submit">Áp dụng</button>
    </form><div data-overview></div>`;
  const form = root.querySelector("form");
  const period = form.elements.period;
  const custom = form.querySelector("[data-custom]");
  const apply = form.querySelector("button");
  const output = root.querySelector("[data-overview]");
  let appliedSelection;
  const markUpdated = realtimeControls(root, signal, () => load(true), () => period.disabled || !appliedSelection);
  setTimes(form);
  for (const [key, value] of Object.entries(filterMemory.overview || {})) form.elements[key].value = value;

  function showCustom() {
    custom.hidden = custom.disabled = period.value !== "custom";
  }

  async function load(automatic = false) {
    error("");
    const selection = automatic ? appliedSelection : Object.fromEntries(new FormData(form));
    const query = new URLSearchParams({period: selection.period});
    if (selection.period === "custom") {
      const start = new Date(selection.start);
      const end = new Date(selection.end);
      const duration = end - start;
      if (!(duration > 0 && duration <= 30 * 86400000)) {
        throw new Error("Chọn thời điểm bắt đầu trước thời điểm kết thúc và khoảng tối đa 30 ngày.");
      }
      query.set("start", start.toISOString());
      query.set("end", end.toISOString());
    }
    period.disabled = custom.disabled = true;
    clearCharts();
    output.innerHTML = '<p class="loading">Đang tải tổng quan…</p>';
    try {
      const [data, pipeline] = await Promise.all([
        api(`/api/overview?${query}`, {signal}),
        api("/api/health/pipeline", {signal}).catch(() => null),
      ]);
      if (!root.isConnected) return;
      filterMemory.overview = appliedSelection = selection;
      renderOverview(output, data, pipeline);
      markUpdated();
    } finally {
      output.querySelector(".loading")?.remove();
      period.disabled = false;
      showCustom();
    }
  }

  period.onchange = showCustom;
  showCustom();
  form.onsubmit = (event) => {
    event.preventDefault();
    if (!apply.disabled && !period.disabled) busy(apply, load);
  };
  await busy(apply, load);
}

function eventHTML({ai_alert: a, original: o}) {
  const values = a.ai?.session_features || {};
  const mitre = o?.rule?.mitre;
  return `<article class="event panel">
    <h3>${esc(when(a["@timestamp"]))} · ${esc(o?.rule?.description || a.alert_id)}</h3>
    ${fields([["ID alert", a.alert_id], ["Agent", o?.agent?.name || o?.agent?.id], ["Level", o?.rule?.level ?? a.severity],
    ["Điểm phiên", number(a.session_anomaly)], ["MITRE", [list(mitre?.id), list(mitre?.technique)].filter((v) => v !== "—").join(" · ") || "—"]])}
    <details><summary>Đặc trưng phiên và log</summary>
    ${Object.keys(values).length ? fields(Object.entries(features).map(([key, note]) =>
      [key, `${number(values[key])} · ${note}`])) : '<p class="notice">Alert chưa có đặc trưng phiên.</p>'}
    ${o?.full_log ? `<pre>${esc(o.full_log)}</pre>` : (o ? "" : '<p class="notice">Không tìm thấy alert gốc trong Indexer.</p>')}
    </details></article>`;
}

async function incidentDetail(root, id, signal) {
  const route = `/api/incidents/${encodeURIComponent(id)}`;
  const {incident: i, history, discover_url} = await api(route, {signal});
  markSeen(id);
  const available = {
    new: {in_progress: states.in_progress, new: states.new},
    in_progress: {in_progress: states.in_progress, resolved: states.resolved, false_positive: states.false_positive},
    resolved: {resolved: states.resolved},
    false_positive: {false_positive: states.false_positive},
  };
  root.innerHTML = `<div class="actions"><a href="#incidents">← Hàng đợi AI</a>${discoverLink(discover_url)}</div>
    <div class="details"><article class="panel"><h2>Thông tin incident</h2>${fields([
      ["ID incident", i.campaign_id], ["Band", bands[i.ai?.priority_band]], ["Level tối đa", i.severity_max],
      ["Điểm phiên tối đa", number(i.session_anomaly_max)], ["IP nguồn", i.src], ["Host", list(i.hosts)],
      ["Nhóm hành vi", list(i.families)], ["Luật", list(i.rule_ids)], ["Alert thành viên", number(i.members)],
      ["Mở lúc", when(i.first_seen)], ["Cập nhật lúc", when(i.last_seen)],
    ])}</article>
    <article class="panel"><h2>Triage · ${badge(i.triage.state, states)}</h2><form class="filters">
      <label>Chuyển trạng thái<select name="state">${options(available[i.triage.state])}</select></label>
      <label>Người phụ trách<input name="assignee" maxlength="64" value="${esc(i.triage.assignee || user.slice(0, 64))}"></label>
      <label>Ghi chú<textarea name="note" maxlength="2000">${esc(i.triage.note)}</textarea></label>
      <div class="actions"><button class="primary" type="submit">Lưu triage</button></div></form>
      ${fields([["Mở", when(i.triage.created)], ["Tiếp nhận", when(i.triage.acknowledged)],
        ["Kết luận", when(i.triage.resolved)]])}</article></div>
    <div data-explanation></div>
    <h2>Lịch sử triage</h2>${table(["Thời gian", "Người cập nhật", "Người phụ trách", "Trạng thái", "Ghi chú"], history.map((r) =>
      [esc(when(r.updated_at)), esc(r.actor), esc(r.assignee), badge(r.state, states), esc(r.note)]))}
    <h2>Timeline alert thành viên</h2><div class="timeline" data-timeline></div><div data-pager></div>`;

  root.querySelector("form").onsubmit = (event) => {
    event.preventDefault();
    const body = {...Object.fromEntries(new FormData(event.currentTarget)), revision: i.triage.revision};
    busy(event.submitter, async () => {
      error("");
      await api(`${route}/triage`, {method: "POST", body: JSON.stringify(body), signal});
      await incidentDetail(root, id, signal);
    });
  };
  const cursors = [null];
  async function load(index) {
    const query = new URLSearchParams({limit: 20});
    if (cursors[index]) query.set("cursor", cursors[index]);
    const data = await api(`${route}/timeline?${query}`, {signal});
    cursors[index + 1] = data.next_cursor;
    root.querySelector("[data-timeline]").innerHTML = data.items.map(eventHTML).join("") ||
      '<p class="notice">Chưa có alert thành viên trong Indexer.</p>';
    pager(root.querySelector("[data-pager]"), index, data.next_cursor, load, data.capped);
  }
  const explanation = root.querySelector("[data-explanation]");
  await Promise.all([load(0), api(`${route}/explain`, {signal}).then((data) => {
    if (explanation.isConnected) explanation.innerHTML = explanationPanel(data);
  }).catch((failure) => {
    if (explanation.isConnected && !signal.aborted) {
      explanation.innerHTML = `<article class="panel"><h2>Vì sao AI ưu tiên</h2><p>${esc(failure.message)}</p></article>`;
    }
  })]);
}

async function agents(root, signal) {
  root.innerHTML = '<div data-results></div><div data-pager></div>';
  async function load(index) {
    const data = await api(`/api/agents?limit=25&offset=${index * 25}`, {signal});
    root.querySelector("[data-results]").innerHTML = table(
      ["ID", "Tên agent", "IP", "Trạng thái", "Phiên bản", "Keepalive gần nhất"], data.items.map((a) => [
        esc(a.id), `<a href="#agents/${encodeURIComponent(a.id)}">${esc(a.name)}</a>`, esc(a.ip),
        badge(a.status, agentStates), esc(a.version), esc(when(a.lastKeepAlive)),
      ]));
    pager(root.querySelector("[data-pager]"), index, (index + 1) * 25 < data.total, load);
  }
  await load(0);
}

async function agentDetail(root, id, signal) {
  const {agent: a, sca, alerts, errors} = await api(`/api/agents/${encodeURIComponent(id)}`, {signal});
  root.innerHTML = `<p><a href="#agents">← Danh sách agent</a></p>
    <article class="panel"><h2>${esc(a.name)}</h2>${fields([["ID", a.id], ["IP", a.ip], ["Trạng thái", agentStates[a.status] || a.status],
      ["Phiên bản", a.version], ["Keepalive gần nhất", when(a.lastKeepAlive)]])}</article>
    <h2>Tóm tắt SCA</h2>${sca ? table(["Policy", "Đạt", "Không đạt", "Không hợp lệ", "Tổng", "Điểm", "Lần quét cuối"],
      sca.map((s) => [esc(s.name || s.policy_id), esc(s.pass), esc(s.fail), esc(s.invalid), esc(s.total_checks), esc(s.score), esc(s.end_scan)])) : "—"}
    <h2>Alert gần nhất</h2>${alerts ? alertTable(alerts) : "—"}`;
  if (root.isConnected) error(errors.join("\n"));
}

async function rules(root, signal) {
  const {items} = await api("/api/rules", {signal});
  root.innerHTML = table(["ID luật", "Level", "Mô tả", "MITRE", "24 giờ", "7 ngày"], items.map((r) =>
    [esc(r.id), esc(r.level), esc(r.description), esc(list(r.mitre)), esc(number(r.hits_24h)), esc(number(r.hits_7d))]));
}

function holdout(root, signal) {
  root.innerHTML = `<form class="panel">
    <div class="filters">${timeInputs()}<label>ID agent<input name="agent_id" value="001" required pattern="[0-9]{3,8}"></label></div>
    <p class="notice">Nhập các bước có ground truth đã ghi nhận. Các bước phải nằm trong cửa sổ đánh giá và không chồng lấn.</p>
    <div data-phases></div>
    <div class="actions"><button data-add type="button">Thêm bước</button><button class="primary" type="submit">Tính chỉ số</button></div>
    </form><div data-score></div>`;
  const form = root.querySelector("form");
  const phases = root.querySelector("[data-phases]");
  const add = root.querySelector("[data-add]");
  setTimes(form);
  function addPhase() {
    const div = document.createElement("div");
    div.className = "phase filters";
    div.innerHTML = `<label>Tên bước<input name="name" required maxlength="128"></label>${timeInputs()}
      <div class="actions"><button type="button">Xóa bước</button></div>`;
    div.querySelector("button").onclick = () => {
      if (phases.children.length > 1) div.remove();
      add.disabled = phases.children.length >= 50;
    };
    phases.append(div);
    add.disabled = phases.children.length >= 50;
  }
  add.onclick = addPhase;
  addPhase();
  form.onsubmit = (event) => {
    event.preventDefault();
    const output = root.querySelector("[data-score]");
    busy(event.submitter, async () => {
      error("");
      output.textContent = "Đang tính chỉ số…";
      const payload = {start: new Date(form.elements.start[0].value).toISOString(),
        end: new Date(form.elements.end[0].value).toISOString(), agent_id: form.elements.agent_id.value,
        phases: [...phases.children].map((div) => ({
          name: div.querySelector('[name="name"]').value,
          start: new Date(div.querySelector('[name="start"]').value).toISOString(),
          end: new Date(div.querySelector('[name="end"]').value).toISOString(),
        }))};
      try {
        const result = await api("/api/holdout", {method: "POST", body: JSON.stringify(payload), signal});
        output.innerHTML = `<article class="panel"><h2>Kết quả đánh giá</h2>${fields([
          ["Alert G đã đối chiếu", result.summary.alerts], ["Incident", result.summary.incidents],
          ["Coverage", result.summary.coverage],
        ])}</article>${table(["Cấu hình", "Recall@10", "Recall@20", "Recall@50", "Workload@80%"],
          result.items.map((r) => [esc(r.configuration), ...r.recall.map(esc), esc(r.workload)]))}
          <button type="button">Xuất Markdown</button>`;
        output.querySelector("button").onclick = () =>
          download(new Blob([result.markdown], {type: "text/markdown;charset=utf-8"}), "lab-holdout.md");
      } catch (failure) {
        output.replaceChildren();
        throw failure;
      }
    });
  };
}

async function navigate() {
  if (!user) return;
  const generation = ++routeGeneration;
  activeRequest?.abort();
  activeRequest = new AbortController();
  const {signal} = activeRequest;
  clearCharts();
  error("");
  try {
    const [name, id] = (location.hash.slice(1) || "incidents").split("/").map(decodeURIComponent);
    const page = Object.hasOwn(titles, name) ? name : "incidents";
    const detailPages = {incidents: ["Chi tiết incident", incidentDetail], agents: ["Chi tiết agent", agentDetail],
      actors: ["Chi tiết tác nhân", actorDetail]};
    const detail = id && detailPages[page];
    byId("title").textContent = detail ? detail[0] : titles[page][0];
    byId("subtitle").textContent = detail ? id : titles[page][1];
    for (const link of document.querySelectorAll("nav a")) {
      if (link.hash === `#${page}`) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }

    const root = document.createElement("div");
    root.innerHTML = '<p class="loading">Đang tải…</p>';
    byId("content").replaceChildren(root);
    if (detail) {
      await detail[1](root, id, signal);
    } else if (["incidents", "alerts"].includes(page)) {
      await resultsView(root, page, signal);
    } else {
      await {overview, agents, rules, holdout, actors, metrics: metricsView}[page](root, signal);
    }
  } catch (failure) {
    if (generation === routeGeneration && failure.name !== "AbortError") {
      byId("content").querySelector(".loading")?.remove();
      error(failure.message);
    }
  }
}

window.addEventListener("hashchange", navigate);
refreshSession().catch((failure) => {
  byId("login-view").hidden = false;
  error(failure.message, byId("login-error"));
});
