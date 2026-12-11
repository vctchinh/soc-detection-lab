"use strict";

function discoverLink(url) {
  if (typeof url !== "string" || !url.startsWith("https://")) return "";
  return `<a class="button" href="${esc(url)}" target="_blank" rel="noopener noreferrer">Mở trong Wazuh Discover</a>`;
}

function trend(canvas, labels, datasets) {
  if (!window.Chart) return;
  charts.push(new Chart(canvas, {
    type: "line",
    data: {labels, datasets: datasets.map(([label, data, color]) =>
      ({label, data, borderColor: color, pointRadius: 0, borderWidth: 2}))},
    options: {responsive: true, maintainAspectRatio: false, animation: false,
      plugins: {legend: {labels: {color: "#b9c9dc"}}},
      scales: {x: {ticks: {color: "#b9c9dc", maxTicksLimit: 8}, grid: {display: false}},
        y: {beginAtZero: true, ticks: {color: "#b9c9dc"}, grid: {color: "#26374c"}}}},
  }));
}

function renderPipeline(container, data) {
  if (!data) return;
  const epochs = [...new Set([...data.alerts, ...data.ai].map(([epoch]) => epoch))].sort((a, b) => a - b);
  const alerts = new Map(data.alerts);
  const ai = new Map(data.ai);
  const slots = data.samples || [];
  const timeLabel = (epoch) => new Date(epoch).toLocaleTimeString("vi-VN", {hour: "2-digit", minute: "2-digit"});
  container.innerHTML = `<article class="panel"><h2>Sức khỏe pipeline · 24 giờ</h2>
    ${fields([["Alert Wazuh/phút", number(data.avg_alerts)], ["Doc AI G/phút theo giờ chấm điểm", number(data.avg_ai)]])}
    <p class="notice">${esc(data.e2e.note)}</p>
    ${data.errors.length ? `<p class="error">${esc(data.errors.join(" · "))}</p>` : ""}
    <div class="charts">
      <div class="chart"><canvas data-rate aria-label="Tốc độ alert và doc AI mỗi phút"></canvas></div>
      <div class="chart"><canvas data-delay aria-label="Độ trễ theo thời gian"></canvas></div>
      <div class="chart"><canvas data-outbox aria-label="Backlog và lỗi bulk theo thời gian"></canvas></div>
    </div></article>`;
  trend(container.querySelector("[data-rate]"), epochs.map(timeLabel), [
    ["Alert/phút", epochs.map((t) => alerts.get(t)), "#68ddc0"], ["Doc AI/phút", epochs.map((t) => ai.get(t)), "#efa86b"],
  ]);
  trend(container.querySelector("[data-delay]"), slots.map((s) => timeLabel(s.epoch * 1000)), [
    ["Lag (giây)", slots.map((s) => s.lag), "#efa86b"],
    ["p95 đọc → gửi (giây)", slots.map((s) => s.p95_ms == null ? null : s.p95_ms / 1000), "#85acef"],
  ]);
  trend(container.querySelector("[data-outbox]"), slots.map((s) => timeLabel(s.epoch * 1000)), [
    ["Backlog", slots.map((s) => s.backlog), "#68ddc0"], ["Lỗi bulk", slots.map((s) => s.bulk_errors), "#f28798"],
  ]);
}

function explanationPanel(data) {
  return `<article class="panel">
    <h2>Vì sao AI ưu tiên</h2><p class="notice">${esc(data.note)}</p>
    ${data.low_sample ? '<p class="notice">Chưa đủ dữ liệu nền (cần ít nhất 500 alert mỗi đặc trưng).</p>' : ""}
    ${data.sentences.length ? `<ul>${data.sentences.map((sentence) => `<li>${esc(sentence)}</li>`).join("")}</ul>` : ""}
    <div class="feature-ranks">${data.items.map((item) => `<div>
      <span>${esc(item.label)} · ${esc(number(item.value))}</span>
      ${item.percentile == null ? '<span class="muted">Chưa đủ dữ liệu nền</span>' :
        `<progress value="${esc(item.percentile)}" max="100" aria-label="${esc(item.label)}"></progress>
        <span>${esc(number(item.percentile))}%</span>`}
    </div>`).join("")}</div>
    ${data.unavailable.length ? `<p class="notice">Chưa có trong alert AI: ${esc(data.unavailable.join(", "))}.</p>` : ""}
    </article>`;
}

let actorWindow;

function windowPicker(root, extra = "") {
  root.innerHTML = `<form class="panel filters">${timeInputs()}${extra}
    <div class="actions"><button type="submit" class="primary">Áp dụng bộ lọc</button></div></form>
    <div data-insights></div>`;
  const form = root.querySelector("form");
  setTimes(form);
  return form;
}

function windowQuery(form) {
  return new URLSearchParams({start: readTime(form, "start"), end: readTime(form, "end")});
}

async function actors(root, signal) {
  const form = windowPicker(root);
  const output = root.querySelector("[data-insights]");
  const submit = form.querySelector("button");
  const load = async () => {
    error("");
    const query = windowQuery(form);
    query.set("limit", 50);
    const data = await api(`/api/actors?${query}`, {signal});
    actorWindow = data.window;
    output.innerHTML = table(["Tác nhân", "Level", "Điểm phiên", "Incident", "Alert", "Host", "Giai đoạn", "Lần cuối"],
      data.items.map((item) => [
        `<a href="#actors/${esc(encodeURIComponent(item.key))}">${esc(item.name)}</a>`,
        esc(item.level), esc(number(item.anomaly)), esc(item.incidents), esc(item.alerts),
        esc(list(item.hosts)), esc(list(item.stages)), esc(when(item.last_seen)),
      ])) + (data.capped ? '<p class="notice">Đã đạt giới hạn 10.000 incident. Hãy thu hẹp cửa sổ.</p>' : "");
  };
  form.onsubmit = (event) => { event.preventDefault(); busy(submit, load); };
  await busy(submit, load);
}

async function actorDetail(root, key, signal, index = 0, cursors = [null]) {
  const query = actorWindow ? new URLSearchParams({start: actorWindow[0], end: actorWindow[1]}) : new URLSearchParams();
  if (cursors[index]) query.set("cursor", cursors[index]);
  const d = await api(`/api/actors/${encodeURIComponent(key)}?${query}`, {signal});
  if (signal.aborted) return;
  cursors[index + 1] = d.next_cursor;
  const a = d.actor;
  const maximum = Math.max(1, ...d.mitre.map((item) => item.count));
  root.innerHTML = `<div class="actions"><a href="#actors">← Tác nhân</a>${discoverLink(d.discover_url)}</div>
    <article class="panel"><h2>${esc(a.name)}</h2>${fields([["Host", list(a.hosts)], ["Nhóm hành vi", list(a.families)],
      ["Incident trên trang", a.incidents], ["Số alert theo incident trên trang", a.alerts],
      ["Mở lúc", when(a.first_seen)], ["Lần cuối", when(a.last_seen)]])}</article>
    <article class="panel"><h2>Giai đoạn hành vi</h2><ol class="stages">${d.stages.map((item) =>
      `<li class="${item.first_seen ? "reached" : ""}">${esc(item.stage)}<small>${esc(when(item.first_seen))}</small></li>`).join("")}</ol>
      <p class="notice">Mốc đầu tiên trên trang dựa trên alert có bằng chứng hoặc thời điểm mở incident liên quan.</p></article>
    <article class="panel"><h2>MITRE technique theo số alert</h2><div class="mitre-grid">${d.mitre.map((item) =>
      `<span class="heat heat-${esc(Math.ceil(item.count / maximum * 4))}">${esc(item.id)} · ${esc(item.count)}</span>`).join("") ||
      '<p class="notice">Chưa có technique trong mẫu alert.</p>'}</div></article>
    ${d.alerts_capped ? '<p class="notice">Đã đạt giới hạn mẫu 200 alert trên trang.</p>' : ""}
    <h2>Timeline incident</h2><div class="timeline">${d.incidents.map((i) => `<article class="event panel">
      <a href="${esc(incidentHref(i.campaign_id))}">${esc(i.campaign_id)}</a>
      <p>${esc(when(i.first_seen))} · ${badge(i.ai?.priority_band, bands)} · ${esc(i.members)} alert</p></article>`).join("")}</div>
    <div data-pager></div>
    <h2>Alert của tác nhân</h2>${alertTable(d.alerts.filter((entry) => entry.original.id).map((entry) => entry.original))}`;
  pager(root.querySelector("[data-pager]"), index, d.next_cursor,
    (next) => actorDetail(root, key, signal, next, cursors), d.capped);
}

async function metricsView(root, signal) {
  const form = windowPicker(root, `<label>Band<select name="band">${options(bands, "Tất cả")}</select></label>`);
  const output = root.querySelector("[data-insights]");
  const submit = form.querySelector("button");
  const load = async () => {
    error("");
    const query = windowQuery(form);
    if (form.elements.band.value) query.set("band", form.elements.band.value);
    const data = await api(`/api/triage/metrics?${query}`, {signal});
    output.innerHTML = `<article class="panel"><h2>Số incident theo trạng thái</h2>${fields(Object.entries(data.states)
      .map(([key, value]) => [states[key], number(value)]))}</article>
      <h2>Thời gian xử lý</h2>
      ${table(["Chỉ số", "Số mẫu", "Trung vị (giây)", "p90 (giây)"], [
        ["MTTA · Mở → Đang xử lý", data.mtta], ["MTTR · Đang xử lý → Kết luận", data.mttr],
      ].map(([label, item]) => [esc(label), esc(item.n), esc(number(item.median_s)), esc(number(item.p90_s))]))}
      <h2>Tỷ lệ dương tính giả trong top K</h2>
      ${table(["K", "Dương tính giả", "Incident trong top", "Tỷ lệ"],
        data.fp_at_k.map((item) => [esc(item.k), esc(item.false_positive), esc(item.seen),
          esc(item.rate == null ? "—" : `${number(item.rate * 100)}%`)]))}
      ${data.capped ? '<p class="notice">Đã đạt giới hạn 10.000 incident.</p>' : ""}
      <div class="actions"><button type="button" data-format="csv">Xuất CSV</button>
      <button type="button" data-format="md">Xuất Markdown</button></div>`;
    for (const button of output.querySelectorAll("[data-format]")) {
      button.onclick = () => busy(button, async () => {
        const format = button.dataset.format;
        const blob = await api(`/api/triage/metrics/${format}?${query}`, {download: true, signal});
        download(blob, `triage-metrics.${format}`);
      });
    }
  };
  form.onsubmit = (event) => { event.preventDefault(); busy(submit, load); };
  await busy(submit, load);
}
