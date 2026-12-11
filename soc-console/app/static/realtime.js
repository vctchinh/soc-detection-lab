"use strict";

function stored(key, fallback) {
  try {
    return JSON.parse(localStorage.getItem(key)) ?? fallback;
  } catch {
    return fallback;
  }
}

function remember(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* Local storage can be disabled. */ }
}

function rememberedIds(key) {
  const values = stored(key, []);
  return new Set(Array.isArray(values) ? values.filter((id) => typeof id === "string").slice(-2000) : []);
}

const seenIncidents = rememberedIds("soc.seen");
const unreadIncidents = rememberedIds("soc.unread");
const alertedIncidents = rememberedIds("soc.alerted");
const warningIncidents = new Map();
let observedThrough = null;
let changeCursor = null;

function saveIds(key, ids) {
  while (ids.size > 2000) ids.delete(ids.values().next().value);
  remember(key, [...ids]);
}

function updateTabTitle() {
  document.title = unreadIncidents.size ? `(${unreadIncidents.size}) SOC Console` : "SOC Console";
}

function noteUnseen(items) {
  for (const item of items) {
    if (!seenIncidents.has(item.campaign_id)) unreadIncidents.add(item.campaign_id);
  }
  saveIds("soc.unread", unreadIncidents);
  updateTabTitle();
}

function markSeen(id) {
  seenIncidents.add(id);
  unreadIncidents.delete(id);
  warningIncidents.delete(id);
  saveIds("soc.seen", seenIncidents);
  saveIds("soc.unread", unreadIncidents);
  updateTabTitle();
  drawWarnings();
}

function incidentHref(id) {
  return `#incidents/${encodeURIComponent(id)}`;
}

function drawWarnings() {
  const banner = byId("alerts-banner");
  banner.hidden = !warningIncidents.size;
  banner.replaceChildren();
  for (const incident of [...warningIncidents.values()].reverse()) {
    const line = document.createElement("div");
    line.className = "warning-line";
    line.innerHTML = `<a href="${esc(incidentHref(incident.campaign_id))}">Incident ${esc(bands[incident.ai?.priority_band])} · ${esc(incident.src || incident.campaign_id)}</a>
      <button type="button" aria-label="Đóng cảnh báo">Đóng</button>`;
    line.querySelector("button").onclick = () => {
      warningIncidents.delete(incident.campaign_id);
      drawWarnings();
    };
    banner.append(line);
  }
}

function notifyIncident(item) {
  if (alertedIncidents.has(item.campaign_id)) return;
  alertedIncidents.add(item.campaign_id);
  saveIds("soc.alerted", alertedIncidents);
  warningIncidents.set(item.campaign_id, item);
  if (warningIncidents.size > 5) warningIncidents.delete(warningIncidents.keys().next().value);
  drawWarnings();
  if (stored("soc.notify", false) && "Notification" in window && Notification.permission === "granted") {
    try {
      const notice = new Notification("SOC Console", {
        body: `Incident ${bands[item.ai.priority_band]} mới · ${item.src || item.campaign_id}`,
        tag: item.campaign_id,
      });
      notice.onclick = () => {
        window.focus();
        location.hash = incidentHref(item.campaign_id);
        notice.close();
      };
    } catch { /* The in-page banner remains available. */ }
  }
}

async function checkChanges(signal) {
  observedThrough ||= new Date(Date.now() - 2000).toISOString();
  const query = new URLSearchParams({since: observedThrough});
  if (changeCursor) query.set("cursor", changeCursor);
  const data = await api(`/api/incidents/changes?${query}`, {signal});
  noteUnseen(data.items);
  for (const item of data.items) {
    if (["critical", "high"].includes(item.ai?.priority_band) &&
        Date.parse(item.first_seen) >= Date.parse(observedThrough)) notifyIncident(item);
  }
  changeCursor = data.next_cursor;
  if (!changeCursor) {
    observedThrough = new Date(Date.parse(data.through) - 2000).toISOString();
  }
}

function realtimeControls(root, signal, reload, editing = () => false) {
  const node = root.querySelector("[data-realtime]");
  node.innerHTML = `<label class="check"><input type="checkbox">Tự làm mới mỗi 30 giây</label>
    <button type="button">Bật thông báo</button><span class="muted" data-updated></span>`;
  const toggle = node.querySelector("input");
  const notify = node.querySelector("button");
  const updated = node.querySelector("[data-updated]");
  toggle.checked = stored("soc.realtime", true);
  toggle.onchange = () => remember("soc.realtime", toggle.checked);
  notify.disabled = !("Notification" in window);
  function notifyLabel() {
    const enabled = "Notification" in window && Notification.permission === "granted" && stored("soc.notify", false);
    notify.textContent = enabled ? "Tắt thông báo" : "Bật thông báo";
    notify.setAttribute("aria-pressed", String(enabled));
  }
  notifyLabel();
  notify.onclick = () => busy(notify, async () => {
    if (stored("soc.notify", false) && Notification.permission === "granted") {
      remember("soc.notify", false);
    } else {
      const permission = await Notification.requestPermission();
      remember("soc.notify", permission === "granted");
      if (permission !== "granted") error("Trình duyệt chưa cấp quyền thông báo.");
    }
    notifyLabel();
  });

  function markUpdated() {
    updated.textContent = `Cập nhật lúc ${new Date().toLocaleTimeString("vi-VN")}`;
  }

  let ticking = false;
  const paused = () => document.hidden || !root.isConnected || signal.aborted || editing() ||
    Boolean(document.activeElement?.matches("form input, form select, form textarea") ||
      root.querySelector("details[open]"));
  let hidden = document.hidden;
  const visibility = () => { hidden = document.hidden; };
  document.addEventListener("visibilitychange", visibility);
  const timer = setInterval(async () => {
    if (!toggle.checked || hidden || ticking || paused()) return;
    ticking = true;
    try {
      try {
        await checkChanges(signal);
      } catch (failure) {
        if (failure.name === "AbortError") throw failure;
        changeCursor = null;
        if (failure.message.includes("30 ngày")) observedThrough = null;
      }
      if (paused()) return;
      const x = window.scrollX;
      const y = window.scrollY;
      await reload();
      if (!signal.aborted) window.scrollTo(x, y);
    } catch (failure) {
      if (!signal.aborted && failure.name !== "AbortError") error(failure.message);
    } finally {
      ticking = false;
    }
  }, 30000);
  signal.addEventListener("abort", () => {
    clearInterval(timer);
    document.removeEventListener("visibilitychange", visibility);
  }, {once: true});
  observedThrough ||= new Date(Date.now() - 2000).toISOString();
  return markUpdated;
}
