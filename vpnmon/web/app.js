"use strict";

// ---------------------------------------------------------------- helpers
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtNum = (n) => Number(n || 0).toLocaleString("ru-RU");
const pad = (n) => String(n).padStart(2, "0");
const fmtTs = (ts, withDate = true) => {
  const d = new Date(ts * 1000);
  const t = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return withDate ? `${pad(d.getDate())}.${pad(d.getMonth() + 1)} ${t}` : t;
};
const fmtDate = (ts) => { const d = new Date(ts * 1000); return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}`; };
const fmtDur = (sec) => {
  sec = Math.max(0, Math.round(sec));
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  if (d) return `${d}д ${h}ч`;
  if (h) return `${h}ч ${pad(m)}м`;
  return `${m}м`;
};
const fmtCount = (n) => {
  n = Number(n || 0);
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e4) return `${Math.round(n / 1e3)}k`;
  return fmtNum(n);
};
const ago = (ts) => {
  const s = Math.round(Date.now() / 1000 - ts);
  if (s < 5) return "только что";
  if (s < 60) return `${s} с назад`;
  if (s < 3600) return `${Math.floor(s / 60)} мин назад`;
  return fmtTs(ts);
};
// Cisco ages: "03:21:20", "1d02h", "2w3d"
const parseAge = (txt) => {
  const v = String(txt || "").toLowerCase();
  let m = v.match(/^(\d+):(\d{1,2}):(\d{1,2})$/);
  if (m) return +m[1] * 3600 + +m[2] * 60 + +m[3];
  const units = { y: 31536000, w: 604800, d: 86400, h: 3600, m: 60, s: 1 };
  const parts = [...v.matchAll(/(\d+)([ywdhms])/g)];
  return parts.length ? parts.reduce((a, p) => a + +p[1] * units[p[2]], 0) : null;
};
const versionKey = (v) => String(v || "").split(".").map((x) => x.padStart(6, "0")).join(".");
const EVENT_LABELS = { CONNECTED: "Вход", DISCONNECTED: "Выход", ALERT: "Тревога", ERROR: "Ошибка", ADMIN: "Действие", AUTH: "Доступ", INFO: "Инфо", SNAPSHOT: "Снимок", GAP: "Простой", CONFIG: "Конфигурация" };
const SEVERITY_LABELS = ["emerg", "alert", "crit", "error", "warning", "notice", "info", "debug"];
const isAdmin = () => S.role === "admin";
const STATUS_TEXT = { ok: "работает", error: "нет связи", not_configured: "не настроено", starting: "запуск…", disabled: "отключено" };

async function api(method, path, body) {
  const opts = { method, headers: { "X-Requested-With": "vpnmon" }, credentials: "same-origin" };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const data = res.headers.get("content-type")?.includes("json") ? await res.json() : null;
  if (res.status === 401 && !path.startsWith("/api/auth/")) {
    // Only an expired session in an open panel sends the user back to the login form.
    if (!$("#shell").classList.contains("hidden")) showAuth();
    throw new Error("Требуется вход");
  }
  if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`);
  return data;
}

let toastTimer;
function toast(msg, bad = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast" + (bad ? " bad" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), bad ? 6000 : 3000);
}

function modal({ title, html = "", actions = [], wide = false }) {
  return new Promise((resolve) => {
    $("#m-title").textContent = title;
    $("#m-body").innerHTML = html;
    $(".modal-card").classList.toggle("wide", wide);
    const bar = $("#m-actions");
    bar.innerHTML = "";
    const close = (v) => { $("#modal").classList.add("hidden"); resolve(v); };
    for (const a of [...actions, { label: actions.length ? "Отмена" : "Закрыть", value: null }]) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "btn " + (a.cls || "");
      b.textContent = a.label;
      b.onclick = async () => {
        if (a.onClick) {
          // Keep the dialog open when validation fails.
          b.disabled = true;
          try { if ((await a.onClick()) === false) return; } finally { b.disabled = false; }
        }
        close(a.value === undefined ? true : a.value);
      };
      bar.appendChild(b);
    }
    $("#modal").onclick = (e) => { if (e.target.id === "modal") close(null); };
    $("#modal").classList.remove("hidden");
    ($("#m-body input:not([type=checkbox])") || bar.querySelector(".primary, .solid") || bar.lastChild).focus();
  });
}

async function copyText(text, label) {
  try { await navigator.clipboard.writeText(text); toast(label); }
  catch { modal({ title: "Скопируйте текст", html: `<textarea readonly class="mono">${esc(text)}</textarea>` }); }
}

function sortRows(rows, key, desc) {
  const dir = desc ? -1 : 1;
  return [...rows].sort((a, b) => {
    let x = a[key], y = b[key];
    if (key === "client_version") { x = versionKey(x); y = versionKey(y); }
    if (typeof x === "number" || typeof y === "number") return ((x ?? -1) - (y ?? -1)) * dir;
    return String(x ?? "").localeCompare(String(y ?? ""), "ru", { numeric: true }) * dir;
  });
}

function bindSort(table, state, render) {
  $$("th[data-k]", table).forEach((th) => {
    th.onclick = () => {
      if (state.key === th.dataset.k) state.desc = !state.desc;
      else { state.key = th.dataset.k; state.desc = th.classList.contains("num"); }
      render();
    };
  });
}

function markSorted(table, state) {
  $$("th[data-k]", table).forEach((th) => {
    th.classList.toggle("sorted", th.dataset.k === state.key);
    th.classList.toggle("desc", th.dataset.k === state.key && state.desc);
  });
}

function segValue(id, attr) {
  return $(`#${id} button.on`)?.dataset[attr];
}

function bindSeg(id, onChange) {
  $(`#${id}`).addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    $$(`#${id} button`).forEach((x) => x.classList.toggle("on", x === b));
    onChange();
  });
}

// Name and department from the employee directory, shown under a login.
function personOf(login) {
  return S.state?.people?.[String(login || "").toLowerCase()] || null;
}
function personText(login) {
  const p = personOf(login);
  return p ? [p.name, p.dept].filter(Boolean).join(", ") : "";
}
function personLine(login) {
  const t = personText(login);
  return t ? `<small class="person">${esc(t)}</small>` : "";
}
const todayIso = () => { const d = new Date(); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; };
const daysUntil = (iso) => iso ? Math.round((new Date(`${iso}T00:00:00`) - new Date(`${todayIso()}T00:00:00`)) / 86400000) : null;
const fmtIsoDate = (iso) => iso ? iso.split("-").reverse().join(".") : "";

function clientLabel(o) {
  if (!o.client_version && !o.client_agent) return `<span class="muted">—</span>`;
  const text = [o.client_os, o.client_version].filter(Boolean).join(" ") || o.client_agent;
  return o.client_outdated
    ? `<span class="tag warn" title="${esc(o.client_agent)} — устаревшая версия">${esc(text)}</span>`
    : `<span title="${esc(o.client_agent)}">${esc(text)}</span>`;
}

// ---------------------------------------------------------------- bar chart
function barChart(el, points, { label, value, tip, highlight, labelAt, gaps = [], bucket = 0 }) {
  const W = el.clientWidth || 600, H = el.clientHeight || 200;
  const padL = 32, padB = 22, padT = 8;
  const max = Math.max(1, ...points.map(value));
  const step = max <= 5 ? 1 : Math.ceil(max / 4);
  const top = Math.ceil(max / step) * step;
  const iw = W - padL, ih = H - padB - padT;
  const bw = Math.min(56, iw / Math.max(1, points.length));
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img">`;
  for (let v = 0; v <= top; v += step) {
    const y = padT + ih - (v / top) * ih;
    svg += `<line class="grid" x1="${padL}" x2="${W}" y1="${y}" y2="${y}"/><text class="axis" x="${padL - 6}" y="${y + 4}" text-anchor="end">${v}</text>`;
  }
  const labelEvery = Math.max(1, Math.ceil(points.length / Math.max(1, Math.floor(iw / 64))));
  // Hours when the monitor itself was off: shaded, so "nobody online" isn't confused with "no data".
  const inGap = (p) => bucket && gaps.some((g) => g.start < p.ts + bucket && g.end > p.ts);
  if (bucket && gaps.length) {
    points.forEach((p, i) => {
      if (inGap(p)) svg += `<rect class="gap" x="${padL + i * bw}" y="${padT}" width="${bw}" height="${ih}"/>`;
    });
  }
  points.forEach((p, i) => {
    const v = value(p), h = (v / top) * ih;
    const x = padL + i * bw;
    const gap = bw > 6 ? Math.min(4, bw * 0.2) : 0.5;
    svg += `<rect class="bar${highlight && !highlight(p) ? " dim" : ""}" data-i="${i}" x="${x + gap / 2}" y="${padT + ih - h}" width="${Math.max(1, bw - gap)}" height="${Math.max(v ? 2 : 0, h)}" rx="2"/>`;
    if (labelAt ? labelAt(p, i) : i % labelEvery === 0) svg += `<text class="axis" x="${x + bw / 2}" y="${H - 6}" text-anchor="middle">${esc(label(p))}</text>`;
  });
  svg += "</svg><div class=\"tip hidden\"></div>";
  el.innerHTML = svg;
  const tipEl = $(".tip", el);
  $$("rect.bar", el).forEach((r) => {
    r.onmouseenter = () => {
      const p = points[+r.dataset.i];
      tipEl.textContent = tip(p);
      tipEl.style.left = `${(+r.getAttribute("x") + +r.getAttribute("width") / 2) / W * 100}%`;
      tipEl.style.top = `${+r.getAttribute("y") / H * 100}%`;
      tipEl.classList.remove("hidden");
    };
    r.onmouseleave = () => tipEl.classList.add("hidden");
  });
}

// ---------------------------------------------------------------- state
const S = {
  state: null,
  version: -1,
  view: "overview",
  sessSort: { key: "login", desc: false },
  audit: [],
  auditSort: { key: "connects_period", desc: true },
  auditSel: new Set(),
  pollTimer: null,
  routerNames: {},
};
const multiRouter = () => (S.state?.routers?.length || 0) > 1;

const VIEWS = {
  overview: { title: "Обзор", load: loadOverview },
  sessions: { title: "Активные сессии", load: renderSessions },
  audit: { title: "Аудит пользователей", load: loadAudit },
  people: { title: "Сотрудники", load: loadPeople },
  accounts: { title: "Учётки на удаление", load: loadCleanup },
  events: { title: "Журнал событий", load: loadEvents },
  routerlog: { title: "Журнал роутера", load: loadSyslog },
  configs: { title: "Конфигурация роутеров", load: loadConfigs },
  settings: { title: "Настройки", load: loadSettings },
};

function route() {
  const name = (location.hash.replace(/^#\//, "") || "overview").split("?")[0];
  S.view = VIEWS[name] ? name : "overview";
  $$(".view").forEach((v) => v.classList.toggle("hidden", v.id !== `view-${S.view}`));
  $$("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === S.view));
  $("#view-title").textContent = VIEWS[S.view].title;
  $("#view-sub").textContent = "";
  updateSelBar();
  VIEWS[S.view].load();
}

// ---------------------------------------------------------------- auth
async function showAuth() {
  clearInterval(S.pollTimer);
  const st = await api("GET", "/api/auth/status");
  $("#shell").classList.add("hidden");
  $("#auth").classList.remove("hidden");
  const setup = st.setup_required;
  $("#auth-title").textContent = setup ? "Первый запуск" : "Вход";
  $("#auth-hint").textContent = setup
    ? (st.setup_allowed ? "Задайте пароль для доступа к веб-панели (от 8 символов)." : "Пароль панели ещё не задан. Откройте панель на компьютере, где запущен сервер.")
    : "Введите пароль веб-панели.";
  $("#auth-confirm-wrap").classList.toggle("hidden", !setup);
  $("#auth-login-wrap").classList.toggle("hidden", setup);
  $("#auth-submit").textContent = setup ? "Сохранить и войти" : "Войти";
  $("#auth-submit").disabled = setup && !st.setup_allowed;
  $("#auth-password").autocomplete = setup ? "new-password" : "current-password";
  $("#auth-form").onsubmit = async (e) => {
    e.preventDefault();
    $("#auth-error").textContent = "";
    const password = $("#auth-password").value;
    try {
      if (setup) {
        if (password !== $("#auth-confirm").value) throw new Error("Пароли не совпадают");
        await api("POST", "/api/auth/setup", { password });
      } else {
        await api("POST", "/api/auth/login", { login: $("#auth-login").value.trim(), password });
      }
      $("#auth-password").value = $("#auth-confirm").value = "";
      start();
    } catch (err) {
      $("#auth-error").textContent = err.message;
    }
  };
  $("#auth-password").focus();
}

async function start() {
  $("#auth").classList.add("hidden");
  $("#shell").classList.remove("hidden");
  await pollState();
  route();
  clearInterval(S.pollTimer);
  S.pollTimer = setInterval(pollState, 5000);
}

// ---------------------------------------------------------------- polling
async function pollState() {
  let st;
  try {
    st = await api("GET", "/api/state");
  } catch (err) {
    setCollector("error", "Сервер недоступен");
    return;
  }
  S.routerNames = Object.fromEntries(st.routers.map((r) => [r.id, r.name]));
  for (const s of st.sessions) {
    s.created_s = parseAge(s.created);
    s.last_used_s = parseAge(s.last_used);
    s.packets = (s.rx_packets || 0) + (s.tx_packets || 0);
    s.router_name = S.routerNames[s.router] || s.router;
  }
  const changed = st.version !== S.version;
  S.state = st;
  S.version = st.version;
  if (S.role !== st.user.role) {
    S.role = st.user.role;
    // Viewers get the same panel without controls; the server refuses those actions anyway.
    document.body.classList.toggle("viewer", !isAdmin());
  }
  $("#whoami").textContent = `${st.user.login} · ${isAdmin() ? "администратор" : "только просмотр"}`;

  const active = st.routers.filter((r) => r.status !== "disabled");
  const failing = active.filter((r) => r.status === "error");
  let statusText;
  if (st.status === "ok") statusText = `${active.length > 1 ? `${active.length} устройства` : st.router} · опрос ${ago(st.last_success_ts)}`;
  else if (st.status === "error") statusText = failing.length === 1 ? `Нет связи с ${failing[0].name}` : `Нет связи: ${failing.length} устр.`;
  else if (st.status === "not_configured") statusText = active.length ? "Устройство не настроено" : "Добавьте устройство";
  else statusText = "Запуск…";
  setCollector(st.status, statusText);
  $("#nav-sessions").textContent = st.kpi.sessions;
  const note = $("#update-note");
  note.classList.toggle("hidden", !st.update);
  if (st.update) { note.textContent = `⬆ Доступна версия ${st.update.version}`; note.href = st.update.url; }
  const expiring = Object.values(st.people || {}).filter((p) => p.expires && daysUntil(p.expires) <= (st.expiry_warn_days ?? 3)).length;
  $("#nav-expiry").textContent = expiring;
  $("#nav-expiry").classList.toggle("hidden", !expiring);
  $("#last-poll").textContent = st.last_success_ts ? `Данные: ${fmtTs(st.last_success_ts, false)}` : "";

  const banner = $("#banner");
  if (failing.length) {
    banner.className = "banner";
    banner.innerHTML = failing.map((r) => `<div><b>Нет связи с ${esc(r.name)} (${esc(r.host)}).</b> ${esc(r.last_error)}${r.last_success_ts ? ` Последние данные: ${esc(ago(r.last_success_ts))}.` : ""}</div>`).join("");
  } else if (st.status === "not_configured") {
    banner.className = "banner warn";
    banner.innerHTML = `Сбор данных не идёт: добавьте устройство Cisco в <a href="#/settings">настройках</a>.`;
  } else {
    banner.className = "banner hidden";
  }

  if (changed) {
    if (S.view === "sessions") renderSessions();
    if (S.view === "overview") renderOverviewLive();
  }
}

function setCollector(status, text) {
  const el = $("#collector-status");
  el.className = `collector ${status}`;
  $(".txt", el).textContent = text;
}

// ---------------------------------------------------------------- overview
let concDays = 7;
async function loadOverview() {
  renderOverviewLive();
  loadConcurrency();
  loadClients();
  try {
    const events = await api("GET", "/api/events?limit=12");
    $("#recent-events").innerHTML = events.length
      ? events.map((e) => `<li><span class="time">${fmtTs(e.ts, false)}</span><span class="msg"><span class="tag ev-${esc(e.type)}">${esc(EVENT_LABELS[e.type] || e.type)}</span> ${routerTag(e.router)}${esc(shortMsg(e))}</span></li>`).join("")
      : `<li class="muted">Событий пока нет</li>`;
    const alerts = (await api("GET", `/api/events?type=ALERT&limit=200`)).filter((e) => e.ts > Date.now() / 1000 - 86400);
    $("#k-alerts").textContent = alerts.length;
    $("#k-alerts-card").classList.toggle("hot", alerts.length > 0);
    $("#nav-alerts").textContent = alerts.length;
    $("#nav-alerts").classList.toggle("hidden", !alerts.length);
  } catch (err) { toast(err.message, true); }
}

function routerTag(id) {
  return id && multiRouter() ? `<span class="tag muted">${esc(S.routerNames[id] || id)}</span> ` : "";
}

function shortMsg(e) {
  if (e.type === "CONNECTED" || e.type === "DISCONNECTED") return `${e.login} · ${e.ip}`;
  return e.message;
}

function renderOverviewLive() {
  const st = S.state;
  if (!st) return;
  $("#k-sessions").textContent = st.kpi.sessions;
  $("#k-sessions-sub").textContent = `${fmtNum(st.kpi.tunnels)} туннелей · ${st.kpi.ips} IP`;
  $("#k-users").textContent = st.kpi.users;
  const multi = {};
  st.sessions.forEach((s) => (multi[s.login.toLowerCase()] ??= new Set()).add(s.ip));
  const multiCount = Object.values(multi).filter((x) => x.size > 1).length;
  $("#k-users-sub").textContent = multiCount ? `${multiCount} с нескольких IP` : "каждый с одного IP";
  const list = sortRows(st.sessions, "created_s", true);
  $("#online-list").innerHTML = list.length
    ? list.map((s) => `<li><span><span class="live"></span><b>${esc(s.login)}</b>${personText(s.login) ? ` <span class="muted">${esc(personText(s.login))}</span>` : ""}</span><span class="muted">${esc(s.country && s.country !== "—" ? s.country.split(" / ")[0] : s.ip)} · ${s.created_s != null ? fmtDur(s.created_s) : esc(s.created)}</span></li>`).join("")
    : `<li class="muted">Никого нет в сети</li>`;
  $("#routers-card").classList.toggle("hidden", !multiRouter());
  $("#router-chips").innerHTML = st.routers.map((r) => `<div class="router-chip ${esc(r.status)}">
      <span class="dot"></span><div><b>${esc(r.name)}</b><small>${esc(r.host)} · ${esc(STATUS_TEXT[r.status] || r.status)}</small></div>
      <span class="count">${r.sessions}</span></div>`).join("");
  renderCapacity(st);
}

function renderCapacity(st) {
  const rows = [];
  for (const r of st.routers) {
    const cap = r.capacity || {};
    const where = multiRouter() ? `${r.name}: ` : "";
    for (const p of cap.pools || []) {
      const used = p.in_use + p.blocked;
      rows.push({ label: `${where}пул ${p.name}`, used, total: p.total, percent: p.percent, title: `Диапазоны: ${p.ranges.join(", ")}. Свободно ${p.free}.` });
    }
    if (cap.license) {
      const l = cap.license;
      rows.push({ label: `${where}лицензии AnyConnect`, used: l.used, total: l.limit, percent: l.percent,
        title: l.source === "settings" ? "Число лицензий указано в настройках устройства" : `По данным show license${l.state ? `: ${l.state}` : ""}` });
    }
  }
  $("#capacity-card").classList.toggle("hidden", !rows.length);
  if (!rows.length) return;
  const threshold = st.pool_alert_percent || 80;
  const worst = Math.max(...rows.map((x) => x.percent));
  $("#capacity-sub").textContent = `самое заполненное — ${worst}%${threshold ? ` · тревога от ${threshold}%` : ""}`;
  $("#capacity-list").innerHTML = rows.map((x) => `<div class="client-row ${x.percent >= threshold ? "old" : ""}" title="${esc(x.title)}">
      <span class="client-name">${esc(x.label)}${x.percent >= threshold ? ` <span class="tag warn">${x.percent}%</span>` : ""}</span>
      <span class="client-bar"><i style-width="${Math.min(100, x.percent)}"></i></span>
      <span class="client-count">${x.used}/${x.total}</span></div>`).join("");
  $$("#capacity-list [style-width]").forEach((i) => { i.style.width = `${i.getAttribute("style-width")}%`; });
}

async function loadConcurrency() {
  try {
    const data = await api("GET", `/api/stats/concurrency?days=${concDays}`);
    const pts = data.points;
    const peak = Math.max(0, ...pts.map((p) => p.peak));
    if (concDays === 7) {
      const at = pts.find((p) => p.peak === peak);
      $("#k-peak").textContent = peak;
      $("#k-peak-sub").textContent = at && peak ? `${fmtTs(at.ts)} — ${at.users} польз.` : "нет данных";
    }
    const hourly = data.bucket === 3600;
    const dayLabel = (d) => `${pad(d.getDate())}.${pad(d.getMonth() + 1)}`;
    const everyDays = Math.max(1, Math.ceil(pts.length / 12));
    barChart($("#conc-chart"), pts, {
      value: (p) => p.peak,
      // 24 h: hours; 7 days: one date label per midnight; 30/90 days: every few days.
      label: (p) => {
        const d = new Date(p.ts * 1000);
        return concDays === 1 ? `${pad(d.getHours())}:00` : dayLabel(d);
      },
      labelAt: (p, i) => {
        const h = new Date(p.ts * 1000).getHours();
        if (concDays === 1) return h % 3 === 0;
        return hourly ? h === 0 : i % everyDays === 0;
      },
      tip: (p) => `${hourly ? fmtTs(p.ts) : dayLabel(new Date(p.ts * 1000))} — пик ${p.peak} сесс., ${p.users} польз.`
        + (data.gaps.some((g) => g.start < p.ts + data.bucket && g.end > p.ts) ? " (монитор не работал — данные неполные)" : ""),
      highlight: (p) => { const h = new Date(p.ts * 1000).getHours(); return !hourly || (h >= 8 && h < 20); },
      gaps: data.gaps,
      bucket: data.bucket,
    });
    const down = data.gaps.reduce((a, g) => a + g.end - g.start, 0);
    $("#conc-note").textContent = down
      ? `Серым отмечено время, когда монитор не работал (${fmtDur(down)} за период): входы и выходы в эти часы могли не попасть в статистику.`
      : "";
  } catch (err) { toast(err.message, true); }
}

async function loadClients() {
  try {
    const d = await api("GET", "/api/clients?days=90");
    const outdated = d.groups.filter((g) => g.outdated).reduce((a, g) => a + g.users.length, 0);
    $("#clients-sub").textContent = d.users_with_data
      ? `${d.users_with_data} польз. с известной версией${d.min_version ? ` · минимальная ${d.min_version}${outdated ? `, устаревших: ${outdated}` : ""}` : ""}`
      : "";
    const max = Math.max(1, ...d.groups.map((g) => g.users.length));
    $("#clients-list").innerHTML = d.groups.length
      ? d.groups.map((g) => `<div class="client-row ${g.outdated ? "old" : ""}">
          <span class="client-name">${esc(g.os)} <b>${esc(g.version)}</b>${g.outdated ? ` <span class="tag warn">устарел</span>` : ""}</span>
          <span class="client-bar"><i style-width="${Math.round(g.users.length / max * 100)}"></i></span>
          <span class="client-count" title="${esc(g.users.join(", "))}">${g.users.length}</span></div>`).join("")
      : `<p class="muted">Данные о клиентах появятся после следующих подключений (собираются из подробностей сессий).</p>`;
    // CSP forbids inline style attributes; widths are set through the CSSOM instead.
    $$("#clients-list [style-width]").forEach((i) => { i.style.width = `${i.getAttribute("style-width")}%`; });
  } catch (err) { toast(err.message, true); }
}

// ---------------------------------------------------------------- sessions
function renderRouterFilter() {
  const seg = $("#s-router");
  const multi = multiRouter();
  seg.classList.toggle("hidden", !multi);
  $$(".col-router").forEach((c) => c.classList.toggle("hidden", !multi));
  if (!multi) return;
  const current = segValue("s-router", "r") ?? "";
  const ids = S.state.routers.map((r) => r.id);
  if (seg.dataset.ids !== ids.join(",")) {
    seg.dataset.ids = ids.join(",");
    seg.innerHTML = `<button data-r="" class="${current === "" ? "on" : ""}">Все</button>` + S.state.routers.map((r) =>
      `<button data-r="${esc(r.id)}" class="${current === r.id ? "on" : ""}">${esc(r.name)}</button>`).join("");
  }
}

function renderSessions() {
  const st = S.state;
  if (!st) return;
  renderRouterFilter();
  const multi = multiRouter();
  const routerFilter = multi ? segValue("s-router", "r") || "" : "";
  const q = $("#s-search").value.trim().toLowerCase();
  const ipsByLogin = {};
  st.sessions.forEach((s) => (ipsByLogin[s.login.toLowerCase()] ??= new Set()).add(s.ip));
  let rows = st.sessions.filter((s) => (!routerFilter || s.router === routerFilter) &&
    (!q || [s.login, personText(s.login), s.ip, s.tunnel_ip, s.country, s.org, s.context, s.client_agent, s.router_name].join(" ").toLowerCase().includes(q)));
  rows = sortRows(rows, S.sessSort.key, S.sessSort.desc);
  markSorted($("#s-table"), S.sessSort);
  $("#s-count").textContent = rows.length !== st.sessions.length ? `${rows.length} из ${st.sessions.length}` : `${st.sessions.length} сессий`;
  $("#s-empty").classList.toggle("hidden", rows.length > 0);
  $("#s-table tbody").innerHTML = rows.map((s) => {
    const multiIp = ipsByLogin[s.login.toLowerCase()].size > 1;
    const idle = s.last_used_s ?? 0;
    return `<tr class="${multiIp ? "warnrow" : ""}" data-i="${st.sessions.indexOf(s)}">
      <td><span class="live"></span><a href="#" class="login link" data-user="${esc(s.login)}">${esc(s.login)}</a>${multiIp ? ` <span class="tag warn" title="Одновременно с нескольких IP">${ipsByLogin[s.login.toLowerCase()].size} IP</span>` : ""}${personLine(s.login)}</td>
      <td class="col-router ${multi ? "" : "hidden"}">${esc(s.router_name)}</td>
      <td class="mono">${esc(s.ip)}</td>
      <td class="mono">${s.tunnel_ip ? esc(s.tunnel_ip) : `<span class="muted" title="Роутер ещё не прислал подробности сессии">—</span>`}</td>
      <td title="${esc(s.geo_detail || "")}">${geoCell(s)}</td>
      <td class="ellipsis" title="${esc(s.org)}">${esc(s.org)}</td>
      <td>${clientLabel(s)}</td>
      <td class="num" title="Принято ${fmtNum(s.rx_packets)} / отправлено ${fmtNum(s.tx_packets)} пакетов">${s.packets ? `${fmtCount(s.rx_packets)} / ${fmtCount(s.tx_packets)}` : `<span class="muted">—</span>`}</td>
      <td class="num">${s.connections}</td>
      <td class="num" title="${esc(s.created)}">${s.created_s != null ? fmtDur(s.created_s) : esc(s.created)}</td>
      <td class="num ${idle > 1800 ? "muted" : ""}" title="${esc(s.last_used)}">${s.last_used_s != null ? fmtDur(s.last_used_s) : esc(s.last_used)}</td>
      <td class="actions"><button class="icon-btn" data-act="details" title="Подробности с устройства">ⓘ</button>${isAdmin() ? `<button class="icon-btn danger" data-act="disconnect" title="Отключить сессию">✕</button>` : ""}</td>
    </tr>`;
  }).join("");
}

async function sessionAction(act, s) {
  const id = { router: s.router, context: s.context, login: s.login, ip: s.ip };
  if (act === "details") {
    modal({ title: `Сессия ${s.login}`, html: `<p class="muted">Запрос к устройству…</p>`, wide: true });
    try {
      const d = await api("POST", "/api/sessions/details", id);
      $("#m-body").innerHTML = `<p class="muted small"><code>${esc(d.command)}</code></p><pre>${esc(d.output.trim())}</pre>`;
    } catch (err) {
      $("#m-body").innerHTML = `<p class="error-text">${esc(err.message)}</p>`;
    }
    return;
  }
  const ok = await modal({
    title: "Отключить сессию?",
    html: `<p>Пользователь <b>${esc(s.login)}</b> с IP <code>${esc(s.ip)}</code> (${multiRouter() ? `${esc(s.router_name)}, ` : ""}контекст ${esc(s.context)}) будет отключён от VPN.</p><p class="muted small">Пользователь сможет переподключиться, если его учётная запись не заблокирована.</p>`,
    actions: [{ label: "Отключить", cls: "danger solid", value: true }],
  });
  if (!ok) return;
  try {
    const r = await api("POST", "/api/sessions/disconnect", id);
    toast(`Сессия ${s.login} отключена: ${r.command}`);
    setTimeout(pollState, 2500);
  } catch (err) {
    modal({ title: "Не удалось отключить", html: `<pre>${esc(err.message)}</pre>` });
  }
}

// ---------------------------------------------------------------- audit
async function loadAudit() {
  const days = segValue("a-period", "days");
  $("#a-export").href = `/api/export/audit.csv?days=${days}`;
  try {
    [S.audit, S.auditDowntime] = await Promise.all([
      api("GET", `/api/audit?days=${days}`), api("GET", `/api/downtime?days=${days}`),
    ]);
  } catch (err) { toast(err.message, true); return; }
  renderAudit();
}

function renderAudit() {
  const f = segValue("a-filter", "f");
  const q = $("#a-search").value.trim().toLowerCase();
  // Accounts already deleted on the routers keep their history but only show under their own filter.
  const counts = { all: 0, active: 0, inactive: 0, online: 0, unstable: 0, outdated: 0, deleted: 0 };
  S.audit.forEach((u) => {
    if (u.deleted) { counts.deleted++; return; }
    counts.all++;
    counts[u.status === "ACTIVE" ? "active" : "inactive"]++;
    if (u.online) counts.online++;
    if (u.unstable) counts.unstable++;
    if (u.client_outdated) counts.outdated++;
  });
  for (const k in counts) $(`#a-c-${k}`).textContent = counts[k];
  $("#a-f-deleted").classList.toggle("hidden", !counts.deleted && f !== "deleted");
  const match = {
    all: () => true,
    active: (u) => u.status === "ACTIVE",
    inactive: (u) => u.status !== "ACTIVE",
    online: (u) => u.online,
    unstable: (u) => u.unstable,
    outdated: (u) => u.client_outdated,
    deleted: (u) => u.deleted,
  }[f] || (() => true);
  let rows = S.audit.filter((u) => (f === "deleted" || !u.deleted) && match(u) && (!q || `${u.login} ${personText(u.login)}`.toLowerCase().includes(q)));
  rows = sortRows(rows, S.auditSort.key, S.auditSort.desc);
  markSorted($("#a-table"), S.auditSort);
  const days = segValue("a-period", "days");
  const down = S.auditDowntime?.total_seconds || 0;
  $("#view-sub").textContent = `Период: ${days} дн. · активных ${counts.active}, неактивных ${counts.inactive}`
    + (counts.deleted ? ` · удалено с роутеров ${counts.deleted} (скрыты)` : "")
    + (down ? ` · монитор не работал ${fmtDur(down)} (${S.auditDowntime.count} раз) — данные за эти часы неполные` : "");
  $("#a-table tbody").innerHTML = rows.map((u) => {
    const status = u.online ? `<span class="tag good"><span class="live"></span>В сети</span>`
      : u.status === "ACTIVE" ? `<span class="tag good">Активен</span>` : `<span class="tag bad">Неактивен</span>`;
    return `<tr class="click ${S.auditSel.has(u.login) ? "selected" : ""}" data-user="${esc(u.login)}">
      <td class="chk"><input type="checkbox" data-sel="${esc(u.login)}" ${S.auditSel.has(u.login) ? "checked" : ""} aria-label="Выбрать ${esc(u.login)}"></td>
      <td>${status}</td>
      <td class="login">${esc(u.login)}${u.source === "imported" ? ` <span class="tag muted">импорт</span>` : ""}${u.deleted ? ` <span class="tag bad" title="Учётки больше нет в конфигурации роутеров; история её сессий сохранена">удалена с роутера</span>` : ""}${personLine(u.login)}</td>
      <td class="num">${u.connects_period}</td>
      <td class="num">${u.active_days}</td>
      <td class="num">${esc(u.work_time)}</td>
      <td class="num">${u.unique_ips}</td>
      <td class="num">${reconnectCell(u)}</td>
      <td>${clientLabel(u)}</td>
      <td>${esc(u.last_connected)}</td>
      <td class="num ${u.days_idle >= 30 ? "muted" : ""}">${esc(u.days_idle_str)}</td>
      <td class="ellipsis" title="${esc(u.last_org)}">${esc(u.last_country)}</td>
    </tr>`;
  }).join("");
  $("#a-all").checked = rows.length > 0 && rows.every((u) => S.auditSel.has(u.login));
  updateSelBar();
}

function reconnectCell(u) {
  if (!u.reconnects) return `<span class="muted">0</span>`;
  const title = `Всего за период: ${u.reconnects}. Больше всего за день: ${u.reconnects_peak_day} (${u.reconnects_peak_date})`;
  return u.unstable
    ? `<span class="tag warn" title="${esc(title)}">${u.reconnects_peak_day}/день</span>`
    : `<span title="${esc(title)}">${u.reconnects}</span>`;
}

function updateSelBar() {
  const n = S.auditSel.size;
  $("#a-selbar").classList.toggle("hidden", !n || S.view !== "audit");
  $("#a-selcount").textContent = `Выбрано: ${n}`;
}

async function openUser(login) {
  const dr = $("#drawer");
  $("#d-login").textContent = login;
  $("#d-sub").textContent = "Загрузка…";
  $("#d-kpis").innerHTML = "";
  $("#d-history").innerHTML = "";
  $("#d-monthly").innerHTML = "";
  dr.classList.remove("hidden");
  dr.setAttribute("aria-hidden", "false");
  try {
    const d = await api("GET", `/api/users/${encodeURIComponent(login)}?days=90`);
    const h = d.history;
    const total = h.reduce((a, r) => a + r.duration_seconds, 0);
    const ips = new Set(h.map((r) => r.ip));
    const online = h.some((r) => r.is_active);
    const reconnects = h.filter((r) => r.reconnect).length;
    const lastClient = h.find((r) => r.client_agent);
    const sub = [online ? "Сейчас в сети" : h.length ? `Последний вход: ${h[0].first_seen_iso}` : "Входов за 90 дней нет"];
    if (lastClient) sub.push(`клиент: ${lastClient.client_agent}`);
    if (personText(login)) sub.unshift(personText(login));
    $("#d-sub").textContent = sub.join(" · ");
    $("#d-kpis").innerHTML = [
      ["Сессий", h.length], ["Время в сети", fmtDur(total)], ["Разных IP", ips.size], ["Переподключений", reconnects],
    ].map(([k, v]) => `<div><span>${k}</span><b>${esc(v)}</b></div>`).join("");
    const monthly = [...d.monthly].reverse();
    if (monthly.length) {
      barChart($("#d-monthly"), monthly, {
        value: (m) => m[1], label: (m) => m[0], tip: (m) => `${m[0]}: ${m[1]} сесс.`,
      });
    } else $("#d-monthly").innerHTML = `<p class="muted">Нет данных</p>`;
    $("#d-history").innerHTML = h.map((r) => `<tr class="${r.reconnect ? "reconnect" : ""}">
      <td>${esc(r.first_seen_iso.slice(0, 16))}${r.reconnect ? ` <span class="tag warn" title="Через ${esc(fmtDur(Math.max(0, r.gap_seconds)))} после предыдущей сессии">↻</span>` : ""}</td>
      <td>${r.is_active ? `<span class="tag good"><span class="live"></span>в сети</span>` : esc(r.last_seen_iso.slice(5, 16))}</td>
      <td class="num">${esc(fmtDur(r.duration_seconds))}</td>
      <td class="mono">${esc(r.ip)}</td>
      <td class="ellipsis" title="${esc(r.org)}">${multiRouter() ? `${esc(S.routerNames[r.router] || r.router)} · ` : ""}${esc(r.country || "—")}</td>
      <td>${r.client_version ? esc(`${r.client_os} ${r.client_version}`) : `<span class="muted">—</span>`}</td></tr>`).join("") || `<tr><td colspan="6" class="muted">Нет сессий</td></tr>`;
  } catch (err) {
    $("#d-sub").textContent = err.message;
  }
}

function closeDrawer() {
  $("#drawer").classList.add("hidden");
  $("#drawer").setAttribute("aria-hidden", "true");
}

// ---------------------------------------------------------------- accounts cleanup
async function loadCleanup(days) {
  try {
    if (isAdmin()) {
      const settings = await api("GET", "/api/settings");
      if (!$("#c-days").value) $("#c-days").value = settings.cleanup_idle_days;
      $("#c-exclude").value = (settings.cleanup_exclude || []).join(" ");
    }
    const d = await api("GET", `/api/cleanup?days=${encodeURIComponent(days || $("#c-days").value)}`);
    renderCleanup(d);
  } catch (err) { toast(err.message, true); }
}

function renderCleanup(d) {
  const total = d.routers.reduce((a, r) => a + r.candidates.length, 0);
  $("#view-sub").textContent = `Без входа ${d.idle_days}+ дней · кандидатов: ${total}`;
  $("#c-routers").innerHTML = d.routers.map((r, i) => {
    const notSynced = !r.synced_ts;
    let note;
    if (notSynced) note = `Список учёток с этого устройства ещё не загружен — нажмите «Обновить список учёток с роутеров».`;
    else if (!r.observed_since) note = "Сессий с этого устройства пока нет — не с чем сравнивать.";
    else note = `Учёток в конфиге: ${r.users_total}, загружено ${fmtTs(r.synced_ts)}. Наблюдение за входами ведётся с ${fmtDate(r.observed_since)} (${r.observed_days} дн.)`
      + (r.observed_days < d.idle_days ? ` — <b>учётки без единого входа появятся в списке не раньше ${esc(r.ready_from)}</b>: раньше нельзя отличить неиспользуемую учётку от сотрудника в отпуске.` : ".");
    const rows = r.candidates.map((c) => `<tr><td class="login">${esc(c.login)}${c.person ? `<small class="person">${esc(c.person)}</small>` : ""}</td>
      <td>${c.expired ? `<span class="tag bad">доступ до ${esc(c.expired)}</span>${c.online ? ` <span class="tag good">в сети</span>` : ""}` : c.never ? `<span class="muted">не входил с начала наблюдения</span>` : esc(c.last_activity)}</td>
      <td class="num">${c.idle_days}</td></tr>`).join("");
    return `<div class="card cleanup-card">
      <div class="card-head"><h2>${esc(r.name)} <span class="muted small">${esc(r.host)}</span></h2>
        <span class="tag ${r.candidates.length ? "warn" : "good"}">${r.candidates.length ? `${r.candidates.length} к удалению` : "нечего удалять"}</span></div>
      <p class="muted small">${note}</p>
      ${r.candidates.length ? `<div class="grid-2 cleanup-grid">
        <div class="table-wrap static"><table class="table dense"><thead><tr><th>Учётка</th><th>Последний вход / причина</th><th class="num">Дней без входа</th></tr></thead><tbody>${rows}</tbody></table></div>
        <div><div class="card-head"><h3>Команды для роутера</h3><button class="btn sm" type="button" data-copy="${i}">Копировать</button></div>
        <pre class="commands" id="c-cmd-${i}">${esc(r.commands)}</pre>
        <p class="muted small">Выполните в SSH-сессии на устройстве. Пустая строка после команды отвечает на вопрос IOS <code>[confirm]</code>. Сначала проверьте, что учётки не используются для чего-то кроме VPN.</p></div>
      </div>` : ""}
      ${r.excluded.length ? `<p class="muted small">Не предлагаются к удалению: ${r.excluded.map((x) => `${esc(x.login)} (${esc(x.reason)})`).join(", ")}. Сейчас активны или недавно входили: ${r.active}.</p>` : ""}
    </div>`;
  }).join("") || `<div class="card"><p class="muted">Нет настроенных устройств.</p></div>`;
  $$("[data-copy]").forEach((b) => b.onclick = () => copyText(d.routers[+b.dataset.copy].commands, "Команды скопированы"));
}

// ---------------------------------------------------------------- employee directory
S.people = [];
S.peopleSort = { key: "login", desc: false };
async function loadPeople() {
  try { S.peopleData = await api("GET", "/api/directory"); }
  catch (err) { toast(err.message, true); return; }
  S.people = S.peopleData.entries.map((e) => ({ ...e, expires_key: e.expires || "9999" }));
  renderPeople();
}

function renderPeople() {
  const f = segValue("p-filter", "f");
  const q = $("#p-search").value.trim().toLowerCase();
  const warn = S.peopleData?.warn_days ?? 3;
  const expiring = (e) => e.days_left != null && e.days_left <= warn;
  const filled = (e) => e.full_name || e.department;
  const counts = { all: S.people.length, filled: 0, empty: 0, expiring: 0, gone: 0 };
  S.people.forEach((e) => {
    counts[filled(e) ? "filled" : "empty"]++;
    if (expiring(e)) counts.expiring++;
    if (e.on_router === false) counts.gone++;
  });
  for (const k in counts) $(`#p-c-${k}`).textContent = counts[k];
  const match = { filled, empty: (e) => !filled(e), expiring, gone: (e) => e.on_router === false }[f] || (() => true);
  let rows = S.people.filter((e) => match(e) && (!q || [e.login, e.full_name, e.department, e.phone, e.comment].join(" ").toLowerCase().includes(q)));
  rows = sortRows(rows, S.peopleSort.key, S.peopleSort.desc);
  markSorted($("#p-table"), S.peopleSort);
  $("#view-sub").textContent = `Учёток: ${counts.all} · с ФИО или отделом: ${counts.filled}` + (counts.expiring ? ` · срок доступа заканчивается или закончился: ${counts.expiring}` : "");
  $("#p-empty").classList.toggle("hidden", rows.length > 0);
  $("#p-table tbody").innerHTML = rows.map((e) => {
    let exp = `<span class="muted">—</span>`;
    if (e.expires) {
      const d = e.days_left;
      const cls = d < 0 ? "bad" : d <= warn ? "warn" : "muted";
      const note = d < 0 ? `истёк ${-d} дн. назад` : d === 0 ? "последний день" : `через ${d} дн.`;
      exp = `<span class="tag ${cls}" title="${esc(note)}">${esc(fmtIsoDate(e.expires))}</span> <span class="muted small">${esc(note)}</span>`;
    }
    return `<tr class="click" data-login="${esc(e.login)}">
      <td class="login">${esc(e.login)}${e.on_router === false ? ` <span class="tag muted" title="Учётки нет в конфигурации роутеров (по последнему обновлению списка)">нет на роутере</span>` : ""}</td>
      <td>${esc(e.full_name) || `<span class="muted">—</span>`}</td>
      <td>${esc(e.department)}</td>
      <td class="mono">${esc(e.phone)}</td>
      <td class="ellipsis" title="${esc(e.comment)}">${esc(e.comment)}</td>
      <td>${exp}</td>
      <td class="actions">${isAdmin() ? `<button class="btn sm" type="button" data-pedit="${esc(e.login)}">Изменить</button>` : ""}</td>
    </tr>`;
  }).join("");
}

async function editPerson(e) {
  const result = (text) => { const el = $("#pf-result"); el.textContent = text; el.className = "small error-text"; };
  const isNew = !e.login;
  const dialog = modal({
    title: isNew ? "Новая запись" : `Учётка ${e.login}`,
    html: `<div class="form-grid">
      <label>Логин (как на роутере)<input id="pf-login" value="${esc(e.login || "")}" ${isNew ? "" : "readonly"} autocomplete="off"></label>
      <label>ФИО<input id="pf-name" value="${esc(e.full_name || "")}" placeholder="Иванов Иван"></label>
      <label>Отдел<input id="pf-dept" value="${esc(e.department || "")}" placeholder="Бухгалтерия"></label>
      <label>Телефон<input id="pf-phone" value="${esc(e.phone || "")}"></label>
      <label>Доступ до (включительно)<input id="pf-expires" type="date" value="${esc(e.expires || "")}"></label>
      <label>Комментарий<input id="pf-comment" value="${esc(e.comment || "")}" placeholder="подрядчик, договор №…"></label>
    </div>
    <p class="muted small">Срок доступа — для подрядчиков и временных сотрудников: заранее придёт напоминание, а после срока учётка появится в «Учётках на удаление». Сам доступ на роутере панель не закрывает.</p>
    <p class="small" id="pf-result"></p>`,
    wide: true,
    actions: [
      ...(e.has_entry ? [{ label: "Очистить данные", cls: "danger", onClick: async () => {
        try { await api("POST", "/api/directory/delete", { login: e.login }); return true; }
        catch (err) { result(err.message); return false; }
      } }] : []),
      { label: "Сохранить", cls: "primary", onClick: async () => {
        try {
          await api("POST", "/api/directory/save", {
            login: $("#pf-login").value.trim(), full_name: $("#pf-name").value, department: $("#pf-dept").value,
            phone: $("#pf-phone").value, comment: $("#pf-comment").value, expires: $("#pf-expires").value,
          });
          return true;
        } catch (err) { result(err.message); return false; }
      } },
    ],
  });
  if (await dialog) { toast("Сохранено"); await pollState(); loadPeople(); }
}

async function importPeople() {
  const ok = await modal({
    title: "Импорт справочника",
    wide: true,
    html: `<p class="muted small">Вставьте строки из Excel или CSV (разделитель — точка с запятой, запятая или табуляция). Столбцы по порядку: <b>логин; ФИО; отдел; телефон; комментарий; доступ до</b>. Можно с заголовком — тогда порядок любой (Логин, ФИО, Отдел, Телефон, Комментарий, Доступ до). Существующие записи с теми же логинами заменяются.</p>
      <textarea id="pi-text" placeholder="ivanov;Иванов Иван;Бухгалтерия;+7 701 000 00 00;;&#10;contractor1;ТОО Подрядчик;Внешние;;договор 15;31.12.2026"></textarea>
      <label class="small">или выберите файл <input type="file" id="pi-file" accept=".csv,.txt"></label>`,
    actions: [{ label: "Импортировать", cls: "primary", value: "go" }],
  });
  if (ok !== "go") return;
  let text = $("#pi-text")?.value || "";
  const file = $("#pi-file")?.files?.[0];
  if (file) {
    const buf = await file.arrayBuffer();
    text = new TextDecoder("utf-8").decode(buf);
    // Excel on Russian Windows saves CSV in cp1251: decoding as UTF-8 then gives replacement characters.
    if (text.includes("\uFFFD")) text = new TextDecoder("windows-1251").decode(buf);
  }
  try { const r = await api("POST", "/api/directory/import", { text }); toast(`Импортировано записей: ${r.imported}`); await pollState(); loadPeople(); }
  catch (err) { modal({ title: "Импорт не выполнен", html: `<p class="error-text">${esc(err.message)}</p>` }); }
}

// ---------------------------------------------------------------- router configuration
const REASON_TAG = { "изменение конфигурации": "warn", "первая копия": "muted", "ежедневная проверка": "muted" };
async function loadConfigs() {
  const seg = $("#cfg-router");
  let d;
  try { d = await api("GET", "/api/configs"); }
  catch (err) { toast(err.message, true); return; }
  S.configs = d;
  const multi = d.routers.length > 1;
  seg.classList.toggle("hidden", !multi);
  if (multi && seg.dataset.ids !== d.routers.map((r) => r.id).join(",")) {
    seg.dataset.ids = d.routers.map((r) => r.id).join(",");
    seg.innerHTML = `<button data-r="" class="on">Все</button>` + d.routers.map((r) => `<button data-r="${esc(r.id)}">${esc(r.name)}</button>`).join("");
  }
  const status = d.routers.map((r) => {
    if (r.error) return `<p class="error-text"><b>${esc(r.name)}:</b> ${esc(r.error)}</p>`;
    return `<p class="small"><span class="status-dot ${r.checked_ts ? "ok" : ""}"></span><b>${esc(r.name)}</b>: ${r.checked_ts ? `проверена ${esc(ago(r.checked_ts))}, копий ${r.count}` : "копия ещё не снималась — первая появится в течение минуты после запуска"}</p>`;
  }).join("");
  $("#cfg-status").innerHTML = (d.enabled ? "" : `<p class="warn-text"><b>Копирование конфигурации выключено</b> в настройках.</p>`)
    + (status || `<p class="muted">Нет устройств.</p>`)
    + `<p class="muted small">Копия снимается командой <code>show running-config</code> раз в сутки и примерно через минуту после сообщения роутера об изменении конфигурации. Новая версия сохраняется, только если что-то поменялось. Пароли и ключи на экране скрыты.</p>`;
  renderConfigs();
}

function renderConfigs() {
  const d = S.configs;
  if (!d) return;
  const multi = d.routers.length > 1;
  const rid = multi ? segValue("cfg-router", "r") || "" : "";
  const rows = d.versions.filter((v) => !rid || v.router === rid);
  $("#cfg-count").textContent = `Версий: ${rows.length}`;
  $("#cfg-empty").classList.toggle("hidden", rows.length > 0);
  $$("#cfg-table .col-router").forEach((c) => c.classList.toggle("hidden", !multi));
  $("#cfg-table tbody").innerHTML = rows.map((v) => `<tr class="click ${S.configSel === v.id ? "selected" : ""}" data-cfg="${v.id}">
      <td>${esc(fmtTs(v.ts))}<small class="person">${esc(fmtDate(v.ts))}</small></td>
      <td class="col-router ${multi ? "" : "hidden"}">${esc(v.router_name)}</td>
      <td><span class="tag ${REASON_TAG[v.reason] || "muted"}">${esc(v.reason || "—")}</span>${v.changed_by ? `<small class="person">${esc(v.changed_by)}</small>` : ""}</td>
      <td class="num">${v.added || v.removed ? `<span class="ok-text">+${v.added}</span> <span class="error-text inline">−${v.removed}</span>` : `<span class="muted">${v.lines} строк</span>`}</td>
    </tr>`).join("");
}

async function showConfig(id, mode = "diff") {
  S.configSel = id;
  renderConfigs();
  const box = $("#cfg-view");
  box.innerHTML = `<p class="muted">Загрузка…</p>`;
  try {
    const d = await api("GET", `/api/configs/view?id=${id}&mode=${mode}`);
    const m = d.meta;
    const head = `<div class="card-head"><h2>${esc(fmtTs(m.ts))} ${esc(fmtDate(m.ts))}${multiRouter() ? ` <span class="muted small">${esc(S.routerNames[m.router] || m.router)}</span>` : ""}</h2>
      <div class="row-actions">
        <button class="btn sm" type="button" data-cfgmode="${mode === "diff" ? "full" : "diff"}">${mode === "diff" ? "Вся конфигурация" : "Только изменения"}</button>
        ${isAdmin() ? `<a class="btn sm" href="/api/configs/download?id=${m.id}" title="Полная копия с паролями — для восстановления роутера">⤓ Скачать</a>` : ""}
      </div></div>`;
    let body;
    if (mode === "full") {
      body = `<pre class="commands config-text">${esc(d.text)}</pre>`;
    } else if (!d.against) {
      body = `<p class="muted">Это первая сохранённая копия — сравнивать не с чем. Нажмите «Вся конфигурация», чтобы посмотреть её.</p>`;
    } else {
      body = `<p class="muted small">По сравнению с копией от ${esc(fmtTs(d.against.ts))} ${esc(fmtDate(d.against.ts))}: добавлено строк ${m.added}, удалено ${m.removed}${m.changed_by ? `, изменил ${esc(m.changed_by)}` : ""}.</p>`
        + `<pre class="commands diff">${d.diff.map((l) => `<span class="${l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : l.startsWith("@@") ? "hunk" : ""}">${esc(l.startsWith("@@") ? "⋯" : l) || " "}</span>`).join("")}</pre>`;
    }
    box.innerHTML = head + body;
    $("[data-cfgmode]", box).onclick = (e) => showConfig(id, e.currentTarget.dataset.cfgmode);
  } catch (err) {
    box.innerHTML = `<p class="error-text">${esc(err.message)}</p>`;
  }
}

// ---------------------------------------------------------------- events
let eventsTimer;
async function loadEvents() {
  const type = segValue("e-type", "t");
  const q = $("#e-search").value.trim();
  try {
    const rows = await api("GET", `/api/events?limit=1000&type=${encodeURIComponent(type)}&q=${encodeURIComponent(q)}`);
    $("#e-empty").classList.toggle("hidden", rows.length > 0);
    $("#e-list").innerHTML = rows.map((e) => `<li>
      <span class="time">${esc(e.iso)}</span>
      <span><span class="tag ev-${esc(e.type)}">${esc(EVENT_LABELS[e.type] || e.type)}</span></span>
      <span class="msg">${routerTag(e.router)}${esc(e.message)}</span></li>`).join("");
  } catch (err) { toast(err.message, true); }
}

// ---------------------------------------------------------------- settings
async function loadSettings() {
  if (!isAdmin()) return; // a viewer only sees the password card
  try {
    const s = await api("GET", "/api/settings");
    const form = $("#settings-form");
    const wd = $("#weekday-select");
    if (!wd.options.length) wd.innerHTML = s.weekdays.map((d, i) => `<option value="${i}">${esc(d)}</option>`).join("");
    for (const el of form.elements) {
      if (!el.name || !(el.name in s)) continue;
      if (el.type === "checkbox") el.checked = !!s[el.name];
      else el.value = Array.isArray(s[el.name]) ? s[el.name].join(" ") : (s[el.name] ?? "");
    }
    form.telegram_token.placeholder = s.telegram_token_set ? "сохранён — не менять" : "не задан";
    renderBackups(s.backups || []);
    loadRouters();
    loadWebUsers();
    loadServerInfo();
    loadGeo();
    const rep = await api("GET", "/api/report/preview");
    $("#report-last").textContent = rep.last_sent_ts ? `Последний отчёт отправлен ${fmtTs(rep.last_sent_ts)}.` : "Отчёт ещё не отправлялся.";
  } catch (err) { toast(err.message, true); }
}

function renderUpdate(u) {
  const el = $("#update-info");
  if (u.available) {
    el.innerHTML = `<b class="warn-text">Доступна версия ${esc(u.latest.version)}</b>${u.latest.published ? ` от ${esc(fmtIsoDate(u.latest.published))}` : ""} — установлена ${esc(u.current)}. `
      + `<a class="link" target="_blank" rel="noopener noreferrer" href="${esc(u.latest.url)}">Что нового и загрузка →</a><br>`
      + `<span class="muted">Чтобы обновить, на сервере запустите от имени администратора <code>Update-Server.bat</code> из папки программы (обычно <code>C:\\Program Files\\CiscoAnyConnectMonitor</code>). Он сам скачает и поставит новую версию, база и настройки сохранятся.</span>`;
  } else if (u.error && !u.checked_ts) {
    el.innerHTML = `<span class="muted">Проверить обновления не удалось (${esc(u.error)}). Если у сервера нет выхода в интернет, смотрите новые версии на <a class="link" target="_blank" rel="noopener noreferrer" href="${esc(u.releases_url)}">странице релизов</a>.</span>`;
  } else if (!u.checked_ts) {
    el.innerHTML = `<span class="muted">${u.enabled ? "Обновления ещё не проверялись — первая проверка в течение пары минут после запуска." : "Автоматическая проверка обновлений выключена."}</span>`;
  } else {
    el.innerHTML = `<span class="ok-text">Установлена последняя версия (${esc(u.current)}).</span> <span class="muted">Проверено ${esc(ago(u.checked_ts))}${u.error ? `; последняя попытка не удалась: ${esc(u.error)}` : ""}.</span>`;
  }
}

async function loadServerInfo() {
  try { renderUpdate(await api("GET", "/api/update")); } catch (err) { /* shown by the next call */ }
  try {
    const info = await api("GET", "/api/server/info");
    $("#server-info").innerHTML = `Версия ${esc(info.version)} на компьютере <b>${esc(info.hostname)}</b>, часовой пояс сервера ${esc(info.timezone)}. `
      + `Данные: <code>${esc(info.data_dir)}</code>. Сбор идёт, пока запущен сервер — закрытие этой вкладки на него не влияет.`;
    const parts = [`<p class="small">Панель открывается по адресу: ${info.urls.map((u) => `<code>${esc(u)}</code>`).join(", ")}</p>`];
    if (info.running.web_bind === "0.0.0.0" && !info.running.web_https) {
      parts.push(`<p class="small warn-text">Панель доступна из сети без шифрования: пароль и данные идут открытым текстом. Включите HTTPS.</p>`);
    }
    if (info.certificate?.sha256) {
      parts.push(`<p class="small">Сертификат самоподписанный, браузер покажет предупреждение — это ожидаемо. Чтобы убедиться, что это ваш сервер, сверьте отпечаток SHA-256:<br><code class="fp">${esc(info.certificate.sha256)}</code><br>Действует до ${esc(info.certificate.valid_until)}.</p>`);
    }
    if (info.running.web_bind === "0.0.0.0") {
      parts.push(`<p class="small muted">Если с других компьютеров не открывается — разрешите порт ${info.running.web_port} во входящих правилах брандмауэра Windows.</p>`);
    }
    if (info.restart_required) {
      parts.push(`<p class="small warn-text">Сохранённые настройки доступа вступят в силу после перезапуска сервера.</p>`);
    }
    $("#access-info").innerHTML = parts.join("");
    $("#restart").classList.toggle("hidden", !info.restart_required);
  } catch (err) { toast(err.message, true); }
}

function renderBackups(list) {
  const kb = (n) => n >= 1048576 ? `${(n / 1048576).toFixed(1)} МБ` : `${Math.max(1, Math.round(n / 1024))} КБ`;
  $("#backup-list").innerHTML = list.length
    ? list.map((b) => `<li><span class="mono">${esc(b.name)}</span><span class="muted">${kb(b.size)} · ${fmtTs(b.mtime)}</span></li>`).join("")
    : `<li class="muted">Копий пока нет — первая появится в течение минуты после запуска сервера</li>`;
}

async function saveSettings(e) {
  e.preventDefault();
  const form = e.target;
  const body = {};
  for (const el of form.elements) {
    if (!el.name) continue;
    if (el.type === "checkbox") body[el.name] = el.checked;
    else if (el.type === "number") body[el.name] = el.value === "" ? undefined : Number(el.value);
    else if (el.type === "password") { if (el.value) body[el.name] = el.value; }
    else if (el.tagName === "SELECT" && el.name === "weekly_report_weekday") body[el.name] = Number(el.value);
    else body[el.name] = el.value;
  }
  try {
    await api("POST", "/api/settings", body);
    form.telegram_token.value = "";
    $("#settings-msg").textContent = `Сохранено в ${fmtTs(Date.now() / 1000, false)}`;
    toast("Настройки сохранены");
    loadSettings();
    setTimeout(pollState, 3000);
  } catch (err) { toast(err.message, true); }
}

// ---------------------------------------------------------------- geolocation
function geoCell(s) {
  const notes = (s.geo_note || "").split(" ");
  if (notes.includes("label")) return `<span class="geo-label">${esc(s.country)}</span>`;
  let out = esc(s.country);
  if (notes.includes("conflict")) out += ` <span class="geo-tag warn">?</span>`;
  if (notes.includes("mobile")) out += ` <span class="geo-tag">моб.</span>`;
  return out;
}

const MONTHS = ["январь", "февраль", "март", "апрель", "май", "июнь", "июль", "август", "сентябрь", "октябрь", "ноябрь", "декабрь"];
const fmtMonth = (m) => /^\d{4}-\d{2}$/.test(m || "") && m !== "0000-00" ? `${MONTHS[Number(m.slice(5)) - 1]} ${m.slice(0, 4)}` : "";

let geoLabelsCache = [];
async function loadGeo() {
  try {
    const g = await api("GET", "/api/geo");
    renderGeoDb(g.db, g.local_enabled);
    geoLabelsCache = g.labels;
    $("#gl-table tbody").innerHTML = g.labels.length ? g.labels.map((l, i) => `<tr>
      <td class="mono">${esc(l.cidr)}</td><td><b>${esc(l.label)}</b></td><td>${esc(l.country || "—")}</td>
      <td class="muted">${esc(l.comment || "")}</td>
      <td class="actions"><button class="btn sm" type="button" data-gledit="${i}">Изменить</button><button class="icon-btn danger" type="button" data-gldel="${i}" title="Удалить">✕</button></td>
    </tr>`).join("") : `<tr><td colspan="5" class="muted">Подписей пока нет</td></tr>`;
  } catch (err) { toast(err.message, true); }
}

function renderGeoDb(db, enabled) {
  const el = $("#geo-db-info");
  $("#geo-db-update").disabled = !enabled || !db.supported || db.updating;
  if (!db.supported) { el.innerHTML = `<span class="warn-text">В этой сборке нет модуля для чтения базы — работает только ipinfo.io.</span>`; return; }
  if (!enabled) { el.innerHTML = `<span class="muted">Локальная база выключена.</span>`; return; }
  const parts = [];
  if (db.updating) parts.push(`<span class="muted">Скачивается новая база…</span>`);
  if (db.available) {
    const mb = (n) => `${Math.round(n / 1048576)} МБ`;
    parts.push(`<span class="ok-text">База установлена:</span> города — ${esc(fmtMonth(db.files.city.month) || "есть")} (${mb(db.files.city.size)}), операторы — ${esc(fmtMonth(db.files.asn.month) || (db.files.asn.size ? "есть" : "нет"))}.`);
  } else if (!db.updating) {
    parts.push(`<span class="muted">Базы ещё нет: она скачается в течение минуты после включения.</span>`);
  }
  if (db.error) parts.push(`<span class="warn-text">Последняя загрузка не удалась: ${esc(db.error)}. Без интернета на сервере файлы можно положить в <code>${esc(db.folder)}</code> вручную.</span>`);
  el.innerHTML = parts.join(" ");
  if (db.updating) setTimeout(loadGeo, 5000);
}

function resetGeoLabelForm() {
  const f = $("#gl-form");
  f.reset();
  f.old_cidr.value = "";
  $("#gl-submit").textContent = "Добавить";
  $("#gl-cancel").classList.add("hidden");
}

function renderGeoLookup(r) {
  const a = r.answer;
  const row = (name, value) => `<tr><td class="muted">${esc(name)}</td><td>${value}</td></tr>`;
  const ii = r.ipinfo || {}, db = r.dbip || {};
  const rows = [
    row("Монитор покажет", `<b>${geoCell({ country: a.loc, geo_note: a.note })}</b> · ${esc(a.org)}`),
    row("ipinfo.io", r.ipinfo_error ? `<span class="warn-text">${esc(r.ipinfo_error)}</span>`
      : ii.ip ? esc([ii.country, ii.region, ii.city].filter(Boolean).join(", ") + (ii.org ? ` · ${ii.org}` : "")) : `<span class="muted">не спрашивали</span>`),
    row("DB-IP", db.country || db.asn ? esc([db.country, db.region, db.city].filter(Boolean).join(", ") + (db.asn ? ` · AS${db.asn} ${db.org || ""}` : "")) : `<span class="muted">нет данных</span>`),
  ];
  if (r.label) rows.push(row("Своя подпись", `${esc(r.label.label)} (${esc(r.label.cidr)})`));
  // The per-source lines are already in the table above; keep only the explanations.
  const notes = (a.detail || "").split("\n").filter((l) => l && !/^(ipinfo\.io|DB-IP|Своя подпись):?/.test(l));
  $("#gq-result").innerHTML = `<table class="table compact">${rows.join("")}</table>`
    + (notes.length ? `<p class="muted">${notes.map(esc).join("<br>")}</p>` : "")
    + `<button class="btn sm" type="button" id="gq-label" data-ip="${esc(r.ip)}">Подписать этот адрес</button>`;
}

function bindGeo() {
  $("#geo-db-update").onclick = async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    try {
      const r = await api("POST", "/api/geo/update");
      toast(r.started ? "Загрузка базы началась" : "База уже загружается");
      renderGeoDb(r.db, true);
      setTimeout(loadGeo, 3000);
    } catch (err) { toast(err.message, true); b.disabled = false; }
  };
  $("#gl-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    const body = Object.fromEntries(["cidr", "label", "country", "comment", "old_cidr"].map((k) => [k, f[k].value.trim()]));
    try {
      await api("POST", "/api/geo/labels/save", body);
      toast("Подпись сохранена");
      resetGeoLabelForm();
      loadGeo();
      pollState();
    } catch (err) { toast(err.message, true); }
  };
  $("#gl-cancel").onclick = resetGeoLabelForm;
  $("#gl-table tbody").onclick = async (e) => {
    const edit = e.target.closest("[data-gledit]"), del = e.target.closest("[data-gldel]");
    if (edit) {
      const l = geoLabelsCache[Number(edit.dataset.gledit)], f = $("#gl-form");
      for (const k of ["cidr", "label", "country", "comment"]) f[k].value = l[k] || "";
      f.old_cidr.value = l.cidr;
      $("#gl-submit").textContent = "Сохранить";
      $("#gl-cancel").classList.remove("hidden");
      f.label.focus();
    } else if (del) {
      const l = geoLabelsCache[Number(del.dataset.gldel)];
      if (!confirm(`Удалить подпись «${l.label}» для ${l.cidr}?`)) return;
      try {
        await api("POST", "/api/geo/labels/delete", { cidr: l.cidr });
        toast("Подпись удалена");
        loadGeo();
        pollState();
      } catch (err) { toast(err.message, true); }
    }
  };
  $("#gq-form").onsubmit = async (e) => {
    e.preventDefault();
    const ip = e.target.ip.value.trim();
    $("#gq-result").innerHTML = `<p class="muted">Проверяю…</p>`;
    try { renderGeoLookup(await api("GET", `/api/geo/lookup?ip=${encodeURIComponent(ip)}`)); }
    catch (err) { $("#gq-result").innerHTML = `<p class="error-text">${esc(err.message)}</p>`; }
  };
  $("#gq-result").onclick = (e) => {
    const b = e.target.closest("#gq-label");
    if (!b) return;
    resetGeoLabelForm();
    const f = $("#gl-form");
    f.cidr.value = b.dataset.ip;
    f.label.focus();
    f.scrollIntoView({ behavior: "smooth", block: "center" });
  };
}

// ---------------------------------------------------------------- routers
let routersCache = [];
async function loadRouters() {
  try {
    routersCache = await api("GET", "/api/routers");
    $("#r-table tbody").innerHTML = routersCache.map((r) => {
      const st = r.state || {};
      const status = r.enabled ? (st.status || "starting") : "disabled";
      return `<tr>
        <td><b>${esc(r.name)}</b>${r.id === "main" ? ` <span class="tag muted">основное</span>` : ""}</td>
        <td class="mono">${esc(r.host)}:${r.port}</td>
        <td>${esc(r.username)}</td>
        <td><span class="status-dot ${esc(status)}"></span>${esc(STATUS_TEXT[status] || status)}${st.last_error ? `<div class="muted small ellipsis" title="${esc(st.last_error)}">${esc(st.last_error)}</div>` : ""}${versionNote(st.version)}${skewNote(st.clock_skew_seconds)}</td>
        <td class="num">${st.sessions ?? "—"}</td>
        <td class="actions"><button class="btn sm" data-edit="${esc(r.id)}" type="button">Изменить</button><button class="icon-btn danger" data-del="${esc(r.id)}" type="button" title="Удалить устройство">✕</button></td>
      </tr>`;
    }).join("") || `<tr><td colspan="6" class="muted">Устройств пока нет — добавьте первое.</td></tr>`;
  } catch (err) { toast(err.message, true); }
}

function versionNote(v) {
  if (!v || !v.uptime_seconds) return "";
  const parts = [v.model, v.ios_version && `IOS ${v.ios_version}`].filter(Boolean).join(", ");
  return `<div class="muted small">${esc(parts)} · работает ${esc(fmtDur(v.uptime_seconds))} (с ${esc(fmtTs(v.boot_ts))})${v.reload_reason ? `, причина последней перезагрузки: ${esc(v.reload_reason)}` : ""}</div>`;
}

function skewNote(skew) {
  // Up to 5 minutes is normal: poll timing plus rounding of the session age.
  if (skew == null || Math.abs(skew) < 300) return "";
  const hours = Math.round(Math.abs(skew) / 3600);
  const hint = hours >= 1 && Math.abs(Math.abs(skew) - hours * 3600) < 600
    ? ` — похоже на разные часовые пояса (${hours} ч): проверьте часовой пояс сервера`
    : " — проверьте NTP на роутере и сервере";
  return `<div class="small warn-text">Часы роутера ${skew > 0 ? "спешат" : "отстают"} на ${esc(fmtDur(Math.abs(skew)))}${hint}</div>`;
}

function routerForm(r) {
  return `<div class="form-grid">
    <label>Название<input id="rf-name" value="${esc(r.name || "")}" placeholder="например: Офис Алматы"></label>
    <label>Адрес (IP или имя)<input id="rf-host" value="${esc(r.host || "")}" required></label>
    <label>SSH-порт<input id="rf-port" type="number" min="1" max="65535" value="${esc(r.port || 22)}"></label>
    <label>SSH-логин<input id="rf-username" value="${esc(r.username || "")}" autocomplete="off"></label>
    <label>Пароль<input id="rf-password" type="password" autocomplete="new-password" placeholder="${r.password_set ? "сохранён — не менять" : ""}"></label>
    <label title="0 — взять из show license (SSL_VPN)">Лицензий AnyConnect<input id="rf-license" type="number" min="0" value="${esc(r.license_limit || 0)}"></label>
    <label class="switch inline-switch"><input type="checkbox" id="rf-enabled" ${r.enabled !== false ? "checked" : ""}><span></span>Опрашивать</label>
  </div>
  <label>Команда отключения сессии<input id="rf-disconnect" class="mono" value="${esc(r.disconnect_command || "")}" placeholder="webvpn session disconnect context {context} name {login}"></label>
  <p class="muted small">Подстановки: <code>{context}</code>, <code>{login}</code>, <code>{ip}</code>. Несколько вариантов — через <code>;</code>. Пусто — стандартная команда.</p>
  <p class="small" id="rf-result"></p>`;
}

function routerPayload(id) {
  return {
    id, name: $("#rf-name").value, host: $("#rf-host").value, port: Number($("#rf-port").value || 22),
    username: $("#rf-username").value, password: $("#rf-password").value,
    enabled: $("#rf-enabled").checked, disconnect_command: $("#rf-disconnect").value,
    license_limit: Number($("#rf-license").value || 0),
  };
}

async function editRouter(r = {}) {
  const isNew = !r.id;
  const result = (text, bad) => { const el = $("#rf-result"); el.textContent = text; el.className = `small ${bad ? "error-text" : "ok-text"}`; };
  const saved = await modal({
    title: isNew ? "Новое устройство" : `Устройство «${r.name}»`,
    html: routerForm(r),
    wide: true,
    actions: [
      { label: "Проверить подключение", cls: "", onClick: async () => {
        result("Подключение…");
        try { const t = await api("POST", "/api/routers/test", routerPayload(r.id)); result(`Подключение работает, активных сессий: ${t.sessions}.`); }
        catch (err) { result(err.message, true); }
        return false;
      } },
      { label: "Сохранить", cls: "primary", onClick: async () => {
        try { await api("POST", "/api/routers/save", routerPayload(r.id)); return true; }
        catch (err) { result(err.message, true); return false; }
      } },
    ],
  });
  if (saved) {
    toast("Устройство сохранено, опрос запущен");
    loadRouters();
    setTimeout(pollState, 3000);
  }
}

async function deleteRouter(r) {
  const ok = await modal({
    title: `Удалить «${r.name}»?`,
    html: `<p>Опрос <code>${esc(r.host)}</code> прекратится. История сессий с этого устройства останется в базе и в аудите.</p>`,
    actions: [{ label: "Удалить", cls: "danger solid", value: true }],
  });
  if (!ok) return;
  try { await api("POST", "/api/routers/delete", { id: r.id }); toast("Устройство удалено"); loadRouters(); pollState(); }
  catch (err) { toast(err.message, true); }
}

// ---------------------------------------------------------------- panel users
let webUsersCache = [];
async function loadWebUsers() {
  try {
    webUsersCache = await api("GET", "/api/web-users");
    $("#u-table tbody").innerHTML = webUsersCache.map((u) => `<tr>
      <td><b>${esc(u.login)}</b>${u.builtin ? ` <span class="tag muted">встроенный</span>` : ""}</td>
      <td>${u.role === "admin" ? `<span class="tag warn">администратор</span>` : `<span class="tag muted">только просмотр</span>`}</td>
      <td class="actions">${u.builtin ? "" : `<button class="btn sm" data-uedit="${esc(u.login)}" type="button">Изменить</button><button class="icon-btn danger" data-udel="${esc(u.login)}" type="button" title="Удалить">✕</button>`}</td>
    </tr>`).join("");
  } catch (err) { toast(err.message, true); }
}

async function editWebUser(u = {}) {
  const isNew = !u.login;
  const result = (text) => { const el = $("#uf-result"); el.textContent = text; el.className = "small error-text"; };
  const dialog = modal({
    title: isNew ? "Новый пользователь панели" : `Пользователь ${u.login}`,
    html: `<div class="form-grid">
      <label>Логин<input id="uf-login" value="${esc(u.login || "")}" ${isNew ? "" : "readonly"} autocomplete="off"></label>
      <label>Роль<select id="uf-role"><option value="viewer">Только просмотр</option><option value="admin">Администратор</option></select></label>
      <label>Пароль${isNew ? " (от 8 символов)" : ""}<input id="uf-password" type="password" autocomplete="new-password" placeholder="${isNew ? "" : "не менять"}"></label>
    </div><p class="small" id="uf-result"></p>`,
    actions: [{ label: "Сохранить", cls: "primary", onClick: async () => {
      try {
        await api("POST", "/api/web-users/save", { login: $("#uf-login").value.trim(), role: $("#uf-role").value, password: $("#uf-password").value });
        return true;
      } catch (err) { result(err.message); return false; }
    } }],
  });
  $("#uf-role").value = u.role || "viewer";
  if (await dialog) { toast("Пользователь сохранён"); loadWebUsers(); }
}

// ---------------------------------------------------------------- router syslog
let syslogTimer;
async function loadSyslog() {
  const kind = segValue("sl-kind", "k") || "";
  const sev = segValue("sl-sev", "s") || "7";
  const q = $("#sl-search").value.trim();
  const code = S.syslogCode || "";
  try {
    const [rows, sum] = await Promise.all([
      api("GET", `/api/syslog?limit=1000&kind=${encodeURIComponent(kind)}&severity=${sev}&q=${encodeURIComponent(q)}&code=${encodeURIComponent(code)}&noise=${$("#sl-noise").checked ? 1 : 0}`),
      api("GET", "/api/syslog/summary"),
    ]);
    renderSyslogStatus(sum);
    $("#sl-codes").innerHTML = sum.codes.length
      ? `<span class="muted small">За 24 ч:</span> ` + sum.codes.slice(0, 14).map((c) => `<button type="button" class="chip sev-${c.severity} ${code === c.code ? "on" : ""}" data-code="${esc(c.code)}">${esc(c.code)} <b>${c.cnt}</b></button>`).join("")
        + (code ? ` <button type="button" class="chip" data-code="">✕ сбросить</button>` : "")
      : "";
    $("#sl-empty").classList.toggle("hidden", rows.length > 0);
    $("#sl-list").innerHTML = rows.map((m) => `<li>
      <span class="time">${esc(m.iso)}</span>
      <span><span class="tag sev-tag sev-${m.severity}">${esc(SEVERITY_LABELS[m.severity] || m.severity)}</span></span>
      <span class="msg"><code class="code">${esc(m.code || "—")}</code> ${routerTag(m.router)}${m.router ? "" : `<span class="tag muted">${esc(m.source_ip)}</span> `}${esc(m.text)}</span></li>`).join("");
  } catch (err) { toast(err.message, true); }
}

function renderSyslogStatus(sum) {
  const r = sum.receiver;
  const serverIp = sum.server_ips.find((a) => a.startsWith("10.")) || sum.server_ips[0] || "<IP сервера>";
  let html;
  if (!r.enabled) {
    html = `<p><b>Приём журнала роутера выключен.</b> ${isAdmin() ? `Включите его в <a href="#/settings" class="link">настройках</a> и перезапустите сервер.` : ""}</p>`;
  } else if (r.error) {
    html = `<p class="error-text"><b>Приём не работает:</b> ${esc(r.error)}</p>`;
  } else if (!sum.sources.length) {
    html = `<p><b>Сервер слушает UDP ${r.port}, но сообщений от роутера ещё не было.</b> Чтобы роутер отправлял журнал и сюда (текущий адрес <code>logging host</code> останется), выполните на нём:</p>
      <pre class="commands">configure terminal
 logging host ${esc(serverIp)}
end
write memory</pre>
      <p class="muted small">На сервере должен быть открыт входящий UDP ${r.port} — его открывает Install-Server.ps1 начиная с версии 4.3.</p>`;
  } else {
    html = `<p class="small"><span class="status-dot ok"></span>Приём идёт на UDP ${r.port}. ` + sum.sources.map((s) =>
      `${esc(s.router ? (S.routerNames[s.router] || s.router) : s.source_ip)}: последнее сообщение ${esc(ago(s.last_ts))}, всего ${fmtNum(s.cnt)}`).join("; ") + `.</p>`;
  }
  $("#sl-status").innerHTML = html;
}

// ---------------------------------------------------------------- wiring
function wire() {
  window.addEventListener("hashchange", route);

  $("#refresh-btn").onclick = async () => {
    try { await api("POST", "/api/refresh"); toast("Опрос устройств запущен"); setTimeout(pollState, 2500); setTimeout(() => VIEWS[S.view].load(), 3500); }
    catch (err) { toast(err.message, true); }
  };
  $("#logout").onclick = async () => { await api("POST", "/api/auth/logout").catch(() => {}); showAuth(); };

  const applyTheme = (t) => { if (t) document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme; };
  try { applyTheme(localStorage.getItem("vpnmon-theme")); } catch {}
  $("#theme-toggle").onclick = () => {
    const dark = document.documentElement.dataset.theme
      ? document.documentElement.dataset.theme === "dark"
      : matchMedia("(prefers-color-scheme: dark)").matches;
    const t = dark ? "light" : "dark";
    applyTheme(t);
    try { localStorage.setItem("vpnmon-theme", t); } catch {}
    if (S.view === "overview") loadConcurrency();
  };

  // overview
  bindSeg("conc-range", () => { concDays = +segValue("conc-range", "days"); loadConcurrency(); });
  let resizeT;
  window.addEventListener("resize", () => {
    clearTimeout(resizeT);
    resizeT = setTimeout(() => S.state && S.view === "overview" && loadConcurrency(), 200);
  });

  // sessions
  $("#s-search").oninput = renderSessions;
  bindSeg("s-router", renderSessions);
  bindSort($("#s-table"), S.sessSort, renderSessions);
  $("#s-table tbody").onclick = (e) => {
    const tr = e.target.closest("tr");
    if (!tr) return;
    const s = S.state.sessions[+tr.dataset.i];
    const user = e.target.closest("[data-user]");
    if (user) { e.preventDefault(); openUser(user.dataset.user); return; }
    const act = e.target.closest("[data-act]");
    if (act && s) sessionAction(act.dataset.act, s);
  };

  // audit
  bindSeg("a-period", loadAudit);
  bindSeg("a-filter", renderAudit);
  $("#a-search").oninput = renderAudit;
  bindSort($("#a-table"), S.auditSort, renderAudit);
  $("#a-table tbody").onclick = (e) => {
    const cb = e.target.closest("[data-sel]");
    if (cb) {
      cb.checked ? S.auditSel.add(cb.dataset.sel) : S.auditSel.delete(cb.dataset.sel);
      cb.closest("tr").classList.toggle("selected", cb.checked);
      updateSelBar();
      return;
    }
    if (e.target.closest(".chk")) return;
    const tr = e.target.closest("tr[data-user]");
    if (tr) openUser(tr.dataset.user);
  };
  $("#a-all").onchange = (e) => {
    $$("#a-table tbody [data-sel]").forEach((cb) => { e.target.checked ? S.auditSel.add(cb.dataset.sel) : S.auditSel.delete(cb.dataset.sel); });
    renderAudit();
  };
  $("#a-copy").onclick = () => copyText([...S.auditSel].join("\n"), `Скопировано логинов: ${S.auditSel.size}`);
  $("#a-remove").onclick = async () => {
    const list = [...S.auditSel];
    const ok = await modal({
      title: `Убрать ${list.length} из списка?`,
      html: `<p>Логины пропадут из аудита (история сессий сохранится). На устройстве Cisco ничего не меняется.</p><pre>${esc(list.join(", "))}</pre>`,
      actions: [{ label: "Убрать", cls: "danger solid", value: true }],
    });
    if (!ok) return;
    try { const r = await api("POST", "/api/users/remove", { logins: list }); toast(`Убрано: ${r.removed}`); S.auditSel.clear(); loadAudit(); }
    catch (err) { toast(err.message, true); }
  };
  $("#a-import").onclick = async () => {
    const ok = await modal({
      title: "Импорт логинов",
      html: `<p class="muted small">Логины через запятую, пробел или с новой строки — например, выгрузка из AD. Они появятся в аудите, даже если ещё ни разу не подключались.</p><textarea id="imp-text" placeholder="ivanov&#10;petrov"></textarea>`,
      actions: [{ label: "Импортировать", cls: "primary", value: "go" }],
    });
    if (ok !== "go") return;
    const logins = ($("#imp-text")?.value || "").split(/[\s,;]+/).filter(Boolean);
    try { const r = await api("POST", "/api/users/import", { logins }); toast(`Добавлено: ${r.added}`); loadAudit(); }
    catch (err) { toast(err.message, true); }
  };

  // accounts cleanup
  $("#c-apply").onclick = () => loadCleanup($("#c-days").value);
  $("#c-days").addEventListener("keydown", (e) => { if (e.key === "Enter") loadCleanup($("#c-days").value); });
  $("#c-sync").onclick = async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    try {
      const r = await api("POST", "/api/users/sync");
      const errors = r.routers.filter((x) => x.error);
      const gone = r.removed ? `, удалено: ${r.removed} (${r.removed_logins.slice(0, 10).join(", ")}${r.removed > 10 ? "…" : ""})` : "";
      toast(`Учёток в конфигах: ${r.found}, новых: ${r.added}${gone}${errors.length ? `. Ошибки: ${errors.map((x) => x.name).join(", ")}` : ""}`, errors.length > 0);
      loadCleanup($("#c-days").value);
    } catch (err) { toast(err.message, true); }
    finally { b.disabled = false; }
  };
  $("#c-exclude-save").onclick = async () => {
    try {
      await api("POST", "/api/settings", { cleanup_exclude: $("#c-exclude").value, cleanup_idle_days: Number($("#c-days").value) });
      toast("Исключения сохранены");
      loadCleanup($("#c-days").value);
    } catch (err) { toast(err.message, true); }
  };

  // employee directory
  bindSeg("p-filter", renderPeople);
  $("#p-search").oninput = renderPeople;
  bindSort($("#p-table"), S.peopleSort, renderPeople);
  $("#p-import").onclick = importPeople;
  $("#p-table tbody").onclick = (e) => {
    const tr = e.target.closest("tr[data-login]");
    if (!tr) return;
    const entry = S.people.find((x) => x.login === tr.dataset.login);
    if (e.target.closest("[data-pedit]") || isAdmin()) { if (isAdmin()) editPerson(entry); return; }
    openUser(entry.login);
  };

  // router configuration
  bindSeg("cfg-router", renderConfigs);
  $("#cfg-table tbody").onclick = (e) => {
    const tr = e.target.closest("tr[data-cfg]");
    if (tr) showConfig(+tr.dataset.cfg);
  };
  $("#cfg-backup").onclick = async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    toast("Чтение конфигурации с роутера…");
    try {
      const r = await api("POST", "/api/configs/backup", {});
      toast(r.routers.map((x) => `${x.name}: ${x.error ? x.error : x.changed ? `сохранена новая версия${x.added || x.removed ? ` (+${x.added} −${x.removed})` : ""}` : "изменений нет"}`).join("; "),
        r.routers.some((x) => x.error));
      loadConfigs();
    } catch (err) { toast(err.message, true); }
    finally { b.disabled = false; }
  };

  // drawer
  $$("#drawer [data-close]").forEach((el) => el.onclick = closeDrawer);

  // events
  bindSeg("e-type", loadEvents);
  $("#e-search").oninput = () => { clearTimeout(eventsTimer); eventsTimer = setTimeout(loadEvents, 250); };

  // router syslog
  bindSeg("sl-kind", loadSyslog);
  bindSeg("sl-sev", loadSyslog);
  $("#sl-noise").onchange = loadSyslog;
  $("#sl-search").oninput = () => { clearTimeout(syslogTimer); syslogTimer = setTimeout(loadSyslog, 250); };
  $("#sl-codes").onclick = (e) => {
    const b = e.target.closest("[data-code]");
    if (!b) return;
    S.syslogCode = b.dataset.code;
    loadSyslog();
  };

  // panel users
  $("#u-add").onclick = () => editWebUser({});
  $("#u-table tbody").onclick = async (e) => {
    const ed = e.target.closest("[data-uedit]");
    const del = e.target.closest("[data-udel]");
    if (ed) {
      const u = webUsersCache.find((x) => x.login === ed.dataset.uedit);
      await editWebUser(u);
    }
    if (del) {
      const ok = await modal({ title: `Удалить пользователя ${del.dataset.udel}?`, html: "<p>Он сразу потеряет доступ к панели.</p>",
        actions: [{ label: "Удалить", cls: "danger solid", value: true }] });
      if (!ok) return;
      try { await api("POST", "/api/web-users/delete", { login: del.dataset.udel }); toast("Пользователь удалён"); loadWebUsers(); }
      catch (err) { toast(err.message, true); }
    }
  };

  // settings
  $("#settings-form").onsubmit = saveSettings;
  bindGeo();
  $("#r-add").onclick = () => editRouter({});
  $("#r-table tbody").onclick = (e) => {
    const edit = e.target.closest("[data-edit]");
    const del = e.target.closest("[data-del]");
    const r = routersCache.find((x) => x.id === (edit || del)?.dataset[edit ? "edit" : "del"]);
    if (r && edit) editRouter(r);
    if (r && del) deleteRouter(r);
  };
  $("#tg-test").onclick = async () => {
    try { await api("POST", "/api/telegram/test"); toast("Тестовое сообщение отправлено"); }
    catch (err) { toast(err.message, true); }
  };
  $("#report-preview").onclick = async () => {
    try {
      const r = await api("GET", "/api/report/preview");
      modal({ title: "Еженедельный отчёт — предпросмотр", html: `<pre class="report">${esc(r.text)}</pre>${r.telegram_ready ? "" : `<p class="muted small">Чтобы отчёт отправлялся, укажите токен бота и chat_id и сохраните настройки.</p>`}`, wide: true });
    } catch (err) { toast(err.message, true); }
  };
  $("#report-send").onclick = async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    try { await api("POST", "/api/report/send"); toast("Отчёт отправлен в Telegram"); }
    catch (err) { toast(err.message, true); }
    finally { b.disabled = false; }
  };
  $("#restart").onclick = async () => {
    const ok = await modal({
      title: "Перезапустить сервер?",
      html: "<p>Сбор данных прервётся на несколько секунд. Если адрес панели меняется, откройте её по новому адресу.</p>",
      actions: [{ label: "Перезапустить", cls: "primary", value: true }],
    });
    if (!ok) return;
    const info = await api("GET", "/api/server/info").catch(() => null);
    await api("POST", "/api/server/restart").catch(() => {});
    clearInterval(S.pollTimer);
    setCollector("starting", "Перезапуск…");
    const target = info ? `${info.configured.web_https ? "https" : "http"}://${location.hostname}:${info.configured.web_port}/#/settings` : location.href;
    toast("Сервер перезапускается…");
    setTimeout(() => { location.href = target; }, 4000);
  };
  $("#update-check").onclick = async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    try {
      const u = await api("POST", "/api/update/check");
      renderUpdate({ ...u, enabled: true });
      toast(u.available ? `Доступна версия ${u.latest.version}` : "Установлена последняя версия");
      pollState();
    } catch (err) { toast(err.message, true); }
    finally { b.disabled = false; }
  };
  $("#backup-now").onclick = async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    try { const r = await api("POST", "/api/backup"); renderBackups(r.backups); toast(`Копия создана: ${r.name}`); }
    catch (err) { toast(err.message, true); }
    finally { b.disabled = false; }
  };
  $("#pw-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try { await api("POST", "/api/auth/password", { current: f.current.value, new: f.new.value }); f.reset(); toast("Пароль панели изменён"); }
    catch (err) { toast(err.message, true); }
  };
  $("#shutdown").onclick = async () => {
    const ok = await modal({
      title: "Остановить сервер?",
      html: "<p>Сбор статистики прекратится, пока сервер не будет запущен снова (Start-Server.bat или автозапуск).</p>",
      actions: [{ label: "Остановить", cls: "danger solid", value: true }],
    });
    if (!ok) return;
    await api("POST", "/api/server/shutdown").catch(() => {});
    clearInterval(S.pollTimer);
    setCollector("error", "Сервер остановлен");
    toast("Сервер остановлен");
  };

  // keyboard
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { closeDrawer(); $("#modal").classList.add("hidden"); }
    if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
      e.preventDefault();
      if (S.view !== "sessions") location.hash = "#/sessions";
      setTimeout(() => $("#s-search").focus(), 0);
    }
  });
}

wire();
api("GET", "/api/auth/status")
  .then((st) => (st.authenticated ? start() : showAuth()))
  .catch(() => { document.body.textContent = "Сервер недоступен."; });
