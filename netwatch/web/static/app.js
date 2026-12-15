// NetWatch panel. Network data is only ever written with textContent / text nodes, never parsed as HTML.
"use strict";

const REFRESH_MS = 2000;
const PACKET_LIMIT = 200;
const PACKET_PAGE = 25;           // rows shown at first and added by "Mostrar más" (no nested scroll)
const PPS_WINDOW = 60;           // seconds shown in the traffic chart
const LOCAL_CHART = "/static/chart.umd.min.js";  // fallback when the CDN is unreachable

// Protocol palette from the Fluent blue scale, alternating light/dark so neighbouring slices separate;
// every step keeps >= 3:1 on the card surface (#1e1e24). Fixed order, never cycled.
const PROTOCOL_COLORS = { ARP: "#b8862f", DNS: "#f4e2b8", HTTP: "#d4a24c", HTTPS: "#7fb7ae" };
const CHART_PROTOCOLS = ["ARP", "DNS", "HTTP", "HTTPS"];
const OTHER_COLOR = "#6b7682";
const ACCENT = "#d4a24c";  // --theme-primary (dorado): línea de tráfico
const ACCENT_FILL_TOP = "rgba(212,162,76,0.32)";   // dorado
const ACCENT_FILL_BOTTOM = "rgba(212,162,76,0.01)";  // se desvanece al fondo
const SURFACE = "#131a21";
const MONO = '"JetBrains Mono", "Fira Code", ui-monospace, Consolas, monospace';

const ALERT_TYPES = {
  ARP_SPOOFING: { label: "ARP SPOOFING", tone: "tone-red", group: "arp" },
  MITM: { label: "MITM", tone: "tone-red", group: "arp" },
  PORT_SCAN: { label: "PORT SCAN", tone: "tone-amber", group: "scan" },
  CLEARTEXT_CREDENTIALS: { label: "CREDENCIALES", tone: "tone-red", group: "creds" },
};
const SEVERITY = {
  "crítica": { label: "CRÍTICA", tone: "tone-critical" },
  alta: { label: "ALTA", tone: "tone-orange" },
};
const TCP_FLAGS = { F: "FIN", S: "SYN", R: "RST", P: "PSH", A: "ACK", U: "URG", E: "ECE", C: "CWR" };
const CRED_SCHEME = { FTP: "ftp", POP3: "pop3", "HTTP Basic": "http", "HTTP POST": "http" };
const CRED_COLOR = { FTP: OTHER_COLOR, POP3: OTHER_COLOR, "HTTP Basic": PROTOCOL_COLORS.HTTP, "HTTP POST": PROTOCOL_COLORS.HTTP };
const HIDDEN_PASSWORD = "••••••••";

// Short definitions shown by the "?" buttons, written for people without a networking background.
const GLOSSARY = {
  interfaz: { title: "Interfaz de red", text: "Es la conexión por la que NetWatch escucha: el Wi-Fi, el cable Ethernet o «loopback» " +
    "(el tráfico del propio equipo consigo mismo). Las marcadas «(laboratorio)» están dentro de las subredes declaradas." },
  subred: { title: "Subred permitida", text: "Es el rango de direcciones de su red de laboratorio. «192.168.56.0/24» significa " +
    "«todas las direcciones de 192.168.56.0 a 192.168.56.255». NetWatch ignora el tráfico de cualquier otra red, para no analizar redes ajenas." },
  gateway: { title: "Gateway (router)", text: "Es el equipo por el que la red sale a internet o a otras redes. Si un atacante se hace " +
    "pasar por el gateway, todo lo que sale de la red puede pasar por sus manos; por eso ese caso se marca como crítico." },
  paquetes: { title: "Paquetes y pps", text: "Un paquete es la unidad mínima en que viaja la información por una red, como un sobre " +
    "con un trozo del mensaje. «pps» son paquetes por segundo: cuánto tráfico pasa cada segundo. «Descartados» son paquetes de redes " +
    "no declaradas, que NetWatch no analiza." },
  dispositivos: { title: "Dispositivos (IP y MAC)", text: "Cada equipo tiene una dirección IP, que es como su dirección postal dentro " +
    "de la red, y una dirección MAC, que identifica a su tarjeta de red. Aquí se cuentan los equipos distintos vistos en la red de laboratorio." },
  alertas: { title: "Alertas de seguridad", text: "Avisos que NetWatch genera al ver señales de ataque: ARP spoofing y MITM (alguien intenta " +
    "ponerse en medio de las comunicaciones), Port Scan (alguien explora los servicios de un equipo) y contraseñas enviadas sin cifrar." },
  credenciales: { title: "Credenciales en texto plano", text: "Usuarios y contraseñas que viajaron sin cifrar, es decir, legibles por " +
    "cualquiera que escuche la red. Pasa con protocolos antiguos como FTP, POP3 o HTTP; con HTTPS la contraseña viaja cifrada. " +
    "NetWatch nunca guarda la contraseña completa." },
  trafico: { title: "Tráfico en tiempo real", text: "Cada punto de la línea indica cuántos paquetes pasaron en ese segundo. Una red tranquila " +
    "muestra una línea baja y estable; los picos bruscos indican mucha actividad de golpe, como una descarga grande o un escaneo." },
  protocolo: { title: "Protocolo", text: "Es el «idioma» que usan dos equipos para comunicarse: ARP para encontrarse dentro de la red local, " +
    "DNS para traducir nombres como «google.com» en direcciones, HTTP para páginas web y HTTPS para páginas web cifradas. " +
    "«Otros» agrupa el resto (FTP, POP3, TCP…)." },
  puerto: { title: "Puerto", text: "Es un número que indica a qué servicio de un equipo va dirigido el tráfico, como el número de puerta " +
    "de un edificio: 80 es web (HTTP), 443 web cifrada (HTTPS), 21 FTP y 110 correo POP3." },
  arp: { title: "ARP spoofing", text: "ARP es el sistema con el que los equipos preguntan «¿quién tiene esta dirección IP?». En un ARP " +
    "spoofing, un atacante responde con mentiras («esa IP soy yo») para que el tráfico le llegue a él. La señal típica: una misma IP " +
    "aparece con varias MAC." },
  oui: { title: "Fabricante (OUI)", text: "Los primeros caracteres de una MAC identifican al fabricante de la tarjeta de red (por ejemplo " +
    "Intel o Apple). «Administrada localmente» indica una MAC asignada por software, como en máquinas virtuales o móviles con MAC " +
    "aleatoria; no es sospechoso por sí solo." },
  estado: { title: "Estado", text: "NORMAL: la IP tiene una sola MAC. POSIBLE ARP SPOOFING: la misma IP aparece con varias MAC, señal de " +
    "que alguien la está suplantando. MAC EN VARIAS IPs: un mismo equipo usa varias direcciones; puede ser un router o un atacante." },
  conversaciones: { title: "Conversaciones", text: "Pares de equipos que se comunicaron entre sí, ordenados por la cantidad de tráfico " +
    "que intercambiaron. A los que más hablan se les llama «top talkers». Una conversación inesperada o muy grande merece revisión." },
  tipos: { title: "Tipos de alerta", text: "ARP SPOOFING: un equipo se hace pasar por otro. MITM (man-in-the-middle): un atacante se " +
    "coloca en medio de una comunicación para verla o modificarla. PORT SCAN: alguien prueba muchos puertos para descubrir servicios " +
    "abiertos. CREDENCIALES: una contraseña viajó sin cifrar." },
  severidad: { title: "Severidad", text: "CRÍTICA: posible ataque en curso que puede comprometer la red; requiere atención inmediata. " +
    "ALTA: actividad peligrosa o un riesgo que conviene revisar." },
};

const SVG_NS = "http://www.w3.org/2000/svg";
const ICONS = {
  eye: ["M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z", "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z"],
  eyeOff: ["M9.9 9.9a3 3 0 1 0 4.2 4.2", "M10.7 5.1A10.4 10.4 0 0 1 12 5c7 0 10 7 10 7a13 13 0 0 1-1.7 2.7",
    "M6.6 6.6A13.5 13.5 0 0 0 2 12s3 7 10 7a9.7 9.7 0 0 0 5.4-1.6", "M2 2l20 20"],
  alert: ["m21.7 18-8-14a2 2 0 0 0-3.5 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.7-3", "M12 9v4", "M12 17h.01"],
  shieldCheck: ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z", "m9 12 2 2 4-4"],
  shieldAlert: ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z", "M12 8v4", "M12 16h.01"],
  info: ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "M12 16v-4", "M12 8h.01"],
};

// Overall network state shown in plain language at the top (status colors always come with an icon and a label).
const VERDICT_STYLE = {
  empty: { label: "Sin datos", badge: "tone-slate", icon: ICONS.info,
    tone: "bg-neutral-400/10 text-muted ring-neutral-400/25", card: "v-empty" },
  ok: { label: "Sin riesgos", badge: "tone-ok", icon: ICONS.shieldCheck,
    tone: "bg-theme-darker/70 text-theme-primary ring-theme-primary/50", card: "v-ok" },
  warning: { label: "Atención", badge: "tone-amber", icon: ICONS.alert,
    tone: "bg-amber-500/15 text-amber-300 ring-amber-400/40", card: "v-warn" },
  critical: { label: "Peligro", badge: "tone-critical", icon: ICONS.shieldAlert,
    tone: "bg-red-500/20 text-red-300 ring-red-400/45", card: "v-crit" },
};
const FINDING_ICON = {
  critical: { paths: ICONS.shieldAlert, tone: "bg-red-500/15 text-red-300 ring-red-400/40" },
  warning: { paths: ICONS.alert, tone: "bg-amber-500/15 text-amber-300 ring-amber-400/40" },
};

const $ = (id) => document.getElementById(id);
const state = {
  refreshing: false, sid: null, charts: null, packets: [], alerts: [], creds: [],
  revealed: new Set(), filterTimer: null, ifaceChosen: false, packetsShown: PACKET_PAGE,
};

// ---------- DOM helpers (text only) ----------

function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : String(child));  // strings become text nodes
  }
  return node;
}

function icon(paths, className = "size-4") {
  const svg = document.createElementNS(SVG_NS, "svg");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2",
    "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", class: className })) {
    svg.setAttribute(k, v);
  }
  for (const d of paths) {
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", d);
    svg.append(path);
  }
  return svg;
}

function badge(text, tone, ...extra) {
  return el("span", `badge ${tone}`, ...extra, text);
}

function protoBadge(name, color) {
  const dot = el("span", "dot");
  dot.style.backgroundColor = color || PROTOCOL_COLORS[name] || OTHER_COLOR;
  return el("span", "proto", dot, name);
}

function option(value, text) {
  const opt = el("option", null, text);
  opt.value = value;
  return opt;
}

// Fill a <tbody>; `build(row)` returns the cells of one row. Shows an empty state when there are no rows.
function fillTable(tbodyId, rows, build, empty, rowClass) {
  const tbody = $(tbodyId);
  const columns = tbody.closest("table").querySelectorAll("thead th").length;
  const trs = rows.map((row) => {
    const tr = el("tr", rowClass ? rowClass(row) : "");
    tr.append(...build(row));
    return tr;
  });
  if (trs.length === 0) {
    const td = el("td", "empty-cell", el("span", "block text-muted", empty.text),
      empty.hint ? el("span", "mt-1.5 block text-sm text-subtle", empty.hint) : null);
    td.colSpan = columns;
    trs.push(el("tr", null, td));
  }
  tbody.replaceChildren(...trs);
}

const td = (className, ...children) => el("td", `td ${className || ""}`, ...children);

// ---------- formatting ----------

const pad = (n, w = 2) => String(n).padStart(w, "0");
const numberFormat = new Intl.NumberFormat("es");
const fmtNum = (n) => numberFormat.format(n || 0);

function fmtDateTime(ts) {
  if (ts === null || ts === undefined) return "—";
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function fmtClock(ts, withMs = false) {
  const d = new Date(ts * 1000);
  const base = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return withMs ? `${base}.${pad(d.getMilliseconds(), 3)}` : base;
}

function fmtBytes(bytes) {
  if (bytes < 1024) return `${fmtNum(bytes)} B`;
  const units = ["KB", "MB", "GB"];
  let value = bytes / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) { value /= 1024; i++; }
  return `${value.toLocaleString("es", { maximumFractionDigits: 1 })} ${units[i]}`;
}

const fmtPct = (part, whole) => (whole ? (part / whole) * 100 : 0).toLocaleString("es", { maximumFractionDigits: 1 });

function ipKey(ip) {
  const parts = String(ip).split(".");
  return parts.length === 4 ? parts.reduce((acc, p) => acc * 256 + Number(p), 0) : Number.MAX_SAFE_INTEGER;
}

// ---------- API ----------

async function api(path, options = {}) {
  const res = await fetch(path, options);
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || `Error HTTP ${res.status}`);
  return body;
}

function postJSON(path, data) {
  return api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });
}

let toastTimer = null;
function showMessage(text, kind = "ok") {
  const tones = {
    ok: "border-theme-secondary/50 bg-theme-darker text-theme-light",
    error: "border-red-500/50 bg-red-950 text-red-100",
    info: "border-line-strong bg-raised text-fg",
  };
  const box = $("message");
  box.textContent = text;
  box.className = "toast pointer-events-none fixed right-4 bottom-4 z-[60] max-w-sm rounded-xl border px-4 py-3 text-[15px] " +
    `shadow-[0_16px_40px_-8px_rgba(0,0,0,0.6)] ${tones[kind]}`;
  box.dataset.open = "true";  // CSS transitions it in and out (style.css, .toast)
  clearTimeout(toastTimer);
  if (kind !== "info") toastTimer = setTimeout(() => { box.dataset.open = "false"; }, kind === "error" ? 7000 : 4000);
}

// ---------- charts ----------

function loadScript(src) {
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = src;
    script.onload = resolve;
    script.onerror = reject;
    document.head.append(script);
  });
}

async function ensureChart() {
  if (window.Chart) return true;
  try {
    await loadScript(LOCAL_CHART);
  } catch {
    return false;
  }
  return Boolean(window.Chart);
}

function tooltip(callbacks) {
  return {
    backgroundColor: "#212c36", borderColor: "#3e4c59", borderWidth: 1, cornerRadius: 8, padding: 10,
    titleColor: "#f3eee6", bodyColor: "#d6d1c7", titleFont: { family: MONO, weight: "600" }, displayColors: false,
    callbacks,
  };
}

function initCharts() {
  const C = window.Chart;
  C.defaults.color = "#a8a49b";
  C.defaults.font.family = getComputedStyle(document.body).fontFamily;
  C.defaults.font.size = 11;
  C.defaults.borderColor = "rgba(255,255,255,0.06)";

  const crosshair = {
    id: "crosshair",
    afterDatasetsDraw(chart) {
      const active = chart.tooltip && chart.tooltip.getActiveElements();
      if (!active || active.length === 0) return;
      const { ctx, chartArea } = chart;
      ctx.save();
      ctx.strokeStyle = "rgba(255,255,255,0.25)";
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(active[0].element.x, chartArea.top);
      ctx.lineTo(active[0].element.x, chartArea.bottom);
      ctx.stroke();
      ctx.restore();
    },
  };

  const pps = new C($("pps-chart"), {
    type: "line",
    data: {
      labels: [],
      datasets: [{
        label: "Paquetes/s", data: [], borderColor: ACCENT, borderWidth: 2, tension: 0, fill: true,  // straight segments: peaks stay sharp
        pointRadius: 0, pointHoverRadius: 4, pointHoverBackgroundColor: ACCENT, pointHoverBorderColor: SURFACE,
        pointHoverBorderWidth: 2,
        backgroundColor(context) {
          const { chart } = context;
          if (!chart.chartArea) return "rgba(212,162,76,0.15)";
          const g = chart.ctx.createLinearGradient(0, chart.chartArea.top, 0, chart.chartArea.bottom);
          g.addColorStop(0, ACCENT_FILL_TOP);
          g.addColorStop(1, ACCENT_FILL_BOTTOM);
          return g;
        },
      }],
    },
    options: {
      animation: false, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
      plugins: {
        legend: { display: false },
        tooltip: tooltip({ label: (item) => `${fmtNum(item.parsed.y)} paquetes/s` }),
      },
      scales: {
        x: { grid: { display: false }, border: { color: "#33404c" },
          ticks: { maxTicksLimit: 7, maxRotation: 0, font: { family: MONO, size: 10 } } },
        y: { beginAtZero: true, border: { display: false }, grid: { color: "rgba(255,255,255,0.06)" },
          ticks: { precision: 0, maxTicksLimit: 5 } },
      },
    },
    plugins: [crosshair],
  });

  const centerTotal = {
    id: "centerTotal",
    afterDraw(chart) {
      const total = chart.data.datasets[0].data.reduce((a, b) => a + b, 0);
      const arc = chart.getDatasetMeta(0).data[0];
      if (!total || !arc) return;
      const { ctx } = chart;
      const family = C.defaults.font.family;
      ctx.save();
      ctx.textAlign = "center";
      ctx.fillStyle = "#f3eee6";
      ctx.font = `600 22px "Literata", Georgia, serif`;
      ctx.fillText(fmtNum(total), arc.x, arc.y + 2);
      ctx.fillStyle = "#8f9091";
      ctx.font = `500 11px ${family}`;
      ctx.fillText("paquetes", arc.x, arc.y + 20);
      ctx.restore();
    },
  };

  const proto = new C($("proto-chart"), {
    type: "doughnut",
    data: { labels: [], datasets: [{ data: [], backgroundColor: [], borderColor: SURFACE, borderWidth: 2, hoverOffset: 4 }] },
    options: {
      animation: false, maintainAspectRatio: false, cutout: "72%",
      plugins: {
        legend: { display: false },
        tooltip: tooltip({
          label: (item) => {
            const total = item.dataset.data.reduce((a, b) => a + b, 0);
            return `${item.label}: ${fmtNum(item.parsed)} (${fmtPct(item.parsed, total)} %)`;
          },
          afterLabel: (item) => (item.label === "Otros" ? state.otherDetail : ""),
        }),
      },
    },
    plugins: [centerTotal],
  });
  return { pps, proto };
}

function ppsSeries(rows, live) {
  if (rows.length === 0) return { labels: [], data: [] };
  const counts = new Map(rows.map((r) => [r.second, r.packets]));
  const last = rows[rows.length - 1].second;
  const end = live ? Math.max(Math.floor(Date.now() / 1000) - 1, last) : last;
  const labels = [];
  const data = [];
  for (let s = end - PPS_WINDOW + 1; s <= end; s++) {
    labels.push(fmtClock(s));
    data.push(counts.get(s) || 0);
  }
  return { labels, data };
}

function protocolSlices(protocols) {
  const slices = CHART_PROTOCOLS.map((p) => ({ name: p, value: protocols[p] || 0, color: PROTOCOL_COLORS[p] }));
  const others = Object.entries(protocols).filter(([p]) => !CHART_PROTOCOLS.includes(p));
  slices.push({
    name: "Otros", color: OTHER_COLOR, value: others.reduce((sum, [, n]) => sum + n, 0),
    detail: others.map(([p, n]) => `${p} ${fmtNum(n)}`).join(" · "),
  });
  return slices;
}

function updateCharts(stats, live) {
  const series = ppsSeries(stats.packets_per_second, live);
  const slices = protocolSlices(stats.protocols);
  const total = slices.reduce((sum, s) => sum + s.value, 0);
  state.otherDetail = slices[slices.length - 1].detail;

  $("pps-empty").classList.toggle("hidden", series.data.length > 0 || !state.charts);
  $("proto-empty").classList.toggle("hidden", total > 0 || !state.charts);
  if (state.charts) {
    const { pps, proto } = state.charts;
    pps.data.labels = series.labels;
    pps.data.datasets[0].data = series.data;
    pps.update("none");
    proto.data.labels = slices.map((s) => s.name);
    proto.data.datasets[0].data = slices.map((s) => s.value);
    proto.data.datasets[0].backgroundColor = slices.map((s) => s.color);
    proto.update("none");
  }

  $("proto-legend").replaceChildren(...slices.map((s) => {
    const dot = el("span", "dot mt-1.5");
    dot.style.backgroundColor = s.color;
    const name = el("span", "min-w-0 flex-1",
      el("span", "font-medium text-neutral-200", s.name),
      s.detail ? el("span", "block truncate text-xs text-subtle", s.detail) : null);
    const figure = el("span", "text-right tabular-nums",
      el("span", "font-semibold text-neutral-100", `${fmtPct(s.value, total)} %`),
      el("span", "block text-xs text-subtle", fmtNum(s.value)));
    return el("li", `flex items-start gap-2.5${s.value ? "" : " opacity-40"}`, dot, name, figure);
  }));

  const ppsBadge = $("pps-badge");
  if (live) {
    ppsBadge.className = "badge tone-ok";
    ppsBadge.replaceChildren(el("span", "dot bg-theme-tertiary"), "EN VIVO");
  } else {
    ppsBadge.className = "badge tone-slate";
    ppsBadge.replaceChildren(series.data.length ? "ARCHIVO .PCAP" : "SIN DATOS");
  }
  $("pps-sub").textContent = live ? "Paquetes por segundo · últimos 60 s"
    : "Paquetes por segundo · últimos 60 s de la captura (hora de cada paquete)";
  return series;
}

// ---------- status, settings, capture ----------

function renderStatus(status) {
  $("accept-warning").checked = status.warning_accepted;
  const running = status.capture.running;

  const text = running ? `Capturando en ${status.capture.iface} · ${status.networks.join(", ")}`
    : status.privileges ? "En espera" : "En espera · sin privilegios de captura";
  $("capture-state-text").textContent = text;
  $("capture-state").title = text;
  $("status-ping").classList.toggle("hidden", !running);
  $("status-dot").className = "relative inline-flex size-2.5 rounded-full " +
    (running ? "bg-theme-tertiary" : status.privileges ? "bg-neutral-400" : "bg-amber-400");
  $("capture-state").classList.toggle("text-theme-light", running);
  $("capture-state").classList.toggle("border-theme-secondary/60", running);
  renderSetup(status);

  const blocked = !status.warning_accepted ? "Acepte el aviso de uso autorizado (barra superior) para habilitar la captura en vivo."
    : status.networks.length === 0 ? "Declare al menos una subred permitida y pulse Aplicar para habilitar la captura."
      : !status.privileges ? "Sin privilegios de captura: instale Npcap (Windows) o use sudo (macOS/Linux). " +
        "El análisis de archivos .pcap sigue disponible." : "";
  $("capture-start").disabled = running || Boolean(blocked);
  $("capture-stop").disabled = !running;
  $("control-hint").textContent = running ? "" : blocked;
  $("control-hint").classList.toggle("hidden", running || !blocked);

  const select = $("session");
  const chosen = select.value;
  select.replaceChildren(option("", "Última (automático)"), ...status.sessions.map((s) =>
    option(String(s.id), `#${s.id} · ${s.name} · ${s.source === "live" ? "en vivo" : "archivo"}`)));
  select.value = status.sessions.some((s) => String(s.id) === chosen) ? chosen : "";
  return select.value ? Number(select.value) : (status.capture.session_id || status.latest_session_id);
}

async function loadSettings() {
  const s = await api("/api/settings");
  $("networks").value = s.networks.join(", ");
  $("gateway").value = s.gateway || "";
}

async function loadInterfaces() {
  const list = await api("/api/interfaces");
  list.sort((a, b) => Number(b.in_lab) - Number(a.in_lab) || Number(Boolean(b.ip)) - Number(Boolean(a.ip)));
  const select = $("iface");
  const chosen = select.value;
  // Words, not a ★ glyph: screen readers announce a glyph as "black star".
  select.replaceChildren(...list.map((i) => option(i.name,
    `${i.name}${i.ip ? " — " + i.ip : ""}${i.in_lab ? " (laboratorio)" : ""}`)));
  // Keep the user's own choice; otherwise the first option is a lab interface when there is one.
  if (state.ifaceChosen && list.some((i) => i.name === chosen)) select.value = chosen;
}

async function saveSettings() {
  const networks = $("networks").value.split(/[\s,;]+/).map((n) => n.trim()).filter(Boolean);
  try {
    const s = await postJSON("/api/settings", { networks, gateway: $("gateway").value.trim() });
    await Promise.all([loadSettings(), loadInterfaces()]);
    showMessage(`Configuración aplicada: ${s.networks.length} subred(es) permitida(s).`);
    refresh();
  } catch (e) {
    showMessage(e.message, "error");
  }
}

// ---------- KPIs ----------

function renderKpis({ total, discarded, series, live, ipmac, alerts, creds, conflicts }) {
  $("k-packets").textContent = fmtNum(total);
  const peak = series.data.length ? Math.max(...series.data) : 0;
  $("k-pps").textContent = live ? `${fmtNum(series.data[series.data.length - 1] || 0)} pps ahora` : `${fmtNum(peak)} pps pico`;
  $("k-discarded").textContent = `${fmtNum(discarded)} descartados fuera de alcance`;

  const devices = new Set(ipmac.map((r) => r.ip)).size;
  $("k-devices").textContent = fmtNum(devices);
  const devSub = $("k-devices-sub");
  devSub.textContent = conflicts ? `${conflicts} IP con varias MAC · posible ARP spoofing` : "hosts con IP y MAC observadas";
  devSub.className = `text-sm ${conflicts ? "text-red-300" : "text-subtle"}`;

  const count = (group) => alerts.filter((a) => (ALERT_TYPES[a.type] || {}).group === group).length;
  const [arp, scan, cred] = [count("arp"), count("scan"), count("creds")];
  const attacks = arp + scan;
  $("k-alerts").textContent = fmtNum(alerts.length);
  $("k-alerts-card").classList.toggle("kpi-critical", attacks > 0);
  $("k-alerts-icon").className = `kpi-icon ${attacks ? "tone-red" : alerts.length ? "tone-amber" : "tone-ok"}`;
  const alertSub = $("k-alerts-sub");
  alertSub.textContent = alerts.length ? `ARP/MITM ${arp} · Escaneos ${scan} · Credenciales ${cred}` : "sin ataques detectados";
  alertSub.className = `text-sm ${attacks ? "text-red-300" : "text-subtle"}`;

  $("k-creds").textContent = fmtNum(creds.length);
  $("k-creds-card").classList.toggle("kpi-warn", creds.length > 0);
  $("k-creds-icon").className = `kpi-icon ${creds.length ? "tone-red" : "tone-ok"}`;
}

// ---------- plain-language summary ----------

const unique = (values) => [...new Set(values.filter(Boolean))];
const listText = (values, fallback) => (values.length ? values.join(", ") : fallback);
const alertGroup = (a) => (ALERT_TYPES[a.type] || {}).group;

function plainAlert(a) {
  const mac = a.src_mac ? ` (MAC ${a.src_mac})` : "";
  switch (a.type) {
    case "ARP_SPOOFING":
      return `Dos dispositivos distintos dicen tener la dirección ${a.src_ip}: probablemente uno de ellos${mac} se está haciendo pasar por el otro.`;
    case "MITM":
      return a.detail.includes("gateway")
        ? `Un equipo${mac} se hace pasar por el router (${a.src_ip}). Lo que ${a.dst_ip || "los demás equipos"} envíe hacia otras redes podría pasar por el atacante.`
        : `Un solo dispositivo${mac} se presenta con varias direcciones a la vez: se está colocando en medio de la comunicación entre equipos.`;
    case "PORT_SCAN":
      return `${a.src_ip} está probando muchos puertos de ${a.dst_ip || "otro equipo"} para descubrir qué servicios tiene abiertos. Suele ser el paso previo a un ataque.`;
    case "CLEARTEXT_CREDENTIALS":
      return `Alguien inició sesión desde ${a.src_ip} enviando su contraseña sin cifrar: cualquiera que escuche la red podría leerla.`;
    default:
      return "";
  }
}

function findings(alerts, creds) {
  const list = [];
  const arp = alerts.filter((a) => alertGroup(a) === "arp");
  if (arp.length) {
    const macs = unique(arp.map((a) => a.src_mac));
    const gateway = arp.some((a) => a.type === "MITM" && a.detail.includes("gateway"));
    list.push({
      level: "critical",
      title: gateway ? "Alguien se hace pasar por el router" : "Un equipo se hace pasar por otro",
      text: `El dispositivo ${macs.length ? "con MAC " + macs.join(", ") : "atacante"} envía mensajes falsos para que el tráfico de ` +
        `${listText(unique(arp.map((a) => a.dst_ip)), "otros equipos")} pase por él. Es la técnica típica de un ataque ` +
        "man-in-the-middle (MITM): podría leer o modificar lo que esos equipos envían.",
      todo: "Busque esa MAC en la pestaña «IP y MAC» y desconecte ese equipo de la red.",
    });
  }
  const scans = alerts.filter((a) => alertGroup(a) === "scan");
  if (scans.length) {
    list.push({
      level: "warning",
      title: "Alguien está explorando la red",
      text: `${listText(unique(scans.map((a) => a.src_ip)), "Un equipo")} probó muchos puertos de ` +
        `${listText(unique(scans.map((a) => a.dst_ip)), "otro equipo")}, uno tras otro, para descubrir qué servicios tiene ` +
        "abiertos (Port Scan). Suele ser el paso previo a un ataque.",
      todo: "Si nadie autorizó esta prueba, identifique ese equipo y aíslelo de la red.",
    });
  }
  if (creds.length) {
    list.push({
      level: "warning",
      title: "Contraseñas enviadas sin cifrar",
      text: `${creds.length} inicio(s) de sesión (${unique(creds.map((c) => c.protocol)).join(", ")}) viajaron sin cifrar: ` +
        "cualquiera conectado a la red podría leer el usuario y la contraseña.",
      todo: "Cambie esas contraseñas y use servicios cifrados (HTTPS, SFTP, POP3S).",
    });
  }
  return list;
}

function verdict({ hasSession, live, analyzed, devices, alerts, creds }) {
  if (!hasSession) {
    return { level: "empty", title: "Sin datos todavía", items: [],
      text: "Cargue un archivo .pcap o inicie una captura en vivo para que NetWatch analice la red." };
  }
  const items = findings(alerts, creds);
  if (items.some((f) => f.level === "critical")) {
    return { level: "critical", items, title: "Posible ataque en curso: alguien podría estar espiando la red",
      text: "NetWatch encontró señales de que alguien intenta interceptar las comunicaciones. Esto es lo que pasó, en palabras simples:" };
  }
  if (items.length) {
    return { level: "warning", items, title: "Se encontró actividad de riesgo",
      text: "No hay señales de que alguien esté interceptando la red, pero conviene revisar lo siguiente:" };
  }
  if (analyzed === 0) {
    return live
      ? { level: "empty", items, title: "Esperando tráfico…",
        text: "La captura está activa, pero todavía no llegó tráfico de las subredes declaradas." }
      : { level: "empty", items, title: "Nada que analizar en esta sesión",
        text: "Todo el tráfico de la captura pertenecía a redes no declaradas como laboratorio, así que NetWatch no lo analizó." };
  }
  return live
    ? { level: "ok", items, title: "Por ahora la red se ve normal",
      text: "NetWatch está escuchando el tráfico en vivo y todavía no ve señales de ataque ni contraseñas expuestas." }
    : { level: "ok", items, title: "Red sin ataques detectados",
      text: `Se revisaron ${fmtNum(analyzed)} paquetes de ${fmtNum(devices)} dispositivo(s) y no se encontraron señales de ataque ` +
        "ni contraseñas expuestas." };
}

function renderVerdict(input) {
  const v = verdict(input);
  const key = JSON.stringify(v);
  if (key === state.verdictKey) return;  // only touch the live region when the message really changes
  state.verdictKey = key;
  const style = VERDICT_STYLE[v.level];
  $("verdict").className = `verdict mt-8 ${style.card}`;
  const iconBox = $("verdict-icon");
  iconBox.className = `grid size-12 shrink-0 place-items-center rounded-full ring-1 ring-inset ${style.tone}`;
  iconBox.replaceChildren(icon(style.icon, "size-6"));
  const label = $("verdict-label");
  label.className = `badge ${style.badge}`;
  label.textContent = style.label;
  $("verdict-title").textContent = v.title;
  $("verdict-text").textContent = v.text;
  // Findings are rows inside the verdict (no cards nested in a card).
  const list = $("verdict-findings");
  list.classList.toggle("hidden", v.items.length === 0);
  list.replaceChildren(...v.items.map((f) => {
    const mark = el("span", `row-span-3 grid size-9 place-items-center rounded-lg ring-1 ring-inset ${FINDING_ICON[f.level].tone}`,
      icon(FINDING_ICON[f.level].paths, "size-[18px]"));
    return el("li", "verdict-finding", mark,
      el("p", "font-semibold text-fg", f.title),
      el("p", "max-w-3xl text-[15px] leading-relaxed text-muted", f.text),
      el("p", "text-[15px] text-muted", el("span", "font-semibold text-theme-tertiary", "Qué hacer: "), f.todo));
  }));
}

// First-run checklist in the hero: each step turns into a check once it is done.
function renderSetup(status) {
  const steps = { "setup-net": status.networks.length > 0, "setup-legal": status.warning_accepted,
    "setup-data": status.sessions.length > 0 };
  for (const [id, done] of Object.entries(steps)) {
    const step = $(id);
    step.dataset.done = String(done);
    step.querySelector(".step-state").textContent = done ? "completado" : "pendiente";
  }
}

function setCount(id, value, alert = false) {
  const node = $(id);
  node.textContent = fmtNum(value);
  node.className = `tab-count${alert ? " tab-count-alert" : ""}`;
}

// ---------- tables ----------

function packetInfo(p) {
  if (p.protocol === "ARP") return `${p.src_mac || "?"} → ${p.dst_mac || "?"}`;
  if (p.tcp_flags) return `TCP ${[...p.tcp_flags].map((f) => TCP_FLAGS[f] || f).join(", ")}`;
  return p.src_mac ? `MAC ${p.src_mac}` : "";
}

function ports(p) {
  if (p.sport === null && p.dport === null) return "—";
  return `${p.sport ?? "—"} → ${p.dport ?? "—"}`;
}

function renderPackets(rows) {
  const shown = Math.min(rows.length, state.packetsShown);
  const more = $("packets-more");
  more.classList.toggle("hidden", shown >= rows.length);
  more.textContent = `Mostrar ${Math.min(PACKET_PAGE, rows.length - shown)} más`;
  $("packets-note").textContent = rows.length === 0 ? ""
    : `Mostrando ${fmtNum(shown)} de los ${fmtNum(rows.length)} paquetes más recientes que coinciden con los filtros.`;
  fillTable("packets-body", rows.slice(0, shown), (p) => {
    const time = td("mono", fmtClock(p.ts, true));
    time.title = fmtDateTime(p.ts);
    return [td("mono muted", `#${p.id}`), time, td("mono text-neutral-200", p.src_ip || "—"),
      td("mono text-neutral-200", p.dst_ip || "—"), td("", protoBadge(p.protocol)), td("mono", ports(p)),
      td("mono td-num", `${fmtNum(p.length)} B`), td("mono muted", packetInfo(p))];
  }, { text: "No hay paquetes que coincidan.", hint: "Cambie los filtros o cargue una captura." });
}

function renderIpMac(rows, session) {
  const macsPerIp = new Map();
  const ipsPerMac = new Map();
  for (const r of rows) {
    macsPerIp.set(r.ip, (macsPerIp.get(r.ip) || 0) + 1);
    ipsPerMac.set(r.mac, (ipsPerMac.get(r.mac) || 0) + 1);
  }
  const conflict = (r) => macsPerIp.get(r.ip) > 1;
  const sorted = [...rows].sort((a, b) => Number(conflict(b)) - Number(conflict(a)) || ipKey(a.ip) - ipKey(b.ip)
    || a.first_seen - b.first_seen);
  const loopback = session && /loopback/i.test(session.name);
  fillTable("ipmac-body", sorted, (r) => {
    const isConflict = conflict(r);
    const status = isConflict ? badge("POSIBLE ARP SPOOFING", "tone-critical", icon(ICONS.alert, "size-3"))
      : ipsPerMac.get(r.mac) > 1 ? badge("MAC EN VARIAS IPs", "tone-amber") : badge("NORMAL", "tone-ok");
    status.title = isConflict ? "Esta IP aparece con varias MAC: alguien podría estar suplantándola."
      : ipsPerMac.get(r.mac) > 1 ? "Este equipo usa varias direcciones IP: puede ser un router o un atacante."
        : "Esta IP tiene una sola MAC, lo esperado.";
    const known = !["Administrada localmente", "Desconocido"].includes(r.vendor);
    const seen = td("mono", fmtDateTime(r.last_seen));
    seen.title = `Primera vez: ${fmtDateTime(r.first_seen)}`;
    return [td(`mono ${isConflict ? "font-semibold text-red-200" : "text-neutral-200"}`, r.ip), td("mono", r.mac),
      td(known ? "" : "italic muted", r.vendor), seen, td("", status)];
  }, {
    text: "Sin dispositivos observados en las subredes declaradas.",
    hint: loopback ? "La interfaz loopback no usa direcciones MAC."
      : "Para ver un ejemplo de conflicto ARP, cargue samples/arp_spoof.pcap con «Cargar .PCAP».",
  }, (r) => (conflict(r) ? "row-conflict" : ""));
  return new Set(rows.filter(conflict).map((r) => r.ip)).size;
}

function renderConversations(rows, analyzed) {
  fillTable("conversations-body", rows.map((c, i) => ({ ...c, rank: i + 1 })), (c) => {
    const fill = el("div", "bar-fill");
    fill.style.width = `${Math.min(100, analyzed ? (c.packets / analyzed) * 100 : 0)}%`;
    return [td("mono muted", c.rank),
      td("mono text-fg", c.ip_a, el("span", "mx-2 text-subtle", "·"), c.ip_b),
      td("mono td-num", fmtNum(c.packets)), td("mono td-num", fmtBytes(c.bytes)),
      td("", el("div", "flex items-center gap-3", el("div", "bar-track", fill),
        el("span", "mono w-14 shrink-0 text-right text-muted", `${fmtPct(c.packets, analyzed)} %`)))];
  }, { text: "Sin conversaciones IP en esta sesión." });
}

function renderAlerts() {
  const filter = $("alert-filter").value;
  const rows = state.alerts.filter((a) => filter === "all" || (ALERT_TYPES[a.type] || {}).group === filter).reverse();
  fillTable("alerts-body", rows, (a) => {
    const type = ALERT_TYPES[a.type] || { label: a.type, tone: "tone-slate" };
    const sev = SEVERITY[a.severity] || { label: String(a.severity).toUpperCase(), tone: "tone-slate" };
    return [td("mono muted", `#${pad(a.id, 4)}`), td("mono", fmtDateTime(a.ts)), td("", badge(type.label, type.tone)),
      td("", badge(sev.label, sev.tone)),
      td("mono text-neutral-200", a.src_ip || "—", a.src_mac ? el("span", "sub", `MAC ${a.src_mac}`) : null),
      td("mono text-neutral-200", a.dst_ip || "—"),
      td("td-wrap", el("span", "block plain", plainAlert(a)), el("span", "technical", a.detail))];
  }, {
    text: state.alerts.length ? "No hay alertas de este tipo en la sesión." : "Sin alertas: no se detectaron ataques en esta sesión.",
  }, (a) => (a.severity === "crítica" ? "row-conflict" : ""));
}

function renderCredentials() {
  fillTable("credentials-body", state.creds, (c) => {
    const shown = state.revealed.has(c.id);
    const button = el("button", "eye-btn", icon(shown ? ICONS.eyeOff : ICONS.eye));
    button.type = "button";
    button.setAttribute("aria-pressed", String(shown));
    button.setAttribute("aria-label", shown ? "Ocultar contraseña enmascarada" : "Mostrar contraseña enmascarada");
    button.title = button.getAttribute("aria-label");
    button.addEventListener("click", () => {
      if (state.revealed.has(c.id)) state.revealed.delete(c.id); else state.revealed.add(c.id);
      renderCredentials();
    });
    const credential = el("div", "flex items-center gap-4",
      el("span", null, el("span", "muted text-sm", "usuario "), el("span", "mono text-fg", c.username || "(desconocido)")),
      el("span", "flex items-center gap-1", el("span", "muted text-sm", "contraseña "),
        el("span", `mono ${shown ? "text-red-300" : "text-muted"}`, shown ? c.password_masked : HIDDEN_PASSWORD), button));
    const scheme = CRED_SCHEME[c.protocol] || "tcp";
    return [td("mono", fmtDateTime(c.ts)), td("", protoBadge(c.protocol, CRED_COLOR[c.protocol])),
      td("mono text-neutral-200", c.src_ip), td("mono text-neutral-200", `${scheme}://${c.dst_ip}:${c.dport}`), td("", credential)];
  }, { text: "No se detectaron credenciales en texto plano.", hint: "Para ver un ejemplo, cargue samples/creds.pcap." });
}

function updateProtocolOptions(protocols) {
  const select = $("f-protocol");
  const chosen = select.value;
  const names = [...new Set([...CHART_PROTOCOLS, ...Object.keys(protocols).sort()])];
  if (chosen && !names.includes(chosen)) names.push(chosen);
  const current = [...select.options].slice(1).map((o) => o.value);
  if (current.join() !== names.join()) {
    select.replaceChildren(option("", "Todos"), ...names.map((n) => option(n, n)));
    select.value = chosen;
  }
}

// ---------- packet filters ----------

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

function readFilters() {
  const ip = $("f-ip").value.trim();
  const port = $("f-port").value.trim();
  const ipBad = ip !== "" && !IPV4.test(ip) && !(ip.includes(":") && /^[0-9a-f:.]+$/i.test(ip));
  const portBad = port !== "" && !(/^\d+$/.test(port) && Number(port) <= 65535);
  $("f-ip").setAttribute("aria-invalid", String(ipBad));
  $("f-port").setAttribute("aria-invalid", String(portBad));
  const error = ipBad ? "La IP no es válida (ejemplo: 192.168.56.10)." : portBad ? "El puerto debe ser un número entre 0 y 65535." : "";
  $("filter-error").textContent = error;
  $("filter-error").classList.toggle("hidden", !error);
  return { ip, port, protocol: $("f-protocol").value, error };
}

async function loadPackets(sid) {
  const f = readFilters();
  if (f.error) return;
  const params = new URLSearchParams({ session: sid, limit: PACKET_LIMIT });
  if (f.ip) params.set("ip", f.ip);
  if (f.protocol) params.set("protocol", f.protocol);
  if (f.port) params.set("port", f.port);
  state.packets = await api("/api/packets?" + params);
  renderPackets(state.packets);
}

function scheduleFilter() {
  state.packetsShown = PACKET_PAGE;
  clearTimeout(state.filterTimer);
  state.filterTimer = setTimeout(() => {
    if (state.sid) loadPackets(state.sid).catch((e) => showMessage(e.message, "error"));
  }, 350);
}

function csvCell(value) {
  let s = value === null || value === undefined ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;  // neutralize spreadsheet formulas
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function exportView() {
  if (state.packets.length === 0) {
    showMessage("No hay paquetes en la vista para exportar.", "error");
    return;
  }
  const columns = ["id", "fecha_hora", "protocol", "src_ip", "sport", "dst_ip", "dport", "length", "tcp_flags", "src_mac", "dst_mac"];
  const lines = [columns.join(",")];
  for (const p of [...state.packets].reverse()) {
    lines.push(columns.map((c) => csvCell(c === "fecha_hora" ? fmtDateTime(p.ts) : p[c])).join(","));
  }
  const url = URL.createObjectURL(new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" }));
  const link = el("a");
  link.href = url;
  link.download = `paquetes_vista_sesion_${state.sid}.csv`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showMessage(`Vista exportada: ${state.packets.length} paquetes.`);
}

// ---------- session data ----------

function setExportLinks(sid) {
  for (const a of document.querySelectorAll("[data-export]")) {
    if (sid) {
      a.href = `/api/export/${a.dataset.export}?session=${sid}`;
      a.removeAttribute("aria-disabled");
    } else {
      a.removeAttribute("href");
      a.setAttribute("aria-disabled", "true");
    }
  }
}

function sessionMeta(session, live) {
  const kind = session.source === "live" ? "Captura en vivo" : "Archivo .pcap";
  const when = session.source === "live" ? `iniciada ${fmtDateTime(session.created_at)}` : `analizado ${fmtDateTime(session.created_at)}`;
  const end = live ? " · en curso" : session.source === "live" && session.ended_at ? ` · detenida ${fmtDateTime(session.ended_at)}` : "";
  return `Sesión #${session.id} · ${kind} · ${session.name} · ${when}${end}`;
}

async function loadSessionData(sid) {
  const q = `?session=${sid}`;
  const [stats, alerts, convs, ipmac, creds] = await Promise.all([
    api("/api/stats" + q), api("/api/alerts" + q), api("/api/conversations" + q), api("/api/ip-mac" + q),
    api("/api/credentials" + q),
  ]);
  const live = stats.live;
  const total = live ? live.total : stats.session.total;
  const discarded = live ? live.discarded : stats.session.discarded;
  const analyzed = total - discarded;
  state.alerts = alerts;
  state.creds = creds;

  $("session-meta").textContent = sessionMeta(stats.session, Boolean(live));
  const series = updateCharts(stats, Boolean(live));
  updateProtocolOptions(stats.protocols);
  const conflicts = renderIpMac(ipmac, stats.session);
  renderConversations(convs, analyzed);
  renderAlerts();
  renderCredentials();
  renderKpis({ total, discarded, series, live: Boolean(live), ipmac, alerts, creds, conflicts });
  renderVerdict({ hasSession: true, live: Boolean(live), analyzed, devices: new Set(ipmac.map((r) => r.ip)).size, alerts, creds });

  setCount("count-packets", analyzed);
  setCount("count-ipmac", new Set(ipmac.map((r) => r.ip)).size, conflicts > 0);
  setCount("count-conversations", convs.length);
  setCount("count-alerts", alerts.length, alerts.length > 0);
  setCount("count-credentials", creds.length, creds.length > 0);

  await loadPackets(sid);
}

function clearData() {
  state.alerts = [];
  state.creds = [];
  state.packets = [];
  $("session-meta").textContent = "Sin sesiones todavía: cargue un .pcap o inicie una captura.";
  const series = updateCharts({ packets_per_second: [], protocols: {} }, false);
  renderIpMac([], null);
  renderConversations([], 0);
  renderAlerts();
  renderCredentials();
  renderPackets([]);
  renderKpis({ total: 0, discarded: 0, series, live: false, ipmac: [], alerts: [], creds: [], conflicts: 0 });
  renderVerdict({ hasSession: false });
  for (const id of ["count-packets", "count-ipmac", "count-conversations", "count-alerts", "count-credentials"]) setCount(id, 0);
}

async function refresh() {
  if (state.refreshing) return;
  state.refreshing = true;
  try {
    const sid = renderStatus(await api("/api/status"));
    if (sid !== state.sid) {
      state.sid = sid;
      state.revealed.clear();
      setExportLinks(sid);
    }
    if (sid) await loadSessionData(sid);
    else clearData();
  } catch (e) {
    showMessage("No se pudo actualizar: " + e.message, "error");
  } finally {
    state.refreshing = false;
  }
}

// ---------- interactions ----------

function setupTabs() {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  const select = (tab, focus) => {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      $(t.getAttribute("aria-controls")).classList.toggle("hidden", !on);
    }
    if (focus) tab.focus();
  };
  for (const [i, tab] of tabs.entries()) {
    tab.addEventListener("click", () => select(tab, false));
    tab.addEventListener("keydown", (ev) => {
      const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[ev.key];
      if (next === undefined) return;
      ev.preventDefault();
      select(tabs[(next + tabs.length) % tabs.length], true);
    });
  }
}

function setupExportMenu() {
  const toggle = $("export-toggle");
  const menu = $("export-menu");
  const setOpen = (open) => {
    menu.classList.toggle("hidden", !open);
    toggle.setAttribute("aria-expanded", String(open));
  };
  toggle.addEventListener("click", (ev) => {
    ev.stopPropagation();
    setOpen(menu.classList.contains("hidden"));
    if (!state.sid) showMessage("No hay sesión que exportar todavía.", "error");
  });
  menu.addEventListener("click", () => setOpen(false));
  document.addEventListener("click", (ev) => { if (!menu.contains(ev.target)) setOpen(false); });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && !menu.classList.contains("hidden")) {
      setOpen(false);
      toggle.focus();
    }
  });
}

function setupControls() {
  $("save-settings").addEventListener("click", saveSettings);
  for (const id of ["networks", "gateway"]) {
    $(id).addEventListener("keydown", (ev) => { if (ev.key === "Enter") saveSettings(); });
  }

  $("accept-warning").addEventListener("change", async (ev) => {
    try {
      await postJSON("/api/settings", { warning_accepted: ev.target.checked });
      refresh();
    } catch (e) {
      showMessage(e.message, "error");
    }
  });

  $("capture-start").addEventListener("click", async () => {
    try {
      const r = await postJSON("/api/capture/start", { iface: $("iface").value });
      $("session").value = "";
      showMessage(`Captura iniciada en ${r.iface} (sesión #${r.session_id}).`);
      refresh();
    } catch (e) {
      showMessage(e.message, "error");
    }
  });

  $("capture-stop").addEventListener("click", async () => {
    try {
      const r = await postJSON("/api/capture/stop", {});
      showMessage(`Captura detenida: ${fmtNum(r.summary.analyzed)} paquetes analizados, ${r.summary.alerts} alertas.`);
      refresh();
    } catch (e) {
      showMessage(e.message, "error");
    }
  });

  $("upload").addEventListener("click", () => $("pcap-file").click());
  $("pcap-file").addEventListener("change", async () => {
    const file = $("pcap-file").files[0];
    if (!file) return;
    const form = new FormData();
    form.append("file", file);
    $("upload").disabled = true;
    showMessage(`Analizando ${file.name}…`, "info");
    try {
      const r = await api("/api/upload", { method: "POST", body: form });
      $("session").value = "";
      showMessage(`${file.name} analizado (sesión #${r.session_id}): ${fmtNum(r.analyzed)} paquetes, ` +
        `${fmtNum(r.discarded)} descartados, ${r.alerts} alertas.`);
      refresh();
    } catch (e) {
      showMessage(e.message, "error");
    } finally {
      $("upload").disabled = false;
      $("pcap-file").value = "";
    }
  });

  $("iface").addEventListener("change", () => { state.ifaceChosen = true; });
  $("session").addEventListener("change", refresh);
  $("packet-filters").addEventListener("submit", (ev) => { ev.preventDefault(); scheduleFilter(); });
  $("packet-filters").addEventListener("reset", () => setTimeout(scheduleFilter, 0));
  $("f-ip").addEventListener("input", scheduleFilter);
  $("f-port").addEventListener("input", scheduleFilter);
  $("f-protocol").addEventListener("change", scheduleFilter);
  $("export-view").addEventListener("click", exportView);
  $("packets-more").addEventListener("click", () => {
    state.packetsShown += PACKET_PAGE;
    renderPackets(state.packets);
  });
  $("alert-filter").addEventListener("change", renderAlerts);
}

// "?" buttons: a toggletip. Click (or tap / Enter) opens one shared bubble next to the button; Escape or
// a click elsewhere closes it. While scrolling it follows its button, and closes once the button leaves the screen.
function setupHelp() {
  const bubble = $("help-bubble");
  let current = null;
  const close = () => {
    if (!current) return;
    current.setAttribute("aria-expanded", "false");
    current = null;
    bubble.classList.add("hidden");
  };
  const place = () => {
    if (!current) return;
    const r = current.getBoundingClientRect();
    if (r.bottom < 0 || r.top > innerHeight || r.width === 0) {
      close();
      return;
    }
    const left = Math.min(Math.max(12, r.left + r.width / 2 - bubble.offsetWidth / 2), innerWidth - bubble.offsetWidth - 12);
    const below = r.bottom + 8;
    const top = below + bubble.offsetHeight > innerHeight - 12 ? Math.max(12, r.top - bubble.offsetHeight - 8) : below;
    bubble.style.left = `${left}px`;
    bubble.style.top = `${top}px`;
  };
  const open = (button) => {
    const entry = GLOSSARY[button.dataset.help];
    if (!entry) return;
    if (current) current.setAttribute("aria-expanded", "false");
    current = button;
    button.setAttribute("aria-expanded", "true");
    $("help-title").textContent = entry.title;
    $("help-text").textContent = entry.text;
    bubble.classList.remove("hidden");
    place();
  };
  for (const button of document.querySelectorAll(".help-btn")) {
    const entry = GLOSSARY[button.dataset.help];
    button.setAttribute("aria-label", `Qué significa: ${entry ? entry.title : "ayuda"}`);
    button.setAttribute("aria-expanded", "false");
    button.setAttribute("aria-controls", "help-bubble");
    button.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      if (current === button) close(); else open(button);
    });
  }
  document.addEventListener("click", (ev) => { if (!bubble.contains(ev.target)) close(); });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && current) {
      const button = current;
      close();
      button.focus();
    }
  });
  addEventListener("scroll", place, { passive: true, capture: true });  // capture: also scrolling inside tables
  addEventListener("resize", place);
}

function trackHeaderHeight() {
  // The control bar sticks right below the legal banner, whatever height they wrap to; both heights
  // also feed scroll-padding so focused elements are never hidden under the sticky header.
  const banner = $("banner");
  const nav = document.querySelector(".topbar");
  const root = document.documentElement.style;
  const update = () => {
    root.setProperty("--banner-h", `${banner.offsetHeight}px`);
    root.setProperty("--nav-h", `${nav.offsetHeight}px`);
  };
  const observer = new ResizeObserver(update);
  observer.observe(banner);
  observer.observe(nav);
  update();
}

async function start() {
  trackHeaderHeight();
  setupHelp();
  setupTabs();
  setupExportMenu();
  setupControls();
  setExportLinks(null);
  if (await ensureChart()) {
    state.charts = initCharts();
  } else {
    $("pps-empty").textContent = "No se pudo cargar Chart.js";
    $("proto-empty").textContent = "No se pudo cargar Chart.js";
  }
  Promise.all([loadSettings(), loadInterfaces()]).catch((e) => showMessage(e.message, "error"));
  await refresh();
  setInterval(refresh, REFRESH_MS);
}

start();

// Barra superior: la pastilla de la sección visible se pinta de dorado (scrollspy).
(() => {
  const links = [...document.querySelectorAll(".navpill[data-spy]")];
  if (!links.length || !("IntersectionObserver" in window)) return;
  const mark = (id) => links.forEach((a) => a.setAttribute("aria-current", String(a.dataset.spy === id)));
  const seen = new Map();
  const io = new IntersectionObserver((entries) => {
    entries.forEach((e) => seen.set(e.target.id, e.isIntersecting ? e.intersectionRatio : 0));
    const best = [...seen].sort((a, b) => b[1] - a[1])[0];
    if (best && best[1] > 0) mark(best[0]);
  }, { rootMargin: "-30% 0px -55% 0px", threshold: [0, 0.01, 0.25, 0.5, 1] });
  links.forEach((a) => { const sec = document.getElementById(a.dataset.spy); if (sec) io.observe(sec); });
})();
