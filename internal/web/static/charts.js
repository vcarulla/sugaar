"use strict";
// The charts: they are drawn again when their size changes.
const PERIODS = { 30: m("30 days"), 90: m("3 months"), 365: m("1 year"), all: m("Everything") };
const inPeriod = (days) => { const p = path().q.r || S.view.period; if (!Object.hasOwn(PERIODS, p) || p === "all") return days; const from = inDays(-Number(p)); return days.filter((x) => x.day >= from); };
const urgentOf = (d) => d.n[0] + d.n[1] + d.n[2], allOf = (d) => d.n.reduce((a, b) => a + b);
function evolution(days) {
  const xs = inPeriod(days), r = path().q.r, p = r && Object.hasOwn(PERIODS, r) ? r : S.view.period;
  const change = (f) => {
    const a = f(xs[0]), n = f(xs.at(-1)), args = { n, diff: Math.abs(n - a), date: date(xs[0].day) };
    return n === a ? t("{n} vulnerability today; the same as on {date}|{n} vulnerabilities today; the same as on {date}", args)
      : n > a ? t("{n} vulnerability today; {diff} more than on {date}|{n} vulnerabilities today; {diff} more than on {date}", args)
      : t("{n} vulnerability today; {diff} fewer than on {date}|{n} vulnerabilities today; {diff} fewer than on {date}", args);
  };
  const single = (id, title, f) => `<section class="panel"><h2>${title}</h2><p class="sub">${change(f)}</p><svg class="curve" id="${id}" role="img" aria-label="${t("{title}: {change}. The values are in the table below.", { title: raw(title), change: raw(change(f)) })}"></svg></section>`;
  return `<div class="toolbar" role="group" aria-label="${t("Period")}">${Object.entries(PERIODS).map(([k, x]) => `<a class="button" href="${href("changes", { r: k })}"${k === p ? ' aria-current="true"' : ""}>${t(x)}</a>`).join("")}</div>
${xs.length < 2 ? `<section class="panel"><h2>${t("Evolution")}</h2><p>${days.length < 2 ? t("The chart appears when there is data from two different days. Today's, the first one, is already saved.") : t("In this period there is data from only one day. Choose a longer one.")}</p></section>` : `<div class="two">${single("c-urgent", t("Urgent: P1 to P3"), urgentOf)}${single("c-all", t("All vulnerabilities"), allOf)}</div><p class="sub">${t("Each dot is a day with data. It can go up without anyone having touched anything: new vulnerabilities are published every day.")}</p>`}`;
}
function scale(max) {
  // Round, whole steps: there is no such thing as half a vulnerability.
  const rough = Math.max(1, max) / 4, base = 10 ** Math.floor(Math.log10(rough)), step = Math.max(1, [1, 2, 5, 10].map((k) => k * base).find((k) => k >= rough));
  return Array.from({ length: Math.ceil(Math.max(1, max) / step) + 1 }, (_, i) => i * step);
}
// The box next to the pointer, without leaving the window.
function tip(e, html) {
  const x = $("#tooltip");
  x.innerHTML = html; x.hidden = false;
  x.style.left = Math.max(8, Math.min(e.clientX + 14, innerWidth - x.offsetWidth - 8)) + "px"; x.style.top = Math.max(8, e.clientY - x.offsetHeight - 12) + "px";
}
function curve(svg, days, f) {
  const W = svg.clientWidth, H = svg.clientHeight, pad = { t: 12, r: 16, b: 26, l: 48 }, time = (d) => new Date(d.day + "T12:00").getTime();
  if (!W || days.length < 2) return;
  const a = time(days[0]), z = time(days.at(-1)), ys = scale(Math.max(...days.map(f))), cap = ys.at(-1);
  const x = (d) => pad.l + ((time(d) - a) / (z - a)) * (W - pad.l - pad.r), y = (v) => H - pad.b - (v / cap) * (H - pad.t - pad.b);
  const pts = days.map((d) => [x(d), y(f(d))]), marks = days.length <= 45 ? pts : [pts.at(-1)];
  const shorten = (ms) => new Date(ms).toLocaleDateString(locale, z - a > 300 * 864e5 ? { month: "short", year: "numeric" } : { day: "numeric", month: "short" });
  const n = Math.max(1, Math.min(4, Math.floor(W / 130), Math.round((z - a) / 864e5)));
  svg.innerHTML = ys.map((v) => `<line class="g" x1="${pad.l}" x2="${W - pad.r}" y1="${y(v)}" y2="${y(v)}"/><text x="${pad.l - 8}" y="${y(v) + 4}" text-anchor="end">${num(v)}</text>`).join("")
    + Array.from({ length: n + 1 }, (_, i) => `<text x="${pad.l + (i / n) * (W - pad.l - pad.r)}" y="${H - 6}" text-anchor="${i === 0 ? "start" : i === n ? "end" : "middle"}">${esc(shorten(a + ((z - a) * i) / n))}</text>`).join("")
    + `<line class="crosshair" y1="${pad.t}" y2="${H - pad.b}" hidden/><polyline points="${pts.map((p) => p.map((v) => v.toFixed(1)).join()).join(" ")}"/>${marks.map(([cx, cy]) => `<circle cx="${cx}" cy="${cy}" r="4"/>`).join("")}<circle class="focus" r="6" hidden/>`;
  const crosshair = $(".crosshair", svg), focused = $(".focus", svg);
  svg.onpointermove = (e) => {
    const px = e.clientX - svg.getBoundingClientRect().left;
    let i = 0; pts.forEach((p, j) => { if (Math.abs(p[0] - px) < Math.abs(pts[i][0] - px)) i = j; });
    const d = days[i], previous = days[i - 1], diff = previous ? f(d) - f(previous) : 0;
    crosshair.setAttribute("x1", pts[i][0]); crosshair.setAttribute("x2", pts[i][0]); focused.setAttribute("cx", pts[i][0]); focused.setAttribute("cy", pts[i][1]);
    crosshair.removeAttribute("hidden"); focused.removeAttribute("hidden");
    tip(e, `<b>${esc(date(d.day))}</b><br>${vulnCount(f(d))}${diff ? ` (${diff > 0 ? "+" : "−"}${num(Math.abs(diff))})` : ""}<br>${d.n.map((v, k) => `P${k + 1}: ${num(v)}`).join(" · ")}`);
  };
  svg.onpointerleave = () => { $("#tooltip").hidden = true; crosshair.setAttribute("hidden", ""); focused.setAttribute("hidden", ""); };
}
function draw() {
  const svg = $("#cloud"); if (!svg) return;
  const W = svg.clientWidth, H = svg.clientHeight, pad = { t: 14, r: 14, b: 38, l: 54 };
  const x = (c) => pad.l + (c / 10) * (W - pad.l - pad.r), y = (e) => pad.t + (-Math.log10(Math.max(e, 1e-4)) / 4) * (H - pad.t - pad.b);
  const pts = [...S.cloud].reverse().map((h) => ({ h, x: x(h.cvss), y: y(h.epss) }));
  const u = S.thresholds;
  svg.innerHTML = [1, 0.1, 0.01, 0.001, 0.0001].map((e) => `<line class="g" x1="${pad.l}" x2="${W - pad.r}" y1="${y(e)}" y2="${y(e)}"/><text x="${pad.l - 8}" y="${y(e) + 4}" text-anchor="end">${pct(e)}</text>`).join("")
    + [0, 2, 4, 6, 8, 10].map((c) => `<text x="${x(c)}" y="${H - pad.b + 18}" text-anchor="middle">${num(c)}</text>`).join("")
    + `<text x="${(W + pad.l) / 2}" y="${H - 3}" text-anchor="middle">${t("CVSS (severity)")}</text>
<line class="u" x1="${pad.l}" x2="${W - pad.r}" y1="${y(u.epss)}" y2="${y(u.epss)}"/><text x="${pad.l + 6}" y="${y(u.epss) - 6}">${t("EPSS threshold {value}", { value: pct(u.epss) })}</text>`
    + pts.map((p) => (p.h.priority <= 3 ? `<path class="m m1" d="M${p.x} ${p.y - 7}l7 7-7 7-7-7z"/>` : `<circle class="m m${p.h.priority}" cx="${p.x}" cy="${p.y}" r="5"/>`)).join("");
  const marks = svg.querySelectorAll(".m"), tooltip = $("#tooltip");
  let focused = -1;
  const near = (e) => {
    const r = svg.getBoundingClientRect(); let i = -1, d = 20 ** 2;
    pts.forEach((p, j) => { const k = (p.x - e.clientX + r.left) ** 2 + (p.y - e.clientY + r.top) ** 2; if (k <= d) { d = k; i = j; } });
    marks[focused]?.classList.remove("focus"); focused = i; marks[i]?.classList.add("focus");
    svg.style.cursor = i < 0 ? "" : "pointer"; tooltip.hidden = i < 0;
    if (i < 0) return;
    const h = pts[i].h;
    tip(e, `<b>${esc(h.cve)}</b> · P${h.priority}<br>${esc(displayName(h.product))} ${esc(h.version)}<br>CVSS ${score(h.cvss)} · EPSS ${pct(h.epss)}`);
  };
  svg.onpointermove = near;
  svg.onpointerleave = () => { tooltip.hidden = true; marks[focused]?.classList.remove("focus"); focused = -1; };
  svg.onclick = (e) => { near(e); tooltip.hidden = true; if (focused >= 0) card(pts[focused].h.cve); };
}
const cloudObserver = new ResizeObserver(draw);
const curveObserver = new ResizeObserver(() => { const xs = inPeriod(S.history.days); for (const [id, f] of [["#c-urgent", urgentOf], ["#c-all", allOf]]) if ($(id)) curve($(id), xs, f); });
