"use strict";
// Tables, and rows chosen to work on together.
// How many rows this person chose to see; 0 is all.
const rowsOf = (k) => S.view[k] || Infinity;
function table(hdr, rows, size = rowsOf(path().s === "summary" ? "summary" : "tables")) {
  if (!rows.length) return `<div class="table"><p class="empty">${t("There is nothing to show.")}</p></div>`;
  return `<div class="table"><table class="stack"><thead><tr>${hdr.map((c) => `<th scope="col">${c}</th>`).join("")}</tr></thead><tbody>${inChunks(hdr.filter((c) => !c.startsWith("<")).join(), rows.map((f) => `<tr>${f.map((c, i) => `<td data-l="${hdr[i].startsWith("<") ? t("Select") : hdr[i]}"><div>${c}</div></td>`).join("")}</tr>`), size, hdr.length)}</tbody></table></div>`;
}
// What does not fit is shown on request: thousands of rows at once freeze the page.
let leftovers = {}, expanded = {};
function inChunks(what, xs, size, columns = 0) {
  const where = path().s + "|" + (path().q.host || "") + "|" + what, until = expanded[where] || size;
  if (xs.length <= until) return xs.join("");
  leftovers[where] = { xs, until, size, columns };
  return xs.slice(0, until).join("") + restButton(where);
}
function restButton(where) {
  const { xs, until, size, columns } = leftovers[where], b = `<button data-rest="${esc(where)}">${t("Show {n} more", { n: Math.min(size, xs.length - until) })}</button> <span class="n">${t("{shown} of {total}", { shown: until, total: xs.length })}</span>`;
  return columns ? `<tr class="rest"><td colspan="${columns}">${b}</td></tr>` : `<li class="rest"><span>${b}</span></li>`;
}
function showMore(b) {
  const where = b.dataset.rest, r = leftovers[where], before = r.until, row = b.closest(".rest");
  r.until = expanded[where] = Math.min(r.xs.length, before + r.size);
  row.insertAdjacentHTML("beforebegin", r.xs.slice(before, r.until).join(""));
  if (r.until < r.xs.length) { row.outerHTML = restButton(where); [...document.querySelectorAll("[data-rest]")].find((x) => x.dataset.rest === where)?.focus({ preventScroll: true }); } else row.remove();
}

// --- working on many rows ---
// `what` is plain text.
const mark = (k, what) => `<input type="checkbox" data-mark="${esc(k)}"${batch.has(String(k)) ? " checked" : ""} aria-label="${t("Select {what}", { what })}">`;
const selectAll = (ks) => `<input type="checkbox" data-select="${esc(JSON.stringify(ks.map(String)))}"${ks.length && ks.every((k) => batch.has(String(k))) ? " checked" : ""} aria-label="${t("Select all visible rows")}">`;
const batchBar = (which, buttons) => `<div class="toolbar batch" data-which="${which}"${batch.size ? "" : " hidden"}><span class="n" role="status"></span>${buttons}<button data-batch="nothing">${t("Clear selection")}</button></div>`;
const findingKey = (h) => `${h.cve}|${h.component}`;
// The rows that were on screen when they were chosen, with what was known about each one.
const seenRows = new Map();
const remember = (rows) => { for (const h of rows) seenRows.set(findingKey(h), h); };
function countBatch() {
  const b = $(".batch"); if (!b) return;
  b.hidden = !batch.size; $(".n", b).textContent = txt("{n} row selected|{n} rows selected", { n: batch.size });
  for (const c of document.querySelectorAll("[data-mark]")) c.checked = batch.has(c.dataset.mark);
  for (const c of document.querySelectorAll("[data-select]")) { const ks = JSON.parse(c.dataset.select), n = ks.filter((k) => batch.has(k)).length; c.checked = n > 0 && n === ks.length; c.indeterminate = n > 0 && n < ks.length; }
}
async function applyBatch(b) {
  const action = b.dataset.batch, which = b.closest(".batch").dataset.which;
  if (action === "nothing") { batch.clear(); return countBatch(); }
  if (action === "all") {
    b.disabled = true;
    try { const { rows } = await ask(`/api/findings/keys?${filters()}`); remember(rows); for (const h of rows) batch.add(findingKey(h)); countBatch(); } catch (x) { notify(x.message); }
    b.disabled = false;
    return;
  }
  if (action === "decide") return decideBatch();
  if (action === "delete" && !sure(b, txt("Click again to delete"))) return;
  const rows = (which === "inventory" ? S.inventory : S.decisions).filter((f) => batch.has(String(f.id)));
  if (await submit(`/api/${which}/batch`, { action, selected: rows, ...(action === "exposure" && { exposure: $("#l-exposure").value }) }, txt("{n} row: done.|{n} rows: done.", { n: rows.length }))) { batch.clear(); paint(); }
}
