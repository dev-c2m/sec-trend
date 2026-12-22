"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const view = $("#view"), modal = $("#modal"), sheet = $("#sheet");
const TIERS = { S: "실제 악용 중", A: "악용 가능성 높음", B: "심각도 높음", C: "그 외" };
const MIN_TIER = { S: "S 만 (실제 악용)", A: "A 이상", B: "B 이상 (CVSS 7.0+)", C: "전부" };
const KIND = { new: "새 CVE", escalated: "등급 상승", kev: "실제 악용 확인", poc: "PoC 첫 공개" };
const EVENTS = {
  new: "관심 모듈에 새 CVE 가 나왔을 때",
  escalated: "점수가 나오거나 악용 확률이 올라 등급이 높아졌을 때",
  kev: "실제 공격에 쓰였다고 확인됐을 때. 오래된 CVE 도 알립니다.",
  poc: "공격 코드가 처음 공개됐을 때. 등급이 그대로여도 알립니다.",
};
const WIDE = matchMedia("(min-width: 1180px)");   // 상세를 목록 옆에 늘 두는 너비. style.css 와 맞춘다
const HOOK_KIND = { slack: "Slack", discord: "Discord", json: "JSON" };

let state = null;
let cve = { watch: "", tier: "", q: "", since: "", sort: "risk", items: [], total: null, sel: null };

/* ---------------------------------------------------------------- 도구 */

// 외부에서 온 글은 모두 텍스트 노드로 넣는다. innerHTML 은 쓰지 않는다.
function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k in el && typeof v !== "string") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat(9).filter((c) => c != null && c !== false));
  return el;
}

const ICONS = {
  shield: "M8 1.8 13 3.6v4c0 3.2-2 5.4-5 6.6-3-1.2-5-3.4-5-6.6v-4L8 1.8Z",
  bell: "M4 6.7a4 4 0 0 1 8 0c0 3.3 1.3 4.3 1.3 4.3H2.7S4 10 4 6.7ZM6.7 13.3a1.5 1.5 0 0 0 2.6 0",
  news: "M2.5 3h8.5v9a1.5 1.5 0 0 0 1.5 1.5H4A1.5 1.5 0 0 1 2.5 12V3ZM11 6h2.5v6a1.5 1.5 0 0 1-1.5 1.5M5 6h3.5M5 8.5h3.5",
  sliders: "M2.5 5H8M11 5h2.5M9.5 3.5a1.5 1.5 0 1 1 0 3 1.5 1.5 0 0 1 0-3ZM2.5 11H5M8 11h5.5M6.5 9.5a1.5 1.5 0 1 1 0 3 1.5 1.5 0 0 1 0-3Z",
  refresh: "M13.3 8a5.3 5.3 0 1 1-1.6-3.8L13.3 5.7M13.3 2.5v3.2h-3.2",
  plus: "M8 3.3v9.4M3.3 8h9.4",
  search: "M7.2 12a4.8 4.8 0 1 0 0-9.6 4.8 4.8 0 0 0 0 9.6ZM13.5 13.5l-2.9-2.9",
  close: "m4 4 8 8M12 4l-8 8",
  copy: "M6 5.5h6A1.5 1.5 0 0 1 13.5 7v5a1.5 1.5 0 0 1-1.5 1.5H7A1.5 1.5 0 0 1 5.5 12V6M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5",
  check: "m3.5 8.5 3 3 6-7",
};

function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg"), path = document.createElementNS(ns, "path");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("class", "i");
  svg.setAttribute("aria-hidden", "true");
  path.setAttribute("d", ICONS[name]);
  svg.append(path);
  return svg;
}

function link(url, ...children) {
  if (!/^https?:\/\//i.test(url || "")) return h("span", {}, ...children);
  return h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, ...children);
}

// 숫자 모양 키는 객체에 넣으면 순서가 바뀌므로, 순서가 중요하면 [값, 이름] 배열로 넘긴다.
function options(map, selected) {
  return (Array.isArray(map) ? map : Object.entries(map)).map(([v, label]) => h("option", { value: v, selected: v === String(selected) }, label));
}

async function api(method, path, body) {
  let res;
  try {
    res = await fetch(path, method === "GET" ? {} : {
      method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}),
    });
  } catch {
    throw new Error("서버에 연결할 수 없습니다. 실행 창이 켜져 있는지 확인해 주세요.");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `요청 실패 (${res.status})`);
  return data;
}

function toast(text, bad = false) {
  const el = h("div", { class: bad ? "toast bad" : "toast" }, text), box = $("#toasts");
  box.append(el);
  if (box.children.length > 3) box.firstChild.remove();
  const leave = () => {
    if (document.hidden) return setTimeout(leave, 2000);   // 다른 창을 보는 동안에는 사라지지 않는다
    el.classList.add("out");
    setTimeout(() => el.remove(), 200);
  };
  setTimeout(leave, bad ? 6000 : 4000);
}

// 되돌릴 수 없는 동작은 1초 동안 눌러야 실행된다. 키보드와 화면 낭독기는 두 번 눌러 확인한다.
function holdButton(label, work) {
  const text = h("span", {}, label);
  const button = h("button", { class: "hold", type: "button", title: "길게 누르면 삭제합니다" }, text, h("span", { class: "fill", "aria-hidden": "true" }, label));
  let timer, armed = false;
  const stop = () => { clearTimeout(timer); button.classList.remove("holding"); };
  button.addEventListener("pointerdown", (e) => {
    if (e.button) return;
    button.classList.add("holding");
    timer = setTimeout(() => { stop(); busy(button, work); }, 1000);
  });
  for (const type of ["pointerup", "pointerleave", "pointercancel"]) button.addEventListener(type, stop);
  button.addEventListener("contextmenu", (e) => { if (button.classList.contains("holding")) e.preventDefault(); });
  button.addEventListener("click", (e) => {
    if (e.detail) return;                                  // 마우스·터치 클릭은 위에서 처리한다
    if (armed) return busy(button, work);
    armed = true;
    text.textContent = "한 번 더 누르면 삭제";
  });
  return button;
}

// 버튼을 누른 동안 잠그고, 실패하면 알려준다.
async function busy(button, work) {
  button.disabled = true;
  try { return await work(); } catch (e) { toast(e.message, true); } finally { button.disabled = false; }
}

function ago(iso) {
  const min = Math.floor((Date.now() - new Date(iso)) / 60000);
  if (min < 1) return "방금";
  if (min < 60) return `${min}분 전`;
  if (min < 1440) return `${Math.floor(min / 60)}시간 전`;
  return `${Math.floor(min / 1440)}일 전`;
}

function daysAgo(n) {
  const d = new Date(Date.now() - n * 86400000);
  return new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
}

const tierBadge = (t) => h("span", { class: `tier ${t}`, title: TIERS[t] }, t);
const pct = (v) => (v == null ? "-" : `${(v * 100).toFixed(1)}%`);

/* ---------------------------------------------------------------- 상태 */

async function refreshState() {
  const before = state && JSON.stringify(state.watches);
  try {
    state = await api("GET", "/api/state");
  } catch (e) {
    $("#sync-text").textContent = e.message;
    return;
  }
  const s = state.sync;
  $("#sync-text").textContent = s.running ? `확인 중${s.current ? `: ${s.current}` : ""}`
    : s.error ? "확인에 실패했습니다"
    : s.last_finished ? `${ago(s.last_finished)} 확인` : "";
  $("#sync-text").title = s.error || (s.running ? "" : `다음 확인은 ${Math.ceil(s.next_in_sec / 60)}분 뒤`);
  $("#sync-btn").disabled = s.running;
  $("#sync-btn").classList.toggle("spin", s.running);
  if (before !== JSON.stringify(state.watches)) {
    renderRail();
    if (before && route() === "cve") loadCves();
  }
}

async function poll() {
  await refreshState();
  setTimeout(poll, state?.sync.running ? 2000 : 15000);
}

$("#sync-btn").addEventListener("click", async () => {
  try { await api("POST", "/api/sync"); } catch (e) { toast(e.message, true); }
  await refreshState();
});

/* ---------------------------------------------------------------- CVE 화면 */

const watchOf = (id) => state?.watches.find((w) => String(w.id) === id);

function cveView() {
  const search = h("input", { id: "search", type: "search", placeholder: "CVE 번호나 설명", "aria-label": "CVE 검색", value: cve.q, spellcheck: "false" });
  let timer;
  search.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(() => { cve.q = search.value; loadCves(); }, 200);
  });
  const since = h("select", { "aria-label": "공개 기간", onchange: (e) => { cve.since = e.target.value; loadCves(); } },
    options([["", "전체 기간"], ["7", "최근 7일"], ["30", "최근 30일"], ["90", "최근 90일"]], cve.since));
  const sort = h("select", { "aria-label": "정렬", onchange: (e) => { cve.sort = e.target.value; loadCves(); } },
    options({ risk: "위험한 순", new: "최신순" }, cve.sort));
  view.replaceChildren(h("div", { class: state?.watches.length ? "cve" : "cve first" },
    h("section", { class: "pane" },
      h("div", { class: "head" },
        h("div", { class: "bar" }, h("div", { id: "cve-title", class: "title" }), h("div", { class: "sorts" }, since, sort)),
        h("div", { id: "cve-note", hidden: true }),
        h("div", { class: "tools" },
          h("div", { class: "search" }, icon("search"), search, h("kbd", { title: "/ 를 누르면 검색" }, "/")),
          h("div", { class: "seg", id: "tiers", role: "group", "aria-label": "등급" }))),
      h("div", { id: "cves" })),
    h("aside", { id: "pane", "aria-label": "CVE 상세" })));
  paneData = "";
  renderHead({});        // 숫자만 비워 두고 자리를 먼저 잡아, 데이터가 와도 밀리지 않게 한다
  loadCves();
}

function pickModule(id) {
  cve.watch = id;
  cve.sel = null;
  renderRail();
  if (route() !== "cve") location.hash = "#/cve";
  else { $("#cves")?.scrollTo(0, 0); loadCves(); }
}

function renderRail() {
  if (!state) return;
  if (cve.watch && !watchOf(cve.watch)) cve.watch = "";
  const on = (id) => (route() === "cve" && cve.watch === id ? "true" : null);
  const badge = (w) => (w.error ? h("span", { class: "S", title: w.error }, "실패")
    : !w.last_synced ? h("span", { class: "wait" }, "수집 중")
    : ["S", "A"].map((t) => w.counts[t] && h("span", { class: t, title: `${TIERS[t]} ${w.counts[t]}건` }, `${t} ${w.counts[t]}`)));
  const scroll = $("#rail ul")?.scrollTop;
  $("#rail").replaceChildren(
    h("header", {}, h("h2", {}, "관심 모듈"),
      h("button", { class: "icon-btn", type: "button", "aria-label": "모듈 추가", title: "모듈 추가", onclick: addDialog }, icon("plus"))),
    h("ul", {},
      state.watches.length > 1 && h("li", {}, h("button", { class: "mod", type: "button", "aria-current": on(""), onclick: () => pickModule("") }, "모두 보기")),
      state.watches.map((w) => h("li", {}, h("button", { class: "mod", type: "button", "aria-current": on(String(w.id)), onclick: () => pickModule(String(w.id)) },
        h("span", { class: "name", title: modName(w) }, w.name, w.version && h("i", {}, ` ${w.version}`)), h("span", { class: "n" }, badge(w)))))));
  $("#rail ul").scrollTop = scroll || 0;
}

let cveSeq = 0;
async function loadCves(more = false) {
  const seq = ++cveSeq;
  const params = new URLSearchParams({ watch: cve.watch, tier: cve.tier, q: cve.q, sort: cve.sort,
    since: cve.since ? daysAgo(+cve.since) : "", offset: more ? cve.items.length : 0 });
  try {
    const data = await api("GET", `/api/cves?${params}`);
    if (seq !== cveSeq || !$("#cves")) return;   // 더 늦게 보낸 요청이 있으면 버린다
    cve.items = more ? cve.items.concat(data.items) : data.items;
    cve.total = data.total;
    renderCves(data.counts);
  } catch (e) {
    if (seq === cveSeq && $("#cves")) $("#cves").replaceChildren(h("p", { class: "empty error" }, e.message));
  }
}

function renderHead(counts) {
  const watch = watchOf(cve.watch);
  const missing = (watch?.components || []).filter((c) => !state.watches.some((w) => w.name === c));
  $("#cve-title").replaceChildren(h("h1", {}, watch ? modName(watch) : "모든 모듈"), h("span", { class: "count" }, cve.total == null ? "" : `${cve.total}건`),
    watch ? h("button", { class: "ghost", type: "button", onclick: () => editDialog(watch) }, "설정") : "");
  $("#cve-note").hidden = !(watch?.error || watch?.quality === "keyword" || missing.length);
  $("#cve-note").replaceChildren(
    watch?.error ? h("p", { class: "notice error" }, `마지막 확인에 실패했습니다: ${watch.error}`) : "",
    watch?.quality === "keyword" ? h("p", { class: "notice" }, "제품을 지정하지 않아 이름으로 찾았습니다. 다른 제품이 섞였을 수 있습니다.") : "",
    missing.length ? h("div", { class: "notice" }, "구성요소도 등록하면 함께 볼 수 있습니다.",
      missing.map((name) => h("button", { type: "button", onclick: (e) => busy(e.currentTarget, () => addWatch({ name, min_tier: watch.min_tier })) }, icon("plus"), name))) : "");

  const all = Object.values(counts).reduce((a, b) => a + b, 0);
  const tierBtn = (t, label, n) => h("button", { type: "button", "aria-pressed": String(cve.tier === t), title: TIERS[t],
    onclick: () => { cve.tier = t; $("#cves").scrollTo(0, 0); loadCves(); } }, `${label} ${n}`);
  const focused = [...$("#tiers").children].indexOf(document.activeElement);
  $("#tiers").replaceChildren(tierBtn("", "전체", all), ...Object.keys(TIERS).map((t) => tierBtn(t, t, counts[t] || 0)));
  $("#tiers").children[focused]?.focus();
}

function renderCves(counts) {
  const list = $("#cves");
  $(".cve").classList.toggle("first", !state?.watches.length);
  renderHead(counts);

  if (!cve.items.length) {
    const waiting = state?.watches.some((w) => !w.last_synced && !w.error && (!cve.watch || String(w.id) === cve.watch));
    list.replaceChildren(h("div", { class: "empty" },
      !state?.watches.length ? starters()
      : waiting ? h("p", {}, "최근 1년 CVE 를 받고 있습니다. 끝나면 여기에 나타납니다.")
      : h("p", {}, "조건에 맞는 CVE 가 없습니다.")));
    showPane(null);
    return;
  }

  if (!cve.items.some((c) => c.id === cve.sel)) cve.sel = WIDE.matches ? cve.items[0].id : null;
  const top = list.scrollTop, hadFocus = document.activeElement?.closest?.(".row")?.dataset.id;
  const heads = () => [h("span", {}, "CVSS"), h("span", { title: "30일 안에 악용될 확률" }, "EPSS"), h("span", { class: "date" }, "공개일")];
  const rows = [];
  let tier = null;
  for (const c of cve.items) {
    if (cve.sort === "risk" && c.tier !== tier) {
      tier = c.tier;
      rows.push(h("div", { class: `group cols tiered ${tier}` }, h("span", {}, tierBadge(tier), h("b", {}, TIERS[tier]), `${counts[tier]}건`), heads()));
    } else if (cve.sort === "new" && !rows.length) rows.push(h("div", { class: "group cols" }, h("span", {}, h("b", {}, "최근에 나온 순")), heads()));
    rows.push(cveRow(c));
  }
  list.replaceChildren(...rows, cve.items.length < cve.total
    ? h("button", { class: "more", type: "button", onclick: (e) => busy(e.currentTarget, () => loadCves(true)) }, `더 보기 (${cve.items.length} / ${cve.total})`) : "");
  list.scrollTop = top;
  if (hadFocus) rowOf(hadFocus)?.focus({ preventScroll: true });
  showPane(cve.items.find((c) => c.id === cve.sel));
}

// 처음 켠 사람이 보는 화면. 자주 쓰는 모듈을 여러 개 골라 한 번에 등록한다.
function starters() {
  const picked = new Set();
  const add = h("button", { class: "primary", type: "button", disabled: true, onclick: () => busy(add, async () => {
    for (const name of picked) await api("POST", "/api/watches", { name, min_tier: "B" });
    await refreshState();
  }) }, "고른 모듈 등록");
  return [h("h2", {}, "쓰고 있는 모듈을 골라 주세요"),
    h("p", {}, "최근 1년 CVE 를 모아 보여주고, 새로 나오면 웹훅으로 알려줍니다."),
    h("div", { class: "starters" }, (state?.catalog || []).map((name) => h("button", { type: "button", "aria-pressed": "false", onclick: (e) => {
      const on = !picked.delete(name);
      if (on) picked.add(name);
      e.currentTarget.setAttribute("aria-pressed", String(on));
      add.disabled = !picked.size;
    } }, name))),
    h("div", { class: "actions" }, h("button", { type: "button", onclick: addDialog }, "다른 모듈 찾기"), add)];
}

const modName = (m) => (m.version ? `${m.name} ${m.version}` : m.name);
const rowOf = (id) => document.querySelector(`.row[data-id="${CSS.escape(id)}"]`);

function cveRow(c) {
  const unsure = c.modules.some((m) => m.version && m.affected === null);
  return h("button", { class: "row cols num", type: "button", "data-id": c.id, "aria-current": c.id === cve.sel ? "true" : null,
    onclick: (e) => select(c, true, e.detail === 0) },
  h("span", { class: "top" }, cve.sort === "new" && tierBadge(c.tier), h("b", {}, c.id),
    !cve.watch && h("span", { class: "muted small" }, c.modules.map(modName).join(", ")),
    c.kev && h("span", { class: "flag S" }, c.kev.ransomware ? "KEV, 랜섬웨어" : "KEV"),
    c.pocs.length > 0 && h("span", { class: "flag" }, "PoC"),
    unsure && h("span", { class: "flag" }, "버전 확인 필요")),
  h("span", {}, c.cvss?.score?.toFixed(1) ?? "-"), h("span", {}, pct(c.epss?.epss)), h("span", { class: "date" }, c.published),
  h("span", { class: "desc", lang: "en" }, c.description));
}

function select(c, open, instant) {
  $(".row[aria-current]")?.removeAttribute("aria-current");
  rowOf(c.id)?.setAttribute("aria-current", "true");
  cve.sel = c.id;
  if (WIDE.matches) return showPane(c);
  if (!open) return;
  sheet.replaceChildren(detail(c));
  sheet.toggleAttribute("data-instant", instant);
  sheet.showModal();
  sheet.scrollTop = 0;
}

let paneData = "";
function showPane(c) {
  const pane = $("#pane"), data = JSON.stringify(c || null);
  if (!pane || !WIDE.matches || data === paneData) return;   // 주기적으로 새로 받아도 읽던 위치를 지킨다
  paneData = data;
  pane.replaceChildren(c ? detail(c) : "");
  pane.scrollTop = 0;
}

function detail(c) {
  const field = (name, value) => value && h("div", {}, h("dt", {}, name), h("dd", {}, value));
  const short = (url) => url.replace(/^https?:\/\/(www\.)?/, "").replace(/\/$/, "");
  const urls = (list) => h("ul", {}, list.map((r) => h("li", {}, link(r.url, short(r.url)), r.tags?.length > 0 && h("span", { class: "small muted" }, ` ${r.tags.join(", ")}`))));
  const copy = h("button", { class: "icon-btn swap", type: "button", "aria-label": "CVE 번호 복사", title: "CVE 번호 복사", onclick: async () => {
    try { await navigator.clipboard.writeText(c.id); } catch { return toast("복사하지 못했습니다.", true); }
    copy.classList.add("done");
    setTimeout(() => copy.classList.remove("done"), 1500);
  } }, icon("copy"), icon("check"));
  const stat = (name, value, note) => h("div", {}, h("dt", {}, name), h("dd", {}, value), h("dd", {}, note));
  return h("div", { class: "detail" },
    h("header", {}, tierBadge(c.tier), h("span", {}, TIERS[c.tier]),
      !WIDE.matches && h("button", { class: "icon-btn", type: "button", "aria-label": "닫기", onclick: () => sheet.close() }, icon("close"))),
    h("div", { class: "cve-id" }, h("h1", { class: "num" }, c.id), copy),
    h("dl", { class: "stats" },
      stat("CVSS", c.cvss?.score?.toFixed(1) ?? "-", c.cvss ? `v${c.cvss.version}` : "아직 점수 없음"),
      stat("EPSS", pct(c.epss?.epss), c.epss ? "30일 안에 악용될 확률" : "아직 값 없음"),
      stat("KEV", c.kev ? "등재" : "-", c.kev ? c.kev.date_added : "실제 악용 목록에 없음")),
    h("p", { class: "lead", lang: "en" }, c.description),
    h("dl", { class: "facts" },
      field("등급 근거", c.reasons.join(", ")),
      field("내 모듈", h("ul", {}, c.modules.map((m) => h("li", {}, modName(m),
        m.version && h("span", { class: "muted" }, m.affected === null ? " (영향 여부 확인 필요)" : " (영향 있음)"))))),
      field("영향 버전", c.affected.length > 0 && h("ul", { class: "num" }, c.affected.map((a) => h("li", {}, a)))),
      field("공개 PoC", c.pocs.length > 0 && [urls(c.pocs.map((url) => ({ url }))), h("p", { class: "small muted" }, "가짜나 악성코드가 섞인 PoC 도 있습니다. 확인 없이 실행하지 마세요.")]),
      field("참고", urls([...new Map([...c.references, { url: c.nvd_url }].map((r) => [r.url.replace(/^http:/, "https:"), r])).values()])),
      field("약점 유형", c.cwe.join(", ")),
      field("공개일", c.published),
      field("점수 출처", c.cvss?.source),
      field("미 연방기관 조치 기한", c.kev?.due_date)));
}

// 목록에서는 화살표(또는 j, k)로 옮겨 다니고, / 로 검색한다. 자주 쓰는 동작이라 모션을 넣지 않는다.
addEventListener("keydown", (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey || modal.open || sheet.open || route() !== "cve") return;
  const typing = /^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName);
  if (e.key === "/" && !typing) { e.preventDefault(); $("#search").focus(); return; }
  if (e.target.id === "search" && e.key === "Escape") { e.target.value = cve.q = ""; e.target.blur(); loadCves(); return; }
  const step = { ArrowDown: 1, j: 1, ArrowUp: -1, k: -1 }[e.key];
  if (!step || (typing && !(e.target.id === "search" && e.key === "ArrowDown"))) return;
  const rows = [...document.querySelectorAll(".row")];
  if (!rows.length) return;
  e.preventDefault();
  const at = rows.findIndex((r) => r === document.activeElement), from = at >= 0 ? at : rows.findIndex((r) => r.dataset.id === cve.sel);
  const next = rows[Math.max(0, Math.min(rows.length - 1, typing ? 0 : from + step))];
  next.focus();
  next.scrollIntoView({ block: "nearest" });
  select(cve.items.find((c) => c.id === next.dataset.id), false);
});

WIDE.addEventListener("change", () => {
  sheet.close();
  paneData = "";
  if (route() === "cve" && cve.items.length) loadCves();
});

/* ---------------------------------------------------------------- 모듈 추가·설정 */

async function addWatch(body) {
  const { id } = await api("POST", "/api/watches", body);
  cve.watch = String(id);
  cve.tier = "";
  await refreshState();
  if (route() !== "cve") location.hash = "#/cve";
  toast(`${body.name} 등록 완료. 최근 1년 CVE 를 받습니다.`);
}

function watchFields(version, minTier) {
  return [
    h("label", { class: "field" }, h("span", {}, "쓰는 버전 (선택)"),
      h("input", { name: "version", value: version, placeholder: "예: 1.30.5", autocomplete: "off" }),
      h("span", { class: "small muted" }, "적으면 이 버전에 영향 있는 CVE 만 봅니다.")),
    h("label", { class: "field" }, h("span", {}, "알릴 등급"), h("select", { name: "min_tier" }, options(MIN_TIER, minTier)),
      h("span", { class: "small muted" }, "아직 점수가 없는 CVE 는 C 등급입니다. 점수가 나와 등급이 오르면 그때 알립니다.")),
  ];
}

function openModal(form, e) {
  modal.replaceChildren(form);
  modal.toggleAttribute("data-instant", e?.detail === 0);   // 키보드로 열면 바로 띄운다
  modal.showModal();
}

function addDialog(e) {
  const name = h("input", { name: "name", required: true, minlength: "2", placeholder: "예: nginx, modsecurity, tomcat", autocomplete: "off", spellcheck: "false" });
  const found = h("div", {}), error = h("p", { class: "error", role: "alert" });
  const submit = h("button", { class: "primary", type: "submit" }, "제품 찾기");
  const rest = h("div", { class: "fields", hidden: true }, watchFields("", "B"));
  let ready = "";
  name.addEventListener("input", () => { ready = ""; rest.hidden = true; found.replaceChildren(); submit.textContent = "제품 찾기"; });

  const form = h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      error.textContent = "";
      submit.disabled = true;
      try {
        const value = name.value.trim().toLowerCase();
        if (ready !== value) {
          submit.textContent = "찾는 중";
          found.replaceChildren(suggestion(await api("GET", `/api/suggest?q=${encodeURIComponent(value)}`)));
          ready = value;
          rest.hidden = false;
          submit.textContent = "등록";
        } else {
          const data = new FormData(form);
          await addWatch({ name: value, version: data.get("version"), min_tier: data.get("min_tier"), cpes: data.getAll("cpe") });
          modal.close();
        }
      } catch (err) {
        error.textContent = err.message;
        if (!ready) submit.textContent = "제품 찾기";
      } finally {
        submit.disabled = false;
      }
    },
  }, h("h1", {}, "관심 모듈 추가"), h("label", { class: "field" }, h("span", {}, "모듈 이름"), name), found, rest, error,
  h("div", { class: "actions" }, h("button", { type: "button", onclick: () => modal.close() }, "취소"), submit));
  openModal(form, e);
}

function suggestion(s) {
  if (s.known) return h("p", { class: "small muted" }, "매칭 규칙이 준비된 모듈입니다. 바로 등록할 수 있습니다.");
  if (!s.candidates.length) {
    return h("p", { class: "small muted" }, "NVD 제품 사전에 없는 이름입니다. 등록하면 이름으로 찾으며, 다른 제품이 섞일 수 있습니다.");
  }
  return h("fieldset", {}, h("legend", {}, "어떤 제품인가요?"),
    h("div", { class: "picks" }, s.candidates.map((c) => h("label", { class: "check" }, h("input", { type: "checkbox", name: "cpe", value: c.cpe, checked: c.exact }),
      h("span", {}, c.product), h("span", { class: "small muted" }, `${c.vendor}, 버전 ${c.versions}개`)))),
    h("p", { class: "small muted" }, "고른 제품의 CVE 만 모읍니다. 제조사 이름이 바뀐 제품은 여러 개를 함께 고르세요."));
}

function editDialog(w) {
  const error = h("p", { class: "error", role: "alert" });
  const act = async (work) => {
    try { await work(); modal.close(); await refreshState(); } catch (e) { error.textContent = e.message; }
  };
  const remove = holdButton("길게 눌러 삭제", () => act(() => api("DELETE", `/api/watches/${w.id}`)));
  const form = h("form", { onsubmit: (e) => {
    e.preventDefault();
    const data = new FormData(form);
    act(() => api("PATCH", `/api/watches/${w.id}`, { version: data.get("version"), min_tier: data.get("min_tier") }));
  } }, h("h1", {}, w.name),
  h("p", { class: "small muted dlg-sub" }, w.cpes.length ? `대상 제품: ${w.cpes.join(", ")}` : "대상 제품: 이름으로 찾음"),
  watchFields(w.version, w.min_tier), error,
  h("div", { class: "actions" }, remove, h("button", { type: "button", onclick: () => modal.close() }, "취소"),
    h("button", { class: "primary", type: "submit" }, "저장")));
  openModal(form);
}

/* ---------------------------------------------------------------- 알림 화면 */

async function alertsView() {
  const [hooks, alerts] = await Promise.all([api("GET", "/api/webhooks"), api("GET", "/api/alerts")]);
  if (route() !== "alerts") return;
  const reload = () => alertsView().catch((e) => toast(e.message, true));

  const add = h("button", { class: "primary", type: "submit" }, "추가");
  const form = h("form", { class: "hookform", onsubmit: (e) => {
    e.preventDefault();
    busy(add, async () => {
      await api("POST", "/api/webhooks", Object.fromEntries(new FormData(form)));
      toast("웹훅을 추가했습니다. 테스트를 보내 확인해 보세요.");
      await refreshState();
      reload();
    });
  } },
  h("label", { class: "field" }, h("span", {}, "이름"), h("input", { name: "name", placeholder: "예: 보안 채널", maxlength: "40" })),
  h("label", { class: "field" }, h("span", {}, "웹훅 주소"), h("input", { name: "url", type: "url", required: true, placeholder: "https://hooks.slack.com/services/…", autocomplete: "off" })),
  h("label", { class: "field" }, h("span", {}, "종류"), h("select", { name: "kind" }, options({ auto: "자동 판별", ...HOOK_KIND }, "auto"))),
  add);

  const hookItem = (k) => {
    const del = holdButton("길게 눌러 삭제", async () => { await api("DELETE", `/api/webhooks/${k.id}`); await refreshState(); reload(); });
    return h("div", { class: "item" },
      h("div", { class: "grow" }, h("b", {}, k.name), h("div", { class: "small muted" }, `${HOOK_KIND[k.kind]}, ${k.url}`)),
      h("label", { class: "check" }, h("input", { type: "checkbox", checked: k.enabled, onchange: (e) => busy(e.target, async () => {
        await api("PATCH", `/api/webhooks/${k.id}`, { enabled: e.target.checked });
      }) }), "사용"),
      h("button", { type: "button", onclick: (e) => busy(e.currentTarget, async () => {
        await api("POST", `/api/webhooks/${k.id}/test`);
        toast(`${k.name} 에 상황별 예시 4가지를 보냈습니다.`);
      }) }, "테스트 보내기"), del);
  };

  const status = (d) => (d.status === "sent" ? h("span", { class: "flag ok" }, `${d.webhook} 전송됨`)
    : h("span", { class: d.error ? "flag S" : null }, `${d.webhook} ${d.status === "failed" ? "전송 포기" : d.error ? "실패, 다시 시도 예정" : "대기 중"}${d.error ? ` (${d.error})` : ""}`));
  const alertItem = (a) => h("div", { class: "item" }, tierBadge(a.tier),
    h("div", { class: "grow" },
      h("div", {}, h("b", {}, a.version ? `${a.module} ${a.version} ` : `${a.module} `), link(a.url, a.cve_id), ` ${KIND[a.kind]}${a.prev_tier ? ` ${a.prev_tier}→${a.tier}` : ""}`),
      h("div", { class: "metas" }, h("span", {}, a.reasons.join(", ")), a.deliveries.length ? a.deliveries.map(status) : h("span", {}, "보낸 웹훅 없음"))),
    h("span", { class: "small muted" }, ago(a.created_at)));

  view.replaceChildren(h("div", { class: "page" },
    h("section", {}, h("div", {}, h("h1", {}, "알림"),
      h("p", { class: "intro" }, "관심 모듈에 새 소식이 있으면 아래 웹훅으로 보냅니다.")),
      form,
      hooks.items.length ? h("div", { class: "list" }, hooks.items.map(hookItem)) : h("p", { class: "muted" }, "아직 등록한 웹훅이 없어 화면에만 기록됩니다.")),
    alertRules(),
    h("section", {}, h("h2", {}, "알림 기록"),
      alerts.items.length ? h("div", { class: "list" }, alerts.items.map(alertItem))
        : h("p", { class: "muted" }, "아직 알림이 없습니다. 모듈을 등록하기 전에 나온 CVE 는 알리지 않습니다."))));
}

// 알림 조건: 어떤 상황을(전체 공통), 몇 등급부터(모듈마다) 알릴지
function alertRules() {
  const off = h("p", { class: "error small", role: "status" });
  const paintOff = () => { off.textContent = state.events.length ? "" : "모두 꺼져 있어 알림이 가지 않습니다."; };
  const event = ([key, desc]) => h("label", { class: "item check" },
    h("input", { type: "checkbox", checked: state.events.includes(key), onchange: (e) => busy(e.target, async () => {
      const on = e.target.checked;
      try {
        await api("PUT", "/api/settings", { events: Object.keys(EVENTS).filter((k) => (k === key ? on : state.events.includes(k))) });
      } catch (err) { e.target.checked = !on; throw err; }
      await refreshState();
      paintOff();
    }) }), h("div", { class: "grow" }, h("b", {}, KIND[key]), h("div", { class: "small muted" }, desc)));

  const tiers = h("div", {});
  const paintTiers = () => {
    const same = new Set(state.watches.map((w) => w.min_tier)).size === 1, open = $("details", tiers)?.open ?? !same;
    const change = (list) => (e) => busy(e.target, async () => {
      try {
        for (const w of list) await api("PATCH", `/api/watches/${w.id}`, { min_tier: e.target.value });
        toast("알림 등급을 바꿨습니다.");
      } finally { await refreshState(); paintTiers(); }
    });
    const pick = (label, value, list) => h("select", { "aria-label": label, onchange: change(list) },
      !value && h("option", { value: "", selected: true, disabled: true }, "모듈마다 다름"), options(MIN_TIER, value));
    tiers.replaceChildren(h("div", { class: "settings" },
      h("div", {}, h("h3", {}, "알릴 등급"), h("p", { class: "muted small" }, "이 등급 이상일 때만 알립니다. 위의 네 상황 모두에 적용됩니다.")),
      pick("모든 모듈의 알릴 등급", same ? state.watches[0].min_tier : "", state.watches)),
    state.watches.length > 1 ? h("details", { class: "per-module", open }, h("summary", {}, "모듈마다 다르게 정하기"),
      h("div", { class: "list" }, state.watches.map((w) => h("div", { class: "item" }, h("b", { class: "grow" }, modName(w)), pick(`${modName(w)} 알릴 등급`, w.min_tier, [w]))))) : "");
  };
  if (!state) return "";
  paintOff();
  if (state.watches.length) paintTiers();
  else tiers.append(h("p", { class: "muted small" }, "모듈을 등록하면 몇 등급부터 알릴지 정할 수 있습니다."));

  return h("section", { class: "rules" }, h("h2", {}, "알림 조건"),
    h("div", { class: "list" }, Object.entries(EVENTS).map(event)), off, tiers,
    h("div", { class: "cautions" }, h("h3", {}, "알아두세요"), h("ul", {}, [
      "알림이 없다고 안전한 것은 아닙니다. NVD 등록이 늦거나 제품명이 다르게 적힌 CVE 는 빠질 수 있으니 제조사 보안 공지도 함께 확인하세요.",
      "아직 점수가 없는 CVE 는 C 등급입니다. B 이상만 받으면 심각한 CVE 도 점수가 나온 뒤에야 알림이 옵니다.",
      "버전을 적지 않은 모듈은 모든 버전의 CVE 를 알립니다. 쓰는 버전을 적으면 알림이 줄어듭니다.",
      "조건을 바꾸면 다음 확인부터 적용됩니다. 이미 지나간 CVE 를 다시 알리지는 않습니다.",
      "PoC 는 GitHub 공개 모음과 NVD 링크로 찾으므로 늦거나 빠질 수 있습니다. 가짜나 악성코드가 섞인 것도 있으니 확인 없이 실행하지 마세요.",
      "프로그램이 꺼져 있으면 알림이 오지 않습니다. 꺼져 있던 동안의 소식은 다시 켤 때 한꺼번에 옵니다.",
    ].map((t) => h("li", {}, t)))));
}

/* ---------------------------------------------------------------- 설정 화면 */

function settingsView() {
  view.replaceChildren(h("div", { class: "page" },
    h("h1", {}, "설정"),
    h("section", { class: "settings" },
      h("div", {}, h("h2", {}, "확인 주기"), h("p", { class: "muted small" }, "프로그램이 켜져 있을 때만 확인합니다. 꺼져 있던 동안 나온 CVE 는 다시 켤 때 한꺼번에 알려줍니다. NVD 권장에 따라 2시간이 가장 짧고, PoC 는 6시간마다 찾아봅니다.")),
      h("select", { "aria-label": "확인 주기", onchange: (e) => busy(e.target, async () => {
        await api("PUT", "/api/settings", { interval_min: +e.target.value });
        toast("확인 주기를 바꿨습니다.");
        await refreshState();
      }) }, options({ 120: "2시간마다", 180: "3시간마다", 360: "6시간마다", 720: "12시간마다", 1440: "하루에 한 번" }, state?.interval_min))),
    keySection()));
}

function keySection() {
  const { hint, locked } = state?.nvd_key || {};
  const body = h("div", {});
  const redraw = async () => { await refreshState(); if (route() === "settings") settingsView(); };

  const edit = () => {
    const input = h("input", { name: "key", type: "password", required: true, autocomplete: "off", spellcheck: "false", placeholder: "발급받은 키 붙여 넣기", "aria-describedby": "key-error" });
    const error = h("p", { id: "key-error", class: "error small", role: "alert" });
    const save = h("button", { class: "primary", type: "submit" }, "저장");
    const cancel = hint && h("button", { type: "button", onclick: show }, "취소");
    body.replaceChildren(h("form", { class: "keyform", onsubmit: async (e) => {
      e.preventDefault();
      error.textContent = "";
      save.disabled = true;
      save.textContent = "확인 중";
      try {
        await api("PUT", "/api/nvd-key", { key: input.value });
        toast("키를 저장했습니다. 다음 요청부터 바로 씁니다.");
        await redraw();
      } catch (err) {
        error.textContent = err.message;
        save.disabled = false;
        save.textContent = "저장";
      }
    } }, h("label", { class: "field" }, h("span", {}, "API 키"), input), cancel, save, error));
    return input;
  };
  const show = () => body.replaceChildren(h("div", { class: "list" }, h("div", { class: "item" },
    h("div", { class: "grow" }, h("b", { class: "num" }, hint ? `••••${hint}` : "키 없음"),
      h("div", { class: "small muted" }, locked ? "환경변수 NVD_API_KEY 로 지정되어 있어 여기서 바꿀 수 없습니다." : "사용 중. 프로젝트 폴더의 .env 파일에 저장되어 있습니다.")),
    !locked && h("button", { type: "button", onclick: () => edit().focus() }, "바꾸기"),
    !locked && holdButton("길게 눌러 삭제", async () => { await api("DELETE", "/api/nvd-key"); toast("키를 삭제했습니다. 키 없이 계속 확인합니다."); await redraw(); }))));
  if (hint || locked) show(); else edit();

  return h("section", {}, h("div", {}, h("h2", {}, "NVD API 키 (선택)"),
    h("p", { class: "muted small intro" }, "CVE 를 받아 오는 NVD 의 키입니다. 없어도 결과는 같고, 넣으면 모듈을 등록할 때 더 빨리 받습니다. ",
      link("https://nvd.nist.gov/developers/request-an-api-key", "무료로 발급받기"))), body);
}

/* ---------------------------------------------------------------- 뉴스 화면 */

let news = { date: "latest", region: "", q: "", raw: false };

async function newsView() {
  let data, seq = 0, timer;
  const body = h("div", {}), failed = h("p", { class: "small muted intro" });
  const load = async () => {
    const mine = ++seq, got = await api("GET", `/api/news?${new URLSearchParams({ date: news.date, region: news.region, q: news.q })}`);
    if (mine !== seq || route() !== "news") return false;   // 더 늦게 보낸 요청이 있으면 버린다
    data = got;
    return true;
  };
  const reload = () => load().then((ok) => ok && paint()).catch((e) => toast(e.message, true));

  const date = h("select", { "aria-label": "날짜", onchange: (e) => { news.date = e.target.value; reload(); } });
  const region = h("select", { "aria-label": "지역", onchange: (e) => { news.region = e.target.value; reload(); } }, options({ "": "국내·해외", 국내: "국내", 해외: "해외" }, news.region));
  const search = h("input", { type: "search", placeholder: "제목과 요약에서 찾기", "aria-label": "기사 검색", value: news.q, oninput: (e) => {
    news.q = e.target.value;
    clearTimeout(timer);
    timer = setTimeout(reload, 200);
  } });
  const searchBox = h("div", { class: "search" }, icon("search"), search);
  const toggle = h("button", { type: "button", onclick: () => { news.raw = !news.raw; paint(); } });

  const paint = () => {
    const digest = data.digest && !news.raw;
    searchBox.hidden = region.hidden = Boolean(digest);
    toggle.hidden = !data.digest;
    toggle.textContent = digest ? "전체 기사 보기" : "정리본 보기";
    failed.hidden = !data.failed.length || news.date !== "latest";
    failed.textContent = `받지 못한 매체: ${data.failed.join(", ")}`;
    if (digest) return body.replaceChildren(h("article", { class: "digest" }, markdown(data.digest)));
    if (data.items.length) return body.replaceChildren(h("div", {}, data.items.map(story)), data.limited ? h("p", { class: "empty" }, "최근 기사 300건까지만 보여줍니다. 검색하거나 날짜를 골라 주세요.") : "");
    body.replaceChildren(h("p", { class: "empty" }, data.ready ? "조건에 맞는 기사가 없습니다."
      : state?.sync.news_error ? `뉴스를 받지 못했습니다: ${state.sync.news_error}` : "뉴스를 받고 있습니다. 잠시 뒤 다시 열어 주세요."));
  };

  if (!await load()) return;
  date.append(...options([["latest", "최신 (48시간)"], ["all", "전체 기간"], ...data.dates.map((d) => [d, d])], news.date));
  view.replaceChildren(h("div", { class: "page" }, h("div", {}, h("h1", {}, "보안 뉴스"),
    h("p", { class: "intro" }, "받은 기사를 90일 동안 보관합니다. 프로그램을 오래 꺼 두면 그동안의 기사 일부는 빠질 수 있습니다."),
    h("div", { class: "newsbar" }, date, region, searchBox, toggle), failed, body)));
  paint();
}

function story(n) {
  return h("article", { class: "story" }, link(n.url, n.title), n.summary && h("p", {}, n.summary),
    h("div", { class: "metas num" }, h("span", {}, n.source), n.published && h("span", {}, n.published.slice(0, 16).replace("T", " ")),
      n.cve_ids.map((id) => link(`https://nvd.nist.gov/vuln/detail/${id}`, id))),
    n.also.length > 0 && h("details", {}, h("summary", {}, `함께 묶인 기사 ${n.also.length}건`),
      h("ul", {}, n.also.map((a) => h("li", {}, link(a.url, a.title), ` ${a.source}`)))));
}

// /secnews 가 만드는 md 에 쓰이는 문법만 처리한다: 제목, 목록, 표, 인용, 링크, 굵게, 코드
function markdown(text) {
  const inline = (s) => {
    const out = [], re = /\[([^\]]+)\]\(([^)\s]+)\)|`([^`]+)`|\*\*([^*]+)\*\*/g;
    let last = 0, m;
    while ((m = re.exec(s))) {
      out.push(s.slice(last, m.index), m[1] ? link(m[2], m[1]) : m[3] ? h("code", {}, m[3]) : h("b", {}, m[4]));
      last = re.lastIndex;
    }
    return [...out, s.slice(last)];
  };
  const cells = (line) => line.trim().replace(/^\||\|$/g, "").split(/(?<!\\)\|/).map((c) => inline(c.trim().replaceAll("\\|", "|")));
  const out = [], lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    let m;
    if (!line.trim()) continue;
    if ((m = line.match(/^(#{1,4})\s+(.*)/))) out.push(h(`h${m[1].length}`, {}, inline(m[2])));
    else if (line.startsWith("|") && /^\|[\s:|-]+$/.test(lines[i + 1] || "")) {
      const head = cells(line), rows = [];
      for (i += 2; i < lines.length && lines[i].startsWith("|"); i++) rows.push(cells(lines[i]));
      i--;
      out.push(h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, head.map((c) => h("th", {}, c)))),
        h("tbody", {}, rows.map((r) => h("tr", {}, r.map((c) => h("td", {}, c))))))));
    } else if ((m = line.match(/^\s*[-*]\s+(.*)/))) out.push(h("p", { class: "small muted" }, inline(m[1])));
    else out.push(h("p", { class: line.startsWith(">") ? "muted" : null }, inline(line.replace(/^>\s?/, ""))));
  }
  return out;
}

/* ---------------------------------------------------------------- 화면 전환 */

const VIEWS = { cve: cveView, alerts: alertsView, news: newsView, settings: settingsView };
const route = () => (location.hash.slice(2) in VIEWS ? location.hash.slice(2) : "cve");

async function navigate() {
  renderRail();
  for (const a of document.querySelectorAll(".side nav a")) {
    if (a.hash === `#/${route()}`) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  try { await VIEWS[route()](); } catch (e) { view.replaceChildren(h("p", { class: "empty error" }, e.message)); }
  view.scrollTop = 0;
}

for (const el of document.querySelectorAll("[data-icon]")) el.prepend(icon(el.dataset.icon));

for (const d of [modal, sheet]) d.addEventListener("click", (e) => { if (e.target === d) d.close(); });
addEventListener("hashchange", navigate);
refreshState().then(navigate).then(poll);
