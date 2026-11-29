/* Migdalor for iPhone: screens, navigation and actions. Data stays on the device (IndexedDB). */
(function () {
  "use strict";
  var E = window.MigEngine, ST = window.MigStore, CATM = window.MigCatalog, CAT = CATM.CAT;
  var APP_VERSION = "1.4.0";
  var SECTOR = {}, FLAG = {};
  CAT.sectors.forEach(function (s) { SECTOR[s.id] = s });
  CAT.flags.forEach(function (f) { FLAG[f.id] = f.name });
  var SECTIONS = CATM.SECTIONS, FOCUS = CATM.FOCUS, U_ORDER = E.U_ORDER, VS_ORDER = E.VS_ORDER, OPEN = E.OPEN, SEV_HE = E.SEV_HE;
  var URG = ["מיידית", "גבוהה", "בינונית", "נמוכה"];
  var STATUSES = ["חדש", "בבדיקה", "אושר לשליחה", "נשלח", "טופל", "לא רלוונטי"];
  var SEV_U = { "קריטי": "מיידית", "גבוה": "גבוהה", "בינוני": "בינונית", "מידע": "נמוכה" };
  var SEV_RANK = { "קריטי": 4, "גבוה": 3, "בינוני": 2, "מידע": 1 };
  var TAB_NAMES = { overview: "סקירה", news: "העיתון היומי", alerts: "התראות פגיעויות", companies: "חברות", more: "עוד" };
  var PROFILE_FIELDS = [["name", "שם החברה"], ["legal_name", "שם משפטי"], ["company_no", "מספר חברה (ח.פ)"], ["group", "קבוצה או חברת אם"],
    ["employees", "מספר עובדים"], ["contact_name", "איש קשר"], ["contact_role", "תפקיד איש הקשר"], ["contact_phone", "טלפון איש הקשר"], ["contact_emails", "נמענים להתראות"]];
  var WATCH_IDX = [0, 1, 5, 7, 9, 12, 14, 15, 16, 17, 18, 19, 22, 23, 2, 3, 24, 27, 28];

  var S = { clients: {}, alerts: {}, cves: {}, editions: {}, sendlog: {}, meta: { scans: [] }, settings: { theme: "system", size: "m", nvdKey: "" }, tasks: {},
    tab: "overview", ver: 0, liveCache: null, liveVer: -1, scanning: null,
    nf: { date: "", section: "", sector: "", sev: "", client: "", q: "" },
    af: { status: "open", client: "", urgency: "", vs: "", kev: false, exp: false, q: "", limit: 60 }, cq: "" };

  /* ---------------- helpers ---------------- */
  function $(id) { return document.getElementById(id) }
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c] }) }
  function nowIso() { return new Date().toISOString().replace(/\.\d+Z$/, "Z") }
  function uid(p) { return (p || "x") + "-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6) }
  function clone(x) { return JSON.parse(JSON.stringify(x == null ? null : x)) }
  function fmt(iso, withTime) {
    if (!iso) return "";
    try {
      var d = new Date(String(iso).length === 10 ? iso + "T12:00:00Z" : iso);
      var o = { timeZone: "Asia/Jerusalem", day: "2-digit", month: "2-digit", year: "numeric" };
      if (withTime) { o.hour = "2-digit"; o.minute = "2-digit" }
      return d.toLocaleString("he-IL", o);
    } catch (e) { return iso }
  }
  function rel(iso) {
    if (!iso) return "";
    var m = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
    if (m < 1) return "עכשיו"; if (m < 60) return "לפני " + m + " דק׳";
    var h = Math.round(m / 60); if (h < 24) return h === 1 ? "לפני שעה" : "לפני " + h + " שעות";
    var d = Math.round(h / 24); return d === 1 ? "אתמול" : "לפני " + d + " ימים";
  }
  function hoursSince(iso) { return iso ? (Date.now() - new Date(iso).getTime()) / 3600000 : Infinity }
  function safeHref(u) { u = String(u == null ? "" : u).trim(); return /^https?:\/\/[^\s"'<>]+$/i.test(u) ? esc(u) : "#" }
  function hostOf(u) { var m = /^https?:\/\/([^\/?#:]+)/i.exec(String(u || "")); return m ? m[1].replace(/^www\./i, "").toLowerCase() : "" }
  function firstSentence(t) { var s = String(t || "").replace(/\s+/g, " ").trim(); var m = s.match(/^.{20,300}?[.!?](\s|$)/); return (m ? m[0] : s.slice(0, 300)).trim() }
  function titleOf(c) { c = c || {}; return c.title || firstSentence(c.description_en) || ((c.affected || [])[0] ? c.affected[0].vendor + " " + c.affected[0].product : "") }
  function sectorName(id) { return (SECTOR[id] || {}).name || "" }
  function clientName(a) { return (S.clients[a.client_id] || {}).name || a.client_name || "" }
  function stClass(s) { return { "חדש": "st-new", "בבדיקה": "st-rev", "אושר לשליחה": "st-appr", "נשלח": "st-sent", "טופל": "st-done", "לא רלוונטי": "st-irr" }[s] || "" }
  function vsc(v) { return { "מושפע": "vs-aff", "לא מושפע": "vs-ok", "דרוש אימות": "vs-chk", "לא הוזנה גרסה": "vs-na" }[v] || "vs-na" }
  /* the signature from the profiles already on the device; nothing personal is written into the app itself */
  function defaultSignature() { var ids = Object.keys(S.clients); for (var i = 0; i < ids.length; i++) { var sg = (S.clients[ids[i]] || {}).signature; if (sg) return sg } return "בברכה," }
  function plural(n, one, many) { return n === 1 ? one : n + " " + many }
  var toastT = 0;
  function toast(msg) { var t = $("toast"); t.textContent = msg; t.hidden = false; clearTimeout(toastT); toastT = setTimeout(function () { t.hidden = true }, 3200) }
  function standalone() { return window.navigator.standalone === true || (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches) }
  function bump() { S.ver++ }

  var IC = {
    back: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg>',
    share: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v12M8 7l4-4 4 4"/><path d="M5 12v7a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-7"/></svg>',
    search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
    ext: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>',
    imp: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v12M7 10l5 5 5-5"/><path d="M5 21h14"/></svg>',
    exp: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 15V3M7 8l5-5 5 5"/><path d="M5 21h14"/></svg>',
    radar: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 12 19 5"/></svg>',
    mail: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/></svg>',
    info: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8v.2"/></svg>',
    trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/></svg>',
    phone: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M11 18h2"/></svg>',
    eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>',
    copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"/></svg>'
  };

  /* ---------------- derived data ---------------- */
  function allLive() {
    if (S.liveVer === S.ver && S.liveCache) return S.liveCache;
    S.liveCache = Object.keys(S.alerts).map(function (k) { var a = Object.assign({ _id: k }, S.alerts[k]); a._L = E.live(a, S.cves, S.clients); return a });
    S.liveVer = S.ver;
    return S.liveCache;
  }
  function isOpen(a) { return OPEN.indexOf(a.status) >= 0 }
  function daysSince(iso) { return iso ? (Date.now() - new Date(iso).getTime()) / 86400000 : 0 }
  function sortAlerts(list) {
    return list.sort(function (a, b) {
      return (U_ORDER[b._L.urgency] || 0) - (U_ORDER[a._L.urgency] || 0) || (b._L.exposed ? 1 : 0) - (a._L.exposed ? 1 : 0) || (VS_ORDER[b._L.vs] || 0) - (VS_ORDER[a._L.vs] || 0) || (b._L.score || 0) - (a._L.score || 0);
    });
  }
  function quality(c) {
    var items = [], score = 0, max = 0, tools = c.tools || [];
    function chk(ok, w, msg) { max += w; if (ok) score += w; else items.push(msg) }
    chk(!!c.sector, 15, "לא הוגדר עיסוק");
    chk(!!c.domain, 5, "לא הוגדר תחום");
    chk(!!String(c.contact_emails || "").trim(), 15, "לא הוגדרו נמענים להתראות");
    chk(!!String(c.contact_name || "").trim(), 5, "לא הוגדר איש קשר");
    chk(tools.length > 0, 20, "לא הוגדרו כלי הגנה");
    var nov = tools.filter(function (t) { return !String(t.version || "").trim() }).length;
    max += 30; if (tools.length) score += Math.round(30 * (tools.length - nov) / tools.length);
    if (nov) items.push("חסרה גרסה מותקנת ל-" + nov + " מתוך " + tools.length + " כלים, ולכן אין הערכה אם החברה מושפעת");
    chk(tools.some(function (t) { return t.exposed }), 10, "לא סומן אף כלי כחשוף לאינטרנט. בדוק VPN, חומת אש ושירותי גישה מרחוק");
    return { pct: Math.round(100 * score / max), items: items, missingVersions: nov };
  }
  function meter(pct) { return '<span class="meter' + (pct < 70 ? " lowq" : "") + '"><i><b style="width:' + pct + '%"></b></i><span class="mono xs">' + pct + "%</span></span>" }
  /* a Hebrew sentence that opens with a company or product name is still right-to-left */
  function dirOf(t) { t = String(t || ""); var he = (t.match(/[\u0590-\u05FF]/g) || []).length, la = (t.match(/[A-Za-z]/g) || []).length; return he && he * 2 >= la ? "rtl" : "ltr" }
  function isHe(t) { t = String(t || ""); return (t.match(/[\u0590-\u05FF]/g) || []).length >= (t.match(/[A-Za-z]/g) || []).length }
  function editionDates() { return Object.keys(S.editions).sort().reverse() }
  function latestEdition() { var d = editionDates()[0]; return d ? S.editions[d] : null }
  function secOf(it) { return it.section === "מגזרים" ? "אירועים בארגונים" : it.section }
  function companyCves(cid) { var m = {}; Object.keys(S.alerts).forEach(function (k) { var a = S.alerts[k]; if (a.client_id === cid) m[a.cve] = 1 }); return m }
  function itemReasons(it, cid) {
    var c = S.clients[cid]; if (!c) return [];
    var r = [];
    if ((it.sectors || []).indexOf(c.sector) >= 0) r.push("עיסוק: " + sectorName(c.sector));
    var vend = {};
    (c.tools || []).forEach(function (t) { E.terms(t.match_vendor || t.vendor).forEach(function (v) { vend[v] = t.vendor }) });
    (it.vendors || []).forEach(function (v) { var nv = E.norm(v); Object.keys(vend).forEach(function (k) { if (nv && (nv.indexOf(k) >= 0 || k.indexOf(nv) >= 0)) r.push("בשימוש: " + vend[k]) }) });
    var cv = companyCves(cid);
    (it.cves || []).forEach(function (x) { if (cv[x]) r.push("התראה פתוחה: " + x) });
    return r.filter(function (x, i) { return r.indexOf(x) === i });
  }
  function itemCompanies(it) { return Object.keys(S.clients).filter(function (cid) { return itemReasons(it, cid).length }) }
  function newsFor(cid, days) {
    var out = [], cut = Date.now() - (days || 30) * 86400000;
    editionDates().forEach(function (d) { if (new Date(d + "T12:00:00Z").getTime() < cut) return; (S.editions[d].items || []).forEach(function (it) { var r = itemReasons(it, cid); if (r.length) out.push({ it: it, date: d, reasons: r }) }) });
    return out.sort(function (a, b) { return (SEV_RANK[b.it.severity] || 0) - (SEV_RANK[a.it.severity] || 0) || b.date.localeCompare(a.date) });
  }
  function sourcesFor(p) {
    var flags = p.flags || [], out = [];
    CAT.sources.forEach(function (s) {
      var why = null;
      s.scope.some(function (sc) {
        var ok = sc.split("+").every(function (part) {
          if (part === "*") return true;
          if (part.indexOf("flag:") === 0) return flags.indexOf(part.slice(5)) >= 0;
          var bits = part.split(":");
          if (bits[0] !== p.sector) return false;
          return bits.length === 1 || bits[1] === p.domain;
        });
        if (ok) {
          if (sc === "*") why = "כל הארגונים";
          else if (sc.indexOf("flag:") === 0 && sc.indexOf("+") < 0) why = "מאפיין: " + (FLAG[sc.slice(5)] || "");
          else if (sc.indexOf("+") > 0) why = "עיסוק: " + sectorName(p.sector) + ", מאפיין: " + (FLAG[sc.split("+")[1].slice(5)] || "");
          else if (sc.indexOf(":") > 0) why = "תחום: " + sc.split(":")[1];
          else why = "עיסוק: " + sectorName(p.sector);
        }
        return ok;
      });
      if (why) out.push(Object.assign({ why: why }, s));
    });
    (p.custom_sources || []).forEach(function (c) { if (c.name && c.url) out.push({ id: "custom", name: c.name, url: c.url, type: "מקור שהוגדר לחברה", why: "הוגדר ידנית" }) });
    return out;
  }
  function lastScan() { return (S.meta.scans || [])[0] || null }
  function dataAge() {
    var t = [], imp = S.meta.import, sc = lastScan();
    if (imp && imp.generated_at) t.push(imp.generated_at);
    if (sc && sc.last_scan_at) t.push(sc.last_scan_at);
    if (S.meta.news_checked) t.push(S.meta.news_checked);
    return t.sort().reverse()[0] || null;
  }

  function smartActions() {
    var A = allLive(), out = [], byC = {};
    A.forEach(function (a) { (byC[a.client_id] = byC[a.client_id] || []).push(a) });
    var age = dataAge();
    if (age && hoursSince(age) > 30) out.push({ rank: 110, u: "גבוהה", n: "!", title: "הנתונים לא עודכנו " + rel(age), why: "כנראה לא הייתה רשת. האפליקציה מתעדכנת לבד בפתיחה הבאה עם רשת", act: { type: "more" } });
    Object.keys(byC).forEach(function (cid) {
      var L = byC[cid], name = (S.clients[cid] || {}).name || L[0].client_name || cid;
      var ee = L.filter(function (a) { return isOpen(a) && a._L.urgency === "מיידית" && a._L.exposed });
      if (ee.length) out.push({ rank: 100, u: "מיידית", n: ee.length, title: "פגיעויות מנוצלות ברכיבים חשופים לאינטרנט אצל " + name, why: ee.slice(0, 3).map(function (a) { return a.cve }).join(", "), act: { type: "alerts", client: cid, urgency: "מיידית", exp: true } });
      var aff = L.filter(function (a) { return a.status === "חדש" && a._L.vs === "מושפע" });
      if (aff.length) out.push({ rank: 95, u: "מיידית", n: aff.length, title: "הגרסה המותקנת אצל " + name + " בטווח המושפע", why: "לפי הגרסה במלאי מול רשומת היצרן. לבדוק ולאשר לשליחה", act: { type: "alerts", client: cid, vs: "מושפע", status: "חדש" } });
      var up = L.filter(function (a) { return isOpen(a) && a._L.escalated });
      if (up.length) out.push({ rank: 90, u: "מיידית", n: up.length, title: "פגיעויות שהוחמרו אצל " + name, why: "נוספו ל-KEV או סומנו כמנוצלות אחרי שההתראה נוצרה", act: { type: "alerts", client: cid, urgency: "מיידית" } });
      var appr = L.filter(function (a) { return a.status === "אושר לשליחה" });
      if (appr.length) out.push({ rank: 85, u: "גבוהה", n: appr.length, title: "התראות מאושרות ל" + name + " ממתינות לשליחה", why: "אפשר לשלוח אותן בהודעה מרוכזת אחת", act: { type: "bulk", client: cid } });
      var nw = L.filter(function (a) { return a.status === "חדש" && a._L.urgency === "מיידית" && !a._L.exposed && a._L.vs !== "מושפע" });
      if (nw.length) out.push({ rank: 70, u: "גבוהה", n: nw.length, title: "פגיעויות מנוצלות חדשות אצל " + name, why: "טרם נבדקו. הזנת גרסאות במלאי תחדד את ההערכה", act: { type: "alerts", client: cid, urgency: "מיידית", status: "חדש" } });
      var late = L.filter(function (a) { return a.status === "נשלח" && daysSince(a.sent_at) > 7 });
      if (late.length) out.push({ rank: 60, u: "בינונית", n: late.length, title: "נשלחו ל" + name + " לפני יותר משבוע ולא סומנו כמטופלות", why: "מומלץ לבקש עדכון טיפול מהלקוח", act: { type: "alerts", client: cid, status: "נשלח" } });
    });
    var Ed = latestEdition();
    if (Ed) Object.keys(S.clients).forEach(function (cid) {
      var hot = (Ed.items || []).filter(function (it) { return (it.severity === "קריטי" || it.severity === "גבוה") && itemReasons(it, cid).length });
      if (hot.length) out.push({ rank: 75, u: "גבוהה", n: hot.length, title: "ידיעות חמורות בגיליון " + fmt(Ed.date) + " רלוונטיות ל" + S.clients[cid].name, why: hot.slice(0, 2).map(function (x) { return x.title }).join(" | "), act: { type: "news", client: cid } });
    });
    Object.keys(S.clients).forEach(function (cid) {
      var c = S.clients[cid], q = quality(c);
      if (q.pct < 80) out.push({ rank: 40 + (100 - q.pct) / 10, u: "נמוכה", n: q.pct + "%", title: "הפרופיל של " + c.name + " שלם ב-" + q.pct + "%", why: q.items[0] || "", act: { type: "company", id: cid, tab: q.missingVersions ? "tools" : "profile" } });
    });
    return out.sort(function (a, b) { return b.rank - a.rank }).slice(0, 7);
  }
  function runAct(act) {
    if (!act) return;
    if (act.type === "alerts") {
      S.af = { status: act.status || "open", client: act.client || "", urgency: act.urgency || "", vs: act.vs || "", kev: !!act.kev, exp: !!act.exp, q: act.q || "", limit: 60 };
      closeAllPanels(); setTab("alerts");
    } else if (act.type === "news") { S.nf.client = act.client || ""; S.nf.section = ""; closeAllPanels(); setTab("news") }
    else if (act.type === "company") companyPanel(act.id, act.tab);
    else if (act.type === "bulk") { var ids = allLive().filter(function (a) { return a.client_id === act.client && a.status === "אושר לשליחה" }).map(function (a) { return a._id }); if (ids.length) composeSheet(buildEmail(ids, act.client)) }
    else if (act.type === "more") { closeAllPanels(); setTab("more") }
  }

  /* ---------------- persistence ---------------- */
  function saveAlert(id, patch) {
    var a = Object.assign({}, S.alerts[id] || {}, patch, { _local_at: nowIso() });
    S.alerts[id] = a; bump();
    return ST.put("alerts", id, a).catch(function () { toast("השמירה במכשיר נכשלה") });
  }
  function saveClient(id, c) {
    c = Object.assign({}, c, { updated_at: nowIso(), _local_at: nowIso() });
    S.clients[id] = c; bump();
    return ST.put("clients", id, c).catch(function () { toast("השמירה במכשיר נכשלה") });
  }
  function saveMeta() { return ST.kvSet("meta", S.meta) }
  function saveSettings() { return ST.kvSet("settings", S.settings) }
  function logSend(entry) {
    var id = uid("s"); entry = Object.assign({ id: id, at: nowIso() }, entry);
    S.sendlog[id] = entry; return ST.put("sendlog", id, entry);
  }

  /* ---------------- navigation: tabs ---------------- */
  function setTab(t) {
    if (!TAB_NAMES[t]) t = "overview";
    S.tab = t;
    try { sessionStorage.setItem("mig-tab", t) } catch (e) {}
    ["overview", "news", "alerts", "companies", "more"].forEach(function (x) { $("v-" + x).hidden = x !== t });
    document.querySelectorAll(".tabbar button").forEach(function (b) { if (b.dataset.tab === t) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current") });
    $("top-sub").textContent = TAB_NAMES[t];
    renderTab();
    window.scrollTo(0, 0);
    globeKick();
  }
  function renderTab() {
    var t = S.tab;
    if (t === "overview") renderOverview(); else if (t === "news") renderNews(); else if (t === "alerts") renderAlerts(); else if (t === "companies") renderCompanies(); else renderMore();
    renderBadge();
    if (t !== "overview") paintLogo();
  }
  function renderAll() { bump(); renderTab(); refreshPanel() }
  function renderBadge() {
    var n = allLive().filter(function (a) { return isOpen(a) && a._L.urgency === "מיידית" }).length, b = $("tab-badge");
    b.hidden = !n; b.textContent = n > 99 ? "99+" : n;
  }

  /* ---------------- navigation: push panels ---------------- */
  var PANELS = [];
  function pushPanel(spec) {
    var el = document.createElement("div");
    el.className = "panel"; el.setAttribute("role", "dialog"); el.setAttribute("aria-label", spec.title || "");
    $("panels").appendChild(el);
    spec.el = el;
    PANELS.push(spec);
    drawPanel(spec);
    history.pushState({ p: PANELS.length }, "");
    var b = el.querySelector(".back"); if (b) b.focus({ preventScroll: true });
    return spec;
  }
  function drawPanel(spec) {
    var acts = (spec.actions || []).map(function (a, i) { return '<button type="button" data-pa="' + i + '" aria-label="' + esc(a.label) + '">' + (a.icon ? IC[a.icon] : esc(a.label)) + "</button>" }).join("");
    var top = spec.el.scrollTop;
    spec.el.innerHTML = '<div class="pnav"><button class="back" type="button">' + IC.back + "חזרה</button><div class=\"pt\">" + esc(spec.title || "") + '</div><div class="pa">' + acts + '</div></div><div class="pbody">' + spec.render() + "</div>";
    spec.el.querySelector(".back").onclick = function () { history.back() };
    spec.el.querySelectorAll("[data-pa]").forEach(function (b) { b.onclick = function () { spec.actions[+b.dataset.pa].run() } });
    if (spec.bind) spec.bind(spec.el.querySelector(".pbody"), spec);
    spec.el.scrollTop = top;
  }
  function refreshPanel() { var p = PANELS[PANELS.length - 1]; if (p && !p.el.contains(document.activeElement && document.activeElement.tagName === "TEXTAREA" ? document.activeElement : null)) drawPanel(p) }
  function refreshAllPanels() { PANELS.forEach(drawPanel) }
  function removeTop() {
    var p = PANELS.pop(); if (!p) return;
    var el = p.el; el.classList.add("out");
    setTimeout(function () { el.remove() }, window.matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 220);
    var n = PANELS[PANELS.length - 1]; if (n) drawPanel(n); else { bump(); renderTab() }
  }
  function closeAllPanels() { var n = PANELS.length; if (n) history.go(-n) }
  window.addEventListener("popstate", function (e) {
    var want = (e.state && e.state.p) || 0;
    closeSheet(true);
    while (PANELS.length > want) removeTop();
  });

  /* ---------------- bottom sheets ---------------- */
  var SHEET = null;
  function openSheet(title, html, bind) {
    closeSheet(true);
    var root = $("sheets");
    root.innerHTML = '<div class="scrim"></div><div class="sheet" role="dialog" aria-modal="true" aria-label="' + esc(title) + '"><div class="grab"></div><div class="sh"><h2>' + esc(title) + '</h2><button type="button" class="link" data-close>סגור</button></div><div class="sbody">' + html + "</div></div>";
    SHEET = root.querySelector(".sheet");
    root.querySelector(".scrim").onclick = function () { closeSheet() };
    SHEET.querySelector("[data-close]").onclick = function () { closeSheet() };
    if (bind) bind(SHEET.querySelector(".sbody"));
    return SHEET;
  }
  function closeSheet(now) {
    var root = $("sheets"); if (!SHEET) return;
    SHEET = null;
    if (now) { root.innerHTML = ""; return }
    var sh = root.querySelector(".sheet"); if (sh) sh.classList.add("out");
    var sc = root.querySelector(".scrim"); if (sc) sc.style.opacity = "0";
    setTimeout(function () { if (!SHEET) root.innerHTML = "" }, 200);
  }
  function confirmSheet(title, text, okLabel, danger, fn) {
    openSheet(title, '<p style="margin-bottom:14px">' + esc(text) + '</p><div class="btns grid2"><button class="btn" data-no>ביטול</button><button class="btn ' + (danger ? "danger" : "primary") + '" data-ok>' + esc(okLabel) + "</button></div>", function (b) {
      b.querySelector("[data-no]").onclick = function () { closeSheet() };
      b.querySelector("[data-ok]").onclick = function () { closeSheet(); fn() };
    });
  }

  /* ---------------- shared bits ---------------- */
  function alertRow(a) {
    var L = a._L, c = L.c || {};
    return '<button type="button" class="row u-' + esc(L.urgency) + '" data-alert="' + esc(a._id) + '">' +
      '<div class="r1"><span class="cve">' + esc(a.cve) + "</span>" + (L.kev ? '<span class="pill solid">KEV</span>' : "") + (L.escalated ? '<span class="pill" style="color:var(--crit)">הוחמרה</span>' : "") +
      (L.exposed ? '<span class="pill" style="color:var(--high)">חשוף</span>' : "") + '<span class="pill ' + stClass(a.status) + '">' + esc(a.status) + "</span></div>" +
      '<span class="sc">' + (L.score != null ? esc(L.score) : "–") + "</span>" +
      '<div class="t clamp2">' + esc(titleOf(c) || L.tools) + "</div>" +
      '<div class="m">' + esc(clientName(a)) + " · " + esc(L.tools || "") + ' · <span class="' + vsc(L.vs) + '">' + esc(L.vs || "") + "</span></div></button>";
  }
  function bindRows(root) {
    root.querySelectorAll("[data-alert]").forEach(function (b) { b.onclick = function () { alertPanel(b.dataset.alert) } });
    root.querySelectorAll("[data-item]").forEach(function (b) { b.onclick = function (e) { if (e.target.closest("a,[data-share],[data-gocve],[data-goco],[data-vendor]")) return; var p = b.dataset.item.split("|"); itemPanel(p[0], p[1]) } });
    root.querySelectorAll("[data-gocve]").forEach(function (b) { b.onclick = function (e) { e.stopPropagation(); runAct({ type: "alerts", q: b.dataset.gocve.toLowerCase(), status: "" }) } });
    root.querySelectorAll("[data-vendor]").forEach(function (b) { b.onclick = function (e) { e.stopPropagation(); vendorPanel(b.dataset.vendor) } });
    root.querySelectorAll("[data-goco]").forEach(function (b) { b.onclick = function (e) { e.stopPropagation(); companyPanel(b.dataset.goco, "news") } });
    root.querySelectorAll("[data-share]").forEach(function (b) { b.onclick = function (e) { e.stopPropagation(); var p = b.dataset.share.split("|"); var it = findItem(p[0], p[1]); shareText(it.title, it.title + "\n\n" + it.body + "\n\n" + (it.source_name || "") + " " + (it.source_url || "")) } });
    root.querySelectorAll("[data-company]").forEach(function (b) { b.onclick = function () { companyPanel(b.dataset.company) } });
    root.querySelectorAll("[data-act]").forEach(function (b) { b.onclick = function () { runAct(JSON.parse(b.dataset.act)) } });
    root.querySelectorAll("[data-install]").forEach(function (b) { b.onclick = installSheet });
  }
  function shareText(title, text) {
    if (navigator.share) { navigator.share({ title: title, text: text }).catch(function () {}) ; return }
    copyText(text, "הטקסט");
  }
  function copyText(text, label) {
    var done = function () { toast(label + " הועתק") };
    try { navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done() }) } catch (e) { fallbackCopy(text); done() }
  }
  function fallbackCopy(text) { var ta = document.createElement("textarea"); ta.value = text; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.opacity = "0"; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy") } catch (e) {} ta.remove() }

  /* ================= OVERVIEW ================= */
  function greet() { var h = +new Date().toLocaleString("en-US", { timeZone: "Asia/Jerusalem", hour: "numeric", hour12: false }); return h < 5 ? "לילה טוב" : h < 12 ? "בוקר טוב" : h < 17 ? "צהריים טובים" : h < 21 ? "ערב טוב" : "לילה טוב" }
  function hasData() { return Object.keys(S.clients).length || Object.keys(S.editions).length || Object.keys(S.alerts).length }
  function installCard() {
    if (standalone()) return "";
    return '<div class="card"><div class="chead"><h2>התקנה באייפון</h2><button type="button" class="link" data-install>איך מתקינים ›</button></div><p class="small muted" style="line-height:1.7">ב-Safari: כפתור השיתוף, "הוספה למסך הבית", הוספה. מגדלור ייפתח כאפליקציה במסך מלא, עם אייקון משלו, ויעבוד גם בלי רשת.</p></div>';
  }
  function renderOverview() {
    var el = $("v-overview");
    if (!hasData() || (!Object.keys(S.editions).length && !Object.keys(S.alerts).length)) {
      var off = !navigator.onLine;
      el.innerHTML = heroHtml("ברוך הבא למגדלור", "עיתון אבטחה יומי והתראות פגיעויות שמתעדכנים לבד, בלי ייבוא ובלי הגדרות.") +
        '<div class="card"><h2>' + (off ? "אין חיבור לרשת" : "מגדלור מתעדכן") + '</h2><p class="small muted" style="margin-top:8px;line-height:1.7">' +
        (off ? "בפתיחה הראשונה צריך רשת כדי להוריד את העיתון ולסרוק את CISA. אחרי זה האפליקציה עובדת גם בלי רשת." :
          "מוריד את העיתון היומי ממקורות החדשות וסורק את הקטלוג של CISA ורשומות CVE מול רשימת מעקב של כלי הגנה נפוצים. זה לוקח כמה שניות.") +
        '</p>' + (off ? '<button class="btn primary block" id="ob-retry" style="margin-top:12px">נסה שוב</button>' : "") + "</div>" + installCard();
      if ($("ob-retry")) $("ob-retry").onclick = function () { refreshAll(true) };
      bindRows(el);
      paintHero();
      return;
    }
    var A = allLive(), open = A.filter(isOpen), imm = open.filter(function (a) { return a._L.urgency === "מיידית" }).length;
    var Ed = latestEdition();
    var line = [open.length + " התראות" + (imm ? " · " + imm + " מיידיות" : " פתוחות")];
    if (Ed) line.push("גיליון " + fmt(Ed.date) + " · " + (Ed.items || []).length + " ידיעות");
    var html = heroHtml(greet(), line);
    var age = dataAge();
    var stale = !age || hoursSince(age) > 30;
    html += '<div class="strip' + (stale ? " warn" : "") + '"><span>' + (age ? "נתונים עדכניים ל-" + esc(fmt(age, true)) + " (" + esc(rel(age)) + ")" : "טרם בוצעה סריקה") + (S.meta.import ? " · ייבוא אחרון " + esc(rel(S.meta.import.imported_at)) : "") + '</span><button class="link" id="ov-scan">' + (S.scanning ? "סורק…" : "סרוק עכשיו") + "</button></div>";
    if (Ed) {
      var h = Ed.headline || {};
      html += '<button type="button" class="card" id="ov-news" style="text-align:right;width:100%;display:grid;gap:6px"><div class="chead"><span class="xs muted" style="font-weight:650">העיתון היומי · ' + esc(fmt(Ed.date)) + " · " + (Ed.items || []).length + ' ידיעות</span><span class="link small">לעיתון ›</span></div>' +
        '<h2 dir="' + dirOf(h.title) + '">' + esc(h.title || "") + '</h2><p class="small muted clamp3" dir="' + dirOf(h.body) + '">' + esc(h.body || "") + "</p></button>";
    }
    var cnt = {}; URG.forEach(function (u) { cnt[u] = 0 }); open.forEach(function (a) { cnt[a._L.urgency] = (cnt[a._L.urgency] || 0) + 1 });
    html += '<div class="kpis">' + URG.map(function (u) { return '<button type="button" class="kpi u-' + u + '" data-act=\'' + esc(JSON.stringify({ type: "alerts", urgency: u })) + '\'><span class="n">' + cnt[u] + '</span><span class="l">' + u + "</span></button>" }).join("") + "</div>";
    var acts = smartActions();
    if (acts.length) html += '<div class="card"><div class="chead"><h2>פעולות מומלצות</h2><span class="xs muted">לפי סדר חשיבות</span></div><div class="acts">' + acts.map(function (x) {
      return '<button type="button" class="act u-' + esc(x.u) + '" data-act=\'' + esc(JSON.stringify(x.act)) + '\'><span class="n">' + esc(x.n) + "</span><b>" + esc(x.title) + '</b><span class="clamp2">' + esc(x.why) + "</span></button>" }).join("") + "</div></div>";
    var top = sortAlerts(open.slice()).slice(0, 5);
    if (top.length) html += '<div class="sect-label">פגיעויות מובילות</div><div class="list">' + top.map(alertRow).join("") + '</div><button class="btn block" data-act=\'{"type":"alerts"}\'>לכל ההתראות</button>';
    var cids = Object.keys(S.clients);
    if (cids.length) html += '<div class="sect-label">מצב לפי חברה</div><div class="list">' + cids.map(companyRow).join("") + "</div>";
    html += installCard();
    el.innerHTML = html;
    bindRows(el);
    if ($("ov-news")) $("ov-news").onclick = function () { S.nf.date = Ed.date; setTab("news") };
    $("ov-scan").onclick = function () { runScan(false) };
    paintHero();
  }
  function heroHtml(title, line) {
    return '<div class="hero"><div class="hero-txt"><span class="eyebrow">' + esc(new Date().toLocaleDateString("he-IL", { timeZone: "Asia/Jerusalem", weekday: "long", day: "numeric", month: "long" })) + "</span><h1>" + esc(title) + "</h1>" + [].concat(line).map(function (l) { return "<p>" + esc(l) + "</p>" }).join("") + '</div><canvas id="hero-globe" aria-hidden="true"></canvas></div>';
  }

  /* ================= NEWS ================= */
  function findItem(date, id) { var Ed = S.editions[date] || {}; return (Ed.items || []).filter(function (x) { return x.id === id })[0] || {} }
  function taskKey(date, i) { return "t-" + date + "-" + i }
  /* companies in the news: every story of the last month about the same company, in one place */
  var VIDX = { stamp: "", map: {} };
  function vendorIndex() {
    var dates = editionDates(), stamp = dates.map(function (d) { return d + (S.editions[d].generated_at || "") + (S.editions[d].items || []).length }).join("|");
    if (stamp === VIDX.stamp) return VIDX.map;
    var map = {};
    dates.forEach(function (d) {
      (S.editions[d].items || []).forEach(function (it) {
        var seen = {};
        (it.vendors || []).forEach(function (v) {
          var name = String(v || "").trim(), k = name.toLowerCase();
          if (!k || seen[k]) return; seen[k] = 1;
          (map[k] || (map[k] = { key: k, name: name, items: [] })).items.push({ date: d, it: it });
        });
      });
    });
    VIDX = { stamp: stamp, map: map };
    return map;
  }
  function vendorChip(name) {
    var g = vendorIndex()[String(name || "").trim().toLowerCase()];
    if (!g || g.items.length < 2) return '<span class="chip sm" dir="' + dirOf(name) + '">' + esc(name) + "</span>";
    return '<button type="button" class="chip sm vd" data-vendor="' + esc(g.key) + '"><bdi>' + esc(g.name) + '</bdi><span class="n">' + g.items.length + "</span></button>";
  }
  function vendorChips(it, skip) {
    var X = vendorIndex(), seen = {};
    var gs = (it.vendors || []).map(function (v) { return X[String(v || "").trim().toLowerCase()] }).filter(function (g) { if (!g || g.items.length < 2 || seen[g.key] || g.key === skip) return false; seen[g.key] = 1; return true });
    return gs.length ? '<div class="chips wrap"><span class="xs muted">ידיעות על:</span>' + gs.map(function (g) { return vendorChip(g.name) }).join("") + "</div>" : "";
  }
  function vendorPanel(key) {
    var top = PANELS[PANELS.length - 1]; if (top && top.vkey === key) return;
    var g0 = vendorIndex()[key] || {};
    var spec = pushPanel({ title: g0.name || "חברה", render: function () {
      var g = vendorIndex()[key]; if (!g) return '<div class="card empty">אין ידיעות על החברה בחודש האחרון</div>';
      var byDate = {}; g.items.forEach(function (x) { (byDate[x.date] = byDate[x.date] || []).push(x.it) });
      var days = Object.keys(byDate).sort().reverse();
      var na = allLive().filter(function (a) { return isOpen(a) && (a._L.vendor || "").toLowerCase() === key }).length;
      return '<div class="card vhero"><h2 dir="' + dirOf(g.name) + '">' + esc(g.name) + '</h2><div class="vstat"><b>' + g.items.length + "</b> ידיעות ב-" + days.length + " גיליונות" + (days.length > 1 ? ", מ-" + esc(fmt(days[days.length - 1])) + " עד " + esc(fmt(days[0])) : ", " + esc(fmt(days[0]))) + "</div>" +
        (na ? '<button type="button" class="btn block" style="margin-top:10px" data-act="' + esc(JSON.stringify({ type: "alerts", q: key, status: "open" })) + '">' + na + " התראות פתוחות על " + esc(g.name) + "</button>" : "") + "</div>" +
        days.map(function (d) {
          var dt = new Date(d + "T12:00:00Z");
          return '<h3 class="vday">' + esc(dt.toLocaleDateString("he-IL", { weekday: "long", timeZone: "Asia/Jerusalem" })) + " · " + esc(fmt(d)) + '</h3><div class="list">' + byDate[d].map(function (it) { return newsCard(it, d, key) }).join("") + "</div>";
        }).join("");
    }, bind: function (b) { bindRows(b) } });
    spec.vkey = key;
  }
  function newsCard(it, date, skipVendor) {
    var cos = itemCompanies(it), alerted = {};
    Object.keys(S.alerts).forEach(function (k) { alerted[S.alerts[k].cve] = 1 });
    return '<div class="ncard u-' + (SEV_U[it.severity] || "נמוכה") + '" role="button" tabindex="0" data-item="' + esc(date + "|" + it.id) + '"><div class="pills"><span class="pill" style="color:var(--u)">' + esc(it.severity || "מידע") + "</span>" + (it.top ? '<span class="pill top">חשוב היום</span>' : "") + (it.israel ? '<span class="pill" style="color:var(--accent)">ישראל</span>' : '<span class="pill muted">עולם</span>') +
      (it.published ? '<span class="xs muted">' + esc(fmt(it.published)) + "</span>" : "") + "</div>" +
      '<h3 dir="' + dirOf(it.title) + '">' + esc(it.title) + '</h3><p class="clamp4" dir="' + dirOf(it.body) + '">' + esc(it.body) + "</p>" +
      vendorChips(it, skipVendor) +
      ((it.also || []).length ? '<div class="xs muted">דיווחו גם: ' + it.also.map(function (o) { return esc(o.name) }).join(", ") + "</div>" : "") +
      ((it.cves || []).length ? '<div class="chips wrap">' + it.cves.map(function (c) { return alerted[c] ? '<button type="button" class="chip sm hot" data-gocve="' + esc(c) + '">' + esc(c) + " · יש התראה</button>" : '<span class="chip sm mono">' + esc(c) + "</span>" }).join("") + "</div>" : "") +
      (cos.length ? '<div class="chips wrap"><span class="xs muted">רלוונטי ל:</span>' + cos.map(function (cid) { return '<button type="button" class="chip sm co" data-goco="' + esc(cid) + '">' + esc(S.clients[cid].name) + "</button>" }).join("") + "</div>" : "") +
      '<div class="nfoot"><span>' + esc(it.source_name || "מקור") + '</span><span class="host">' + esc(hostOf(it.source_url)) + '</span><button type="button" class="link" data-share="' + esc(date + "|" + it.id) + '" aria-label="שיתוף">' + IC.share.replace("<svg", '<svg width="20" height="20"') + "</button></div></div>";
  }
  function renderNews() {
    var el = $("v-news"), dates = editionDates();
    if (!dates.length) { el.innerHTML = '<div class="card empty">' + (navigator.onLine ? "מוריד את העיתון…" : "אין רשת. העיתון יורד אוטומטית בפתיחה הבאה עם רשת.") + '<br><br><button class="btn primary" id="nw-retry">רענן</button></div>'; $("nw-retry").onclick = function () { refreshAll(true) }; return }
    if (!S.nf.date || !S.editions[S.nf.date]) S.nf.date = dates[0];
    var Ed = S.editions[S.nf.date], f = S.nf, h = Ed.headline || {};
    var html = (Ed.auto ? '<div class="aibar">' + aiLine(true) + "</div>" : "") + '<div class="datebar" role="tablist" aria-label="גיליונות">' + dates.map(function (d) {
      var dt = new Date(d + "T12:00:00Z");
      return '<button type="button" class="dchip" data-date="' + d + '" aria-pressed="' + (d === S.nf.date) + '"><span>' + esc(dt.toLocaleDateString("he-IL", { weekday: "short", timeZone: "Asia/Jerusalem" })) + "</span><b>" + esc(dt.toLocaleDateString("he-IL", { day: "numeric", month: "numeric", timeZone: "Asia/Jerusalem" })) + "</b></button>" }).join("") + "</div>";
    var rv = Ed.auto ? '<div class="xs muted">' + (Ed.ai_at ? "נכתב בעברית מתוך המקורות" : (Ed.items || []).every(function (x) { return isHe(x.title + " " + x.body) }) ? "נאסף אוטומטית מהמקורות" : "בשפת המקור") + ", עודכן " + esc(fmt(Ed.generated_at, true)) + ". כל ידיעה מקושרת למקור המלא.</div>"
      : Ed.reviewed_at ? '<div class="rv ok"><span>הגיליון נבדק ואושר לשליחה · ' + esc(fmt(Ed.reviewed_at, true)) + '</span><button class="link" id="n-unrev">בטל</button></div>'
      : '<div class="rv"><span>הגיליון טרם נבדק. הידיעות נאספו אוטומטית מהרשת, פתח את המקורות של הידיעות החשובות לפני שליחה ללקוחות.</span><button class="link" id="n-rev">סמן כנבדק</button></div>';
    html += '<div class="mast"><div class="kicker">גיליון ' + esc(fmt(Ed.date)) + (Ed.window ? " · " + esc(Ed.window) : "") + " · " + (Ed.items || []).length + ' ידיעות</div><h2 dir="' + dirOf(h.title) + '">' + esc(h.title || "") + '</h2><p class="lead" dir="' + dirOf(h.body) + '">' + esc(h.body || "") + "</p>" +
      (h.source_url ? '<a class="small" href="' + safeHref(h.source_url) + '" target="_blank" rel="noopener">' + esc(h.source_name || "מקור") + " ›</a>" : "") +
      ((Ed.summary || []).length ? '<h3 style="margin-top:6px">' + (Ed.auto ? "החשובות היום" : "תקציר מנהלים") + '</h3><ul class="sum">' + Ed.summary.map(function (x) { return '<li dir="' + dirOf(x) + '">' + esc(x) + "</li>" }).join("") + "</ul>" : "") + rv + "</div>";
    html += '<div class="search">' + IC.search + '<input type="search" id="n-q" placeholder="חיפוש בידיעות, יצרן או CVE" value="' + esc(f.q) + '" aria-label="חיפוש בידיעות" enterkeyhint="search"></div>';
    var counts = {}; (Ed.items || []).forEach(function (it) { counts[secOf(it)] = (counts[secOf(it)] || 0) + 1 });
    html += '<div class="chips"><button type="button" class="chip" data-sec="" aria-pressed="' + !f.section + '">הכל <span class="n">' + (Ed.items || []).length + "</span></button>" + SECTIONS.filter(function (s) { return counts[s] }).map(function (s) { return '<button type="button" class="chip" data-sec="' + esc(s) + '" aria-pressed="' + (f.section === s) + '">' + esc(s) + ' <span class="n">' + counts[s] + "</span></button>" }).join("") + "</div>";
    var fc = {}; (Ed.items || []).forEach(function (it) { (it.sectors || []).forEach(function (x) { fc[x] = (fc[x] || 0) + 1 }) });
    html += '<div class="chips"><span class="xs muted" style="align-self:center;flex:none">ענפים במוקד:</span>' + FOCUS.map(function (x) { return '<button type="button" class="chip sm" data-sector="' + x + '" aria-pressed="' + (f.sector === x) + '">' + esc(sectorName(x)) + ' <span class="n">' + (fc[x] || 0) + "</span></button>" }).join("") + "</div>";
    html += '<div class="selects"><select id="n-client" aria-label="רלוונטי לחברה"><option value="">כל הידיעות</option>' + Object.keys(S.clients).map(function (id) { return '<option value="' + esc(id) + '"' + (id === f.client ? " selected" : "") + ">רלוונטי ל" + esc(S.clients[id].name) + "</option>" }).join("") + "</select>" +
      '<select id="n-sev" aria-label="חומרה"><option value="">כל רמות החומרה</option>' + ["קריטי", "גבוה", "בינוני", "מידע"].map(function (s) { return "<option" + (f.sev === s ? " selected" : "") + ">" + s + "</option>" }).join("") + "</select></div>";
    html += '<div id="n-results" style="display:grid;grid-template-columns:minmax(0,1fr);gap:14px">' + newsResults(Ed) + "</div>";
    el.innerHTML = html;
    bindNewsResults(el);
    el.querySelectorAll("[data-date]").forEach(function (b) { b.onclick = function () { S.nf.date = b.dataset.date; renderNews(); window.scrollTo(0, 0) } });
    el.querySelectorAll("[data-sec]").forEach(function (b) { b.onclick = function () { S.nf.section = b.dataset.sec; renderNews() } });
    el.querySelectorAll("[data-sector]").forEach(function (b) { b.onclick = function () { S.nf.sector = S.nf.sector === b.dataset.sector ? "" : b.dataset.sector; renderNews() } });
    $("n-client").onchange = function (e) { S.nf.client = e.target.value; renderNews() };
    $("n-sev").onchange = function (e) { S.nf.sev = e.target.value; renderNews() };
    /* search updates only the results, so the iPhone keyboard stays open */
    var qt = 0; $("n-q").oninput = function (e) { clearTimeout(qt); qt = setTimeout(function () { S.nf.q = e.target.value.trim().toLowerCase(); var r = $("n-results"); r.innerHTML = newsResults(S.editions[S.nf.date]); bindNewsResults(r) }, 200) };
    if ($("n-rev")) $("n-rev").onclick = function () { setReviewed(Ed.date, nowIso()) };
    if ($("n-unrev")) $("n-unrev").onclick = function () { setReviewed(Ed.date, null) };
  }
  function bindNewsResults(root) {
    bindRows(root);
    root.querySelectorAll("[data-task]").forEach(function (cb) { cb.onchange = function () { S.tasks[cb.dataset.task] = cb.checked; ST.kvSet("tasks", S.tasks); cb.nextElementSibling.className = cb.checked ? "done" : "" } });
  }
  function newsResults(Ed) {
    var f = S.nf, html = "";
    var items = (Ed.items || []).filter(function (it) {
      if (f.section && secOf(it) !== f.section) return false;
      if (f.sector && (it.sectors || []).indexOf(f.sector) < 0) return false;
      if (f.sev && it.severity !== f.sev) return false;
      if (f.client && !itemReasons(it, f.client).length) return false;
      if (f.q) { var hh = (it.title + " " + it.body + " " + (it.vendors || []).join(" ") + " " + (it.cves || []).join(" ")).toLowerCase(); if (hh.indexOf(f.q) < 0) return false }
      return true;
    });
    if (!items.length) html += '<div class="card empty">אין ידיעות שתואמות לסינון</div>';
    var tops = f.section ? [] : items.filter(function (it) { return it.top }).sort(function (a, b) { return (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0) });
    if (tops.length) html += '<section class="nsec"><h2 style="color:var(--accent)">החשובות היום <span class="n">' + tops.length + "</span></h2>" + tops.map(function (it) { return newsCard(it, Ed.date) }).join("") + "</section>";
    SECTIONS.forEach(function (sec) {
      var L = items.filter(function (it) { return secOf(it) === sec && tops.indexOf(it) < 0 }).sort(function (a, b) { return (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0) });
      if (L.length) html += '<section class="nsec"><h2>' + esc(sec) + ' <span class="n">' + L.length + "</span></h2>" + L.map(function (it) { return newsCard(it, Ed.date) }).join("") + "</section>";
    });
    if ((Ed.tasks || []).length) html += '<div class="card"><h2>משימות להיום</h2><ul class="tasks">' + Ed.tasks.map(function (t, i) { var k = taskKey(Ed.date, i), on = !!S.tasks[k]; return '<li><label><input type="checkbox" data-task="' + k + '"' + (on ? " checked" : "") + '><span class="' + (on ? "done" : "") + '">' + esc(t) + "</span></label></li>" }).join("") + "</ul></div>";
    html += '<div class="card"><h2>מועדים קרובים</h2>' + ((Ed.deadlines || []).length ? '<ul class="dl">' + Ed.deadlines.map(function (d) { return '<li><span class="mono">' + esc(fmt(d.date)) + "</span>" + (d.source_url ? '<a href="' + safeHref(d.source_url) + '" target="_blank" rel="noopener">' + esc(d.title) + "</a>" : esc(d.title)) + "</li>" }).join("") + "</ul>" : '<p class="small muted">לא פורסמו מועדים בגיליון זה</p>') + "</div>";
    return html;
  }
  function setReviewed(date, v) { var Ed = Object.assign({}, S.editions[date], { reviewed_at: v, _local_at: nowIso() }); S.editions[date] = Ed; ST.put("editions", date, Ed); renderNews(); toast(v ? "הגיליון סומן כנבדק" : "האישור בוטל") }

  function itemPanel(date, id) {
    pushPanel({ title: "ידיעה", actions: [{ label: "שיתוף", icon: "share", run: function () { var it = findItem(date, id); shareText(it.title, it.title + "\n\n" + it.body + "\n\n" + (it.source_name || "") + " " + (it.source_url || "")) } }],
      render: function () {
        var it = findItem(date, id), cos = Object.keys(S.clients), alerted = {};
        Object.keys(S.alerts).forEach(function (k) { alerted[S.alerts[k].cve] = 1 });
        var rel = cos.map(function (cid) { return { cid: cid, r: itemReasons(it, cid) } }).filter(function (x) { return x.r.length });
        return '<div class="dhead u-' + (SEV_U[it.severity] || "נמוכה") + '"><div class="pills"><span class="pill" style="color:var(--u)">' + esc(it.severity || "מידע") + "</span>" + (it.top ? '<span class="pill top">חשוב היום</span>' : "") + (it.israel ? '<span class="pill" style="color:var(--accent)">ישראל</span>' : '<span class="pill muted">עולם</span>') + '<span class="pill muted">' + esc(secOf(it)) + "</span></div>" +
          '<h2 style="font-size:1.25rem" dir="' + dirOf(it.title) + '">' + esc(it.title) + '</h2><div class="xs muted">' + esc(it.source_name || "") + (it.published ? " · פורסם " + esc(fmt(it.published)) : "") + " · גיליון " + esc(fmt(date)) + "</div></div>" +
          '<div class="card"><p style="line-height:1.75" dir="' + dirOf(it.body) + '">' + esc(it.body) + "</p>" +
          ((it.also || []).length ? '<div class="small" style="margin-top:10px"><b>דיווחו גם:</b> ' + it.also.map(function (o) { return '<a href="' + safeHref(o.url) + '" target="_blank" rel="noopener">' + esc(o.name) + "</a>" }).join(" · ") + "</div>" : "") + "</div>" +
          '<div class="btns grid2"><a class="btn primary" href="' + safeHref(it.source_url) + '" target="_blank" rel="noopener">' + IC.ext + "פתח מקור</a><button class=\"btn\" id=\"it-co\">" + IC.mail + "עדכון לחברה</button></div>" +
          '<div class="card"><h3>ענף עיסוק</h3><div class="chips wrap" style="margin-top:8px">' + ((it.sectors || []).length ? it.sectors.map(function (x) { return '<span class="chip sm">' + esc(sectorName(x) || x) + "</span>" }).join("") : '<span class="chip sm">כל הענפים</span>') + "</div>" +
          ((it.vendors || []).length ? '<h3 style="margin-top:12px">חברות ויצרנים</h3><div class="chips wrap" style="margin-top:8px">' + it.vendors.map(vendorChip).join("") + "</div>" : "") +
          ((it.cves || []).length ? '<h3 style="margin-top:12px">פגיעויות</h3><div class="chips wrap" style="margin-top:8px">' + it.cves.map(function (c) { return alerted[c] ? '<button type="button" class="chip sm hot" data-gocve="' + esc(c) + '">' + esc(c) + " · יש התראה</button>" : '<span class="chip sm mono">' + esc(c) + "</span>" }).join("") + "</div>" : "") + "</div>" +
          '<div class="card"><h3>רלוונטיות לחברות</h3>' + (rel.length ? '<div class="list" style="margin-top:8px">' + rel.map(function (x) { return '<button type="button" class="crow" data-company="' + esc(x.cid) + '"><b>' + esc(S.clients[x.cid].name) + '</b><span></span><span class="small muted" style="grid-column:1/-1">' + esc(x.r.join(" · ")) + "</span></button>" }).join("") + "</div>" : '<p class="small muted" style="margin-top:6px">לא נמצאה התאמה לעיסוק, לכלים או להתראות של החברות במכשיר</p>') + "</div>" +
          '<div class="note">מקור: <a href="' + safeHref(it.source_url) + '" target="_blank" rel="noopener" class="ltr">' + esc(it.source_url || "") + "</a></div>";
      },
      bind: function (b) {
        bindRows(b);
        b.querySelector("#it-co").onclick = function () {
          var it = findItem(date, id), cos = itemCompanies(it), all = Object.keys(S.clients);
          if (!all.length) { composeSheet(newsEmail(it, "")); return }
          if (cos.length === 1) { composeSheet(newsEmail(it, cos[0])); return }
          openSheet("עדכון לאיזו חברה?", '<div class="pickl">' + all.map(function (cid) { var r = itemReasons(it, cid); return '<button type="button" class="pick" data-pc="' + esc(cid) + '"><b>' + esc(S.clients[cid].name) + "</b><span>" + esc(r.length ? r.join(" · ") : "ללא התאמה ישירה") + "</span></button>" }).join("") + "</div>", function (sb) {
            sb.querySelectorAll("[data-pc]").forEach(function (x) { x.onclick = function () { composeSheet(newsEmail(it, x.dataset.pc)) } });
          });
        };
      } });
  }
  function newsEmail(it, cid) {
    var cl = S.clients[cid] || {}, tlp = cl.tlp || "TLP:AMBER", r = cid ? itemReasons(it, cid) : [];
    var lines = ["שלום,", "", "להלן עדכון אבטחה" + (r.length ? " שרלוונטי לארגונכם" : "") + ".", "", it.title || "", it.body || ""];
    if (r.length) lines.push("", "הרלוונטיות לארגון: " + r.join(", ") + ".");
    if ((it.cves || []).length) lines.push("מזהי פגיעות: " + it.cves.join(", "));
    lines.push("", "מקור: " + (it.source_name || "") + " " + (it.source_url || ""));
    lines.push("", "נשמח לעמוד לרשותכם בכל שאלה.", "", cl.signature || defaultSignature(), "", tlp + ": המידע מיועד לנמענים ולארגונם בלבד.");
    return { kind: "news", clientId: cid, ids: [], to: cl.contact_emails || "", subject: "[" + tlp + "] עדכון אבטחה: " + (it.title || ""), body: lines.join("\n") };
  }

  /* ================= ALERTS ================= */
  function alertMatch(a, f, skipUrg) {
    var L = a._L;
    if (f.status === "open" && !isOpen(a)) return false;
    if (f.status && f.status !== "open" && a.status !== f.status) return false;
    if (f.client && a.client_id !== f.client) return false;
    if (!skipUrg && f.urgency && L.urgency !== f.urgency) return false;
    if (f.vs && L.vs !== f.vs) return false;
    if (f.kev && !L.kev) return false;
    if (f.exp && !L.exposed) return false;
    if (f.q) { var h = (a.cve + " " + (L.tools || "") + " " + clientName(a) + " " + titleOf(L.c)).toLowerCase(); if (h.indexOf(f.q) < 0) return false }
    return true;
  }
  function renderAlerts() {
    var el = $("v-alerts"), f = S.af, A = allLive();
    measureTop();
    if (!A.length) { el.innerHTML = '<div class="ptitle"><div><h1>התראות</h1></div></div><div class="card empty">אין התראות במכשיר.<br>ייבא קובץ נתונים, או הוסף חברה עם כלי הגנה והפעל סריקה.<br><br><div class="btns" style="justify-content:center"><button class="btn primary" id="al-imp">ייבוא קובץ</button><button class="btn" id="al-scan">סריקה חיה</button></div></div>'; $("al-imp").onclick = pickFile; $("al-scan").onclick = function () { runScan(false) }; return }
    var parts = alertParts();
    var html = '<div id="a-kpis">' + parts.kpis + "</div>";
    html += '<div class="search">' + IC.search + '<input type="search" id="a-q" placeholder="חיפוש CVE, יצרן, מוצר או חברה" value="' + esc(f.q) + '" aria-label="חיפוש התראות" enterkeyhint="search"></div>';
    html += '<div class="selects"><select id="a-status" aria-label="סטטוס"><option value="open"' + (f.status === "open" ? " selected" : "") + '>פתוחות</option><option value=""' + (!f.status ? " selected" : "") + ">כל הסטטוסים</option>" + STATUSES.map(function (s) { return "<option" + (f.status === s ? " selected" : "") + ">" + s + "</option>" }).join("") + "</select>" +
      '<select id="a-client" aria-label="חברה"><option value="">כל החברות</option>' + Object.keys(S.clients).map(function (id) { return '<option value="' + esc(id) + '"' + (f.client === id ? " selected" : "") + ">" + esc(S.clients[id].name) + "</option>" }).join("") + "</select></div>";
    html += '<div class="chips"><button type="button" class="chip" id="a-kev" aria-pressed="' + f.kev + '">ב-KEV בלבד</button><button type="button" class="chip" id="a-exp" aria-pressed="' + f.exp + '">חשופים לאינטרנט</button>' +
      ["מושפע", "דרוש אימות", "לא הוזנה גרסה", "לא מושפע"].map(function (v) { return '<button type="button" class="chip" data-vs="' + v + '" aria-pressed="' + (f.vs === v) + '">' + v + "</button>" }).join("") + "</div>";
    var appr = f.client ? A.filter(function (a) { return a.client_id === f.client && a.status === "אושר לשליחה" }) : [];
    if (appr.length) html += '<button class="btn primary block" id="a-bulk">' + IC.mail + "התראה מרוכזת ל" + esc(S.clients[f.client].name) + " (" + appr.length + " מאושרות)</button>";
    html += '<div id="a-results" style="display:grid;grid-template-columns:minmax(0,1fr);gap:8px">' + parts.results + "</div>";
    html += '<div class="note">ההתראות מבוססות על רשומות CVE ועל קטלוג KEV של CISA, לפי שם היצרן והמוצר במלאי. היעדר התראה אינו הוכחה להיעדר פגיעות. לכלים קריטיים מומלץ להירשם גם להודעות האבטחה של היצרן.</div>';
    el.innerHTML = html;
    bindAlertParts(el);
    el.querySelectorAll("[data-vs]").forEach(function (b) { b.onclick = function () { S.af.vs = S.af.vs === b.dataset.vs ? "" : b.dataset.vs; renderAlerts() } });
    $("a-kev").onclick = function () { S.af.kev = !S.af.kev; renderAlerts() };
    $("a-exp").onclick = function () { S.af.exp = !S.af.exp; renderAlerts() };
    $("a-status").onchange = function (e) { S.af.status = e.target.value; renderAlerts() };
    $("a-client").onchange = function (e) { S.af.client = e.target.value; renderAlerts() };
    /* search updates only the counts and the list, so the iPhone keyboard stays open */
    var qt = 0; $("a-q").oninput = function (e) { clearTimeout(qt); qt = setTimeout(function () { S.af.q = e.target.value.trim().toLowerCase(); S.af.limit = 60; var p = alertParts(); $("a-kpis").innerHTML = p.kpis; $("a-results").innerHTML = p.results; bindAlertParts(el) }, 200) };
    if ($("a-bulk")) $("a-bulk").onclick = function () { composeSheet(buildEmail(appr.map(function (a) { return a._id }), f.client)) };
  }
  function alertParts() {
    var f = S.af, base = allLive().filter(function (a) { return alertMatch(a, f, true) });
    var list = sortAlerts(base.filter(function (a) { return !f.urgency || a._L.urgency === f.urgency }));
    var cnt = {}; base.forEach(function (a) { cnt[a._L.urgency] = (cnt[a._L.urgency] || 0) + 1 });
    var kpis = '<div class="kpis">' + URG.map(function (u) { return '<button type="button" class="kpi u-' + u + '" data-urg="' + u + '" aria-pressed="' + (f.urgency === u) + '"><span class="n">' + (cnt[u] || 0) + '</span><span class="l">' + u + "</span></button>" }).join("") + "</div>";
    var groups = vendorGroups(list), open = f.open || (f.open = {}), lim = f.glim || (f.glim = {});
    /* a short result (one vendor, or a search) opens by itself; a tap on a vendor wins */
    var auto = groups.length <= 2 || (!!f.q && groups.length <= 4);
    var r = '<div class="xs muted" style="margin:0 4px">' + list.length + " התראות" + (f.urgency ? " בדחיפות " + f.urgency : "") + (groups.length > 1 ? " · " + groups.length + " יצרנים" : "") + "</div>";
    if (!list.length) r += '<div class="card empty">אין התראות שתואמות לסינון</div>';
    r += '<div class="vgroups">' + groups.map(function (g) { return vendorGroupHtml(g, open[g.key] != null ? open[g.key] : auto, lim[g.key] || 30) }).join("") + "</div>";
    return { kpis: kpis, results: r };
  }
  /* alerts by vendor: one closed row per vendor, the most urgent first */
  var URG_PL = { "מיידית": "מיידיות", "גבוהה": "גבוהות", "בינונית": "בינוניות", "נמוכה": "נמוכות" };
  function vendorGroups(list) {
    var by = {}, out = [];
    list.forEach(function (a) {
      var name = (a._L.vendor || "").trim() || "אחר", key = name.toLowerCase();
      var g = by[key] || (by[key] = out[out.push({ key: key, name: name, items: [], cnt: {} }) - 1]);
      g.items.push(a); g.cnt[a._L.urgency] = (g.cnt[a._L.urgency] || 0) + 1;
    });
    return out.sort(function (x, y) { for (var i = 0; i < URG.length; i++) { var d = (y.cnt[URG[i]] || 0) - (x.cnt[URG[i]] || 0); if (d) return d } return y.items.length - x.items.length || x.name.localeCompare(y.name) });
  }
  function vendorGroupHtml(g, open, limit) {
    var present = URG.filter(function (u) { return g.cnt[u] }), top = present[0] || "נמוכה";
    var h = '<div class="vgroup u-' + top + (open ? " open" : "") + '"><button type="button" class="vhead" data-vg="' + esc(g.key) + '" aria-expanded="' + open + '">' +
      '<span class="vn" dir="' + dirOf(g.name) + '">' + esc(g.name) + '</span><span class="vc">' + g.items.length + "</span>" +
      '<span class="vu">' + present.map(function (u) { var n = g.cnt[u]; return '<span class="u-' + u + '"><i aria-hidden="true"></i>' + (present.length === 1 ? (n === 1 ? "דחיפות " + u : "כולן " + URG_PL[u]) : n + " " + (n === 1 ? u : URG_PL[u])) + "</span>" }).join("") + "</span>" +
      '<svg class="vchev" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true"><path d="M6 9l6 6 6-6" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg></button>';
    if (open) {
      h += '<div class="list vbody">' + g.items.slice(0, limit).map(alertRow).join("") +
        (g.items.length > limit ? '<button type="button" class="btn block" data-vmore="' + esc(g.key) + '">הצג עוד ' + Math.min(30, g.items.length - limit) + " מתוך " + (g.items.length - limit) + "</button>" : "") + "</div>";
    }
    return h + "</div>";
  }
  function redrawAlertResults(el, keepKey) {
    var p = alertParts(); $("a-kpis").innerHTML = p.kpis; $("a-results").innerHTML = p.results; bindAlertParts(el);
    if (keepKey) {  /* after closing a long list, bring its vendor row back into view */
      var hd = el.querySelector('[data-vg="' + CSS.escape(keepKey) + '"]'), topH = (document.querySelector(".top") || {}).offsetHeight || 0;
      if (hd && hd.getBoundingClientRect().top < topH) window.scrollTo({ top: window.scrollY + hd.getBoundingClientRect().top - topH - 8 });
    }
  }
  function bindAlertParts(el) {
    bindRows($("a-results"));
    el.querySelectorAll("[data-urg]").forEach(function (b) { b.onclick = function () { S.af.urgency = S.af.urgency === b.dataset.urg ? "" : b.dataset.urg; S.af.limit = 60; renderAlerts() } });
    el.querySelectorAll("[data-vg]").forEach(function (b) { b.onclick = function () { var k = b.dataset.vg, was = b.getAttribute("aria-expanded") === "true"; S.af.open[k] = !was; redrawAlertResults(el, was ? k : "") } });
    el.querySelectorAll("[data-vmore]").forEach(function (b) { b.onclick = function () { var k = b.dataset.vmore; S.af.glim[k] = (S.af.glim[k] || 30) + 30; redrawAlertResults(el, "") } });
  }
  function exploitText(c) {
    var parts = [];
    if (c.kev && c.kev.in_kev) parts.push("כן. נכללת בקטלוג KEV של CISA מתאריך " + fmt(c.kev.date_added));
    var e = ((c.ssvc || {}).Exploitation || "").toLowerCase();
    if (e === "active" && !(c.kev && c.kev.in_kev)) parts.push("CISA סימנה ניצול פעיל (SSVC)");
    if (e === "poc") parts.push("פורסם קוד הוכחה (PoC) לפי CISA");
    if (!parts.length) parts.push(e === "none" ? "לא ידוע על ניצול לפי CISA" : "לא דווח ניצול בפועל במקורות");
    return parts.join(". ");
  }
  function cvssLine(c) { var p = c.cvss; if (!p) return "לא פורסם ציון"; return "CVSS " + p.version + " " + p.score + " (" + (SEV_HE[p.severity] || p.severity || "") + "), לפי " + (p.source === "CNA" ? "היצרן" : "CISA") }
  function fact(k, v) { return '<div class="fact"><span class="k">' + k + '</span><span class="v">' + v + "</span></div>" }
  function verList(L) { return (L || []).length ? L.map(function (x) { return "<div><bdi>" + esc(x) + "</bdi></div>" }).join("") : '<span class="muted">לא פורט ברשומה</span>' }
  function alertPanel(id) {
    var spec = pushPanel({ title: (S.alerts[id] || {}).cve || "התראה", actions: [{ label: "הפק התראה ללקוח", icon: "share", run: function () { composeSheet(buildEmail([id], S.alerts[id].client_id)) } }],
      render: function () {
        var a = Object.assign({ _id: id }, S.alerts[id]); if (!S.alerts[id]) return '<div class="card empty">ההתראה לא נמצאה</div>';
        var L = E.live(a, S.cves, S.clients), c = L.c || {}, k = c.kev || {}, ss = c.ssvc || {}, cl = S.clients[a.client_id] || {};
        var tools = (a.tool_ids || []).map(function (tid) { return (cl.tools || []).filter(function (t) { return t.id === tid })[0] }).filter(Boolean);
        var refs = (c.references || []).slice(0, 10).map(function (r) { return '<li><a href="' + safeHref(r.url) + '" target="_blank" rel="noopener">' + esc(r.url) + "</a>" + (r.tags && r.tags.length ? ' <span class="muted xs">' + esc(r.tags.join(", ")) + "</span>" : "") + "</li>" }).join("");
        var allScores = (c.cvss_all || []).map(function (s) { return '<span class="mono">' + esc(s.source + " " + s.version + ": " + s.score) + "</span>" }).join(" , ");
        return '<div class="dhead u-' + esc(L.urgency) + '"><div class="pills"><span class="pill" style="color:var(--u)">דחיפות ' + esc(L.urgency) + "</span>" + (L.kev ? '<span class="pill solid">KEV</span>' : "") +
          '<span class="pill ' + vsc(L.vs) + '">' + esc(L.vs) + '</span><span class="pill ' + stClass(a.status) + '">' + esc(a.status) + "</span>" + (L.exposed ? '<span class="pill" style="color:var(--high)">חשוף לאינטרנט</span>' : "") +
          (L.escalated ? '<span class="pill" style="color:var(--crit)">הוחמרה מאז שנוצרה (' + esc(a.urgency) + ")</span>" : "") + (a.origin === "device" ? '<span class="pill muted">נמצאה במכשיר</span>' : "") + "</div>" +
          '<div class="cvebig">' + esc(a.cve) + '</div><div class="ttl clamp4">' + esc(titleOf(c)) + '</div><div class="small muted">' + esc(clientName(a)) + " · " + esc(L.tools) + "</div></div>" +
          '<div class="facts u-' + esc(L.urgency) + '">' +
            fact("ציון CVSS", c.cvss ? '<span class="big">' + esc(c.cvss.score) + "</span> " + esc(SEV_HE[c.cvss.severity] || c.cvss.severity || "") : "לא פורסם") +
            fact("מקור הציון", c.cvss ? esc((c.cvss.source === "CNA" ? "היצרן" : "CISA") + ", CVSS " + c.cvss.version) : "-") +
            fact("ניצול בפועל", esc(exploitText(c))) +
            fact("שימוש בכופרה (KEV)", k.in_kev ? esc(k.ransomware === "Known" ? "ידוע" : "לא ידוע") : "-") +
            fact("גרסה אצל הלקוח", L.ver ? '<span class="mono">' + esc(L.ver) + "</span>" : "לא הוזנה") +
            fact("פורסם", esc(fmt(c.published) || "-")) +
          "</div>" +
          '<div class="card"><h3>הערכת גרסה</h3><div class="' + vsc(L.vs) + '" style="font-weight:650;margin-top:4px">' + esc(L.vs) + '</div><div class="small muted">' + esc(L.note || "") + "</div>" +
            (tools.length ? '<div class="form" style="margin-top:10px">' + tools.map(function (t) { return '<div class="qv"><span class="small">' + esc(t.vendor + " " + t.product) + '</span><input id="qv-' + esc(t.id) + '" value="' + esc(t.version || "") + '" placeholder="גרסה מותקנת" inputmode="decimal" autocomplete="off" autocapitalize="off" spellcheck="false"><button class="btn" data-qv="' + esc(t.id) + '">שמור</button></div>' }).join("") + "</div>" : "") + "</div>" +
          '<div class="card"><h3>טיפול</h3><div class="stacts" style="margin-top:8px">' +
            ["בבדיקה", "אושר לשליחה", "טופל", "לא רלוונטי", "חדש"].filter(function (s) { return s !== a.status }).map(function (s) { return '<button class="btn" data-st="' + s + '">' + (s === "חדש" ? "החזר לחדש" : "סמן " + s) + "</button>" }).join("") + "</div>" +
            '<div class="field" style="margin-top:12px"><label for="note">הערת מנהל אבטחה (נכנסת להתראה ללקוח)</label><textarea id="note" placeholder="למשל: אצלכם השירות חשוף לאינטרנט, מומלץ לטפל עוד היום">' + esc(a.analyst_note || "") + "</textarea></div>" +
            '<button class="btn primary block" id="do-compose" style="margin-top:12px">' + IC.mail + "הפק התראה ללקוח</button>" +
            (a.sent_at ? '<div class="small" style="color:var(--ok);margin-top:8px">נשלח ב-' + esc(fmt(a.sent_at, true)) + (a.sent_to ? " אל " + esc(a.sent_to) : "") + "</div>" : "") + "</div>" +
          '<div class="card"><h3>טווח מושפע ותיקון לפי היצרן</h3><dl class="kv" style="margin-top:8px"><dt>מושפעות</dt><dd class="vlist">' + verList(c.affected_versions) + "</dd>" +
            '<dt>מתוקנות</dt><dd class="vlist">' + verList(c.fixed_versions) + "</dd>" +
            "<dt>מוצרים</dt><dd>" + esc((c.affected || []).map(function (x) { return x.vendor + " " + x.product }).join(", ")) + "</dd></dl></div>" +
          (c.description_en ? '<div class="card"><h3>תיאור היצרן (מקור)</h3><div class="srctext" style="margin-top:8px">' + esc(c.description_en) + "</div></div>" : "") +
          (k.in_kev && k.required_action ? '<div class="card"><h3>פעולה נדרשת לפי CISA (מקור)</h3><div class="srctext" style="margin-top:8px">' + esc(k.required_action) + (k.due_date ? "\n\nDue date: " + esc(k.due_date) : "") + "</div></div>" : "") +
          '<div class="card"><h3>פרטי ציון ו-SSVC</h3><dl class="kv" style="margin-top:8px"><dt>וקטור</dt><dd class="mono" style="text-align:left">' + esc(c.cvss ? c.cvss.vector : "-") + "</dd><dt>כל הציונים</dt><dd>" + (allScores || "-") + '</dd><dt>SSVC</dt><dd class="mono" style="text-align:left">' + esc(Object.keys(ss).map(function (x) { return x + ": " + ss[x] }).join(" | ") || "-") + "</dd></dl></div>" +
          '<div class="card"><h3>מקורות</h3><ul class="refs" style="margin-top:8px">' + (c.advisory_url ? '<li><b>הודעת היצרן:</b> <a href="' + safeHref(c.advisory_url) + '" target="_blank" rel="noopener">' + esc(c.advisory_url) + "</a></li>" : "") +
            (c.links ? '<li><b>רשומת CVE:</b> <a href="' + safeHref(c.links.cve_org) + '" target="_blank" rel="noopener">' + esc(c.links.cve_org) + "</a></li>" : "") +
            (c.links && c.links.kev ? '<li><b>CISA KEV:</b> <a href="' + safeHref(c.links.kev) + '" target="_blank" rel="noopener">CISA KEV</a></li>' : "") + refs + "</ul></div>" +
          '<div class="verified">נשלף מהמקור: ' + esc(fmt((c.verified || {}).fetched_at, true) || "-") + " · עדכון אחרון של הרשומה: " + esc(fmt((c.verified || {}).record_date_updated, true) || "-") + " · קטלוג KEV " + esc((c.verified || {}).kev_catalog_version || "") + "</div>" +
          '<button class="btn block" id="refresh-src">' + IC.radar + "רענן מהמקור (CVE ו-KEV)</button>";
      },
      bind: function (b) {
        var a = S.alerts[id]; if (!a) return;
        b.querySelectorAll("[data-st]").forEach(function (x) { x.onclick = function () { saveAlert(id, { status: x.dataset.st }).then(function () { toast("הסטטוס עודכן: " + x.dataset.st); renderAll() }) } });
        b.querySelector("#note").onchange = function (e) { saveAlert(id, { analyst_note: e.target.value }).then(function () { toast("ההערה נשמרה"); bump() }) };
        b.querySelector("#do-compose").onclick = function () { composeSheet(buildEmail([id], a.client_id)) };
        b.querySelectorAll("[data-qv]").forEach(function (x) { x.onclick = function () { setToolVersion(a.client_id, x.dataset.qv, b.querySelector("#qv-" + CSS.escape(x.dataset.qv)).value) } });
        b.querySelector("#refresh-src").onclick = function (e) {
          var btn = e.currentTarget; btn.disabled = true; btn.textContent = "מושך מהמקור…";
          var cl = S.clients[a.client_id] || {}, tools = (cl.tools || []).filter(function (t) { return (a.tool_ids || []).indexOf(t.id) >= 0 });
          ST.kvGet("kev").then(function (kc) {
            var fresh = kc && kc.data && hoursSince(kc.fetched_at) < 6 ? Promise.resolve(kc) : E.fetchKev().then(function (d) { var v = { data: d, fetched_at: nowIso() }; ST.kvSet("kev", v); return v }, function () { return kc });
            return fresh.then(function (k2) { return E.refreshOne(a.cve, k2, tools) });
          }).then(function (snap) { S.cves[a.cve] = snap; return ST.put("cves", a.cve, snap) }).then(function () { toast("הרשומה עודכנה מהמקור"); renderAll() }, function (err) { btn.disabled = false; btn.textContent = "רענן מהמקור (CVE ו-KEV)"; toast("לא ניתן למשוך מהמקור: " + (err && err.message || "אין רשת")) });
        };
      } });
    return spec;
  }
  function setToolVersion(cid, tid, v) {
    var c = clone(S.clients[cid]); if (!c) return;
    (c.tools || []).forEach(function (t) { if (t.id === tid) t.version = String(v || "").trim() });
    saveClient(cid, c).then(function () { toast("הגרסה נשמרה. ההערכה עודכנה בכל ההתראות של הכלי"); renderAll() });
  }
  function buildEmail(ids, clientId) {
    var cl = S.clients[clientId] || {}, tlp = cl.tlp || "TLP:AMBER";
    var items = ids.map(function (id) { var a = S.alerts[id]; return a ? Object.assign({ _id: id }, a) : null }).filter(Boolean);
    var single = items.length === 1;
    items = items.map(function (a) { var L = E.live(a, S.cves, S.clients); return Object.assign({}, a, { urgency: L.urgency, score: L.score, version_status: L.vs, client_version: L.ver, tool_label: L.tools, exposed: L.exposed }) });
    var top = items.slice().sort(function (a, b) { return (U_ORDER[b.urgency] || 0) - (U_ORDER[a.urgency] || 0) })[0] || {};
    var subject = "[" + tlp + "] " + (single ? "התראת אבטחה: " + top.cve + " ב-" + top.tool_label + (top.urgency === "מיידית" ? " (מנוצלת בפועל)" : "") : "התראת אבטחה מרוכזת: " + items.length + " פגיעויות בכלי ההגנה בארגון");
    var lines = ["שלום,", "", single ? "זוהתה פגיעות אבטחה במוצר הגנה שנמצא בשימוש בארגונכם." : "זוהו פגיעויות אבטחה במוצרי הגנה שנמצאים בשימוש בארגונכם. הפירוט לפי סדר דחיפות:", ""];
    items.sort(function (a, b) { return (U_ORDER[b.urgency] || 0) - (U_ORDER[a.urgency] || 0) || (b.score || 0) - (a.score || 0) });
    items.forEach(function (a, i) {
      var c = S.cves[a.cve] || {}, k = c.kev || {};
      if (!single) lines.push((i + 1) + ". " + a.cve + " | " + a.tool_label); else lines.push("פגיעות: " + a.cve, "מוצר: " + a.tool_label);
      if (c.title) lines.push("כותרת היצרן: " + c.title); else if (c.description_en) lines.push("תיאור היצרן (מקור): " + firstSentence(c.description_en));
      if (a.summary_he) lines.push("הסבר: " + a.summary_he);
      lines.push("ציון חומרה: " + cvssLine(c));
      lines.push("ניצול בפועל: " + exploitText(c));
      if (k.in_kev && k.ransomware === "Known") lines.push("שימוש בקמפייני כופרה: ידוע לפי CISA");
      lines.push("גרסאות מושפעות לפי היצרן: " + ((c.affected_versions || []).join(", ") || "ראו הודעת היצרן"));
      if ((c.fixed_versions || []).length) lines.push("גרסאות מתוקנות: " + c.fixed_versions.join(", "));
      if (a.client_version) lines.push("הגרסה המתועדת אצלכם: " + a.client_version + " (" + a.version_status + ", יש לאמת מול הודעת היצרן)");
      if (a.exposed) lines.push("חשיפה: לפי המלאי הרכיב חשוף לאינטרנט, ולכן הטיפול בו קודם.");
      if (a.analyst_note) lines.push("הערה: " + a.analyst_note);
      lines.push("הודעת היצרן: " + (c.advisory_url || (c.links || {}).cve_org || ""));
      if (k.in_kev && c.links && c.links.kev) lines.push("CISA KEV: " + c.links.kev);
      lines.push("");
    });
    var urgent = items.some(function (a) { return a.urgency === "מיידית" });
    lines.push("פעולות נדרשות:", "1. לאמת את הגרסה המותקנת מול הודעת היצרן.", "2. לעדכן לגרסה מתוקנת" + (urgent ? ". בשל ניצול פעיל מומלץ לטפל באופן מיידי." : " במסגרת חלון התחזוקה הקרוב."), "3. אם לא ניתן לעדכן מיד, ליישם את דרכי העקיפה שמפרסם היצרן ולצמצם חשיפה לאינטרנט.");
    if (urgent) lines.push("4. לבדוק סימני חדירה לפי ההנחיות בהודעת היצרן, ולדווח לנו על כל ממצא חריג.");
    lines.push("", "נשמח לעמוד לרשותכם בכל שאלה.", "", cl.signature || defaultSignature(), "", tlp + ": המידע מיועד לנמענים ולארגונם בלבד, לצורך טיפול בנושא.");
    return { kind: "alert", ids: ids, clientId: clientId, to: cl.contact_emails || "", subject: subject, body: lines.join("\n") };
  }
  function composeSheet(m) {
    openSheet(m.kind === "news" ? "עדכון לחברה" : "התראה ללקוח", '<div class="form">' +
      '<div class="field"><label for="m-to">אל</label><input id="m-to" class="ltr" type="email" inputmode="email" autocomplete="off" autocapitalize="off" value="' + esc(m.to) + '" placeholder="name@company.co.il"></div>' +
      '<div class="field"><label for="m-sub">נושא</label><input id="m-sub" value="' + esc(m.subject) + '"></div>' +
      '<div class="field"><label for="m-body">תוכן</label><textarea id="m-body" style="min-height:240px">' + esc(m.body) + "</textarea></div>" +
      '<div class="btns grid2"><button class="btn primary" id="m-share">' + IC.share + "שיתוף…</button><button class=\"btn\" id=\"m-mail\">" + IC.mail + "פתח במייל</button></div>" +
      '<div class="btns grid2"><button class="btn" id="m-copy">' + IC.copy + 'העתק</button><button class="btn" id="m-sent">סמן כנשלח</button></div>' +
      '<p class="xs muted">השיתוף פותח את גיליון השיתוף של האייפון (Mail, WhatsApp ועוד). הטקסט לא נשלח לשום שרת מהאפליקציה.</p></div>', function (b) {
      function cur() { return { to: b.querySelector("#m-to").value.trim(), subject: b.querySelector("#m-sub").value, body: b.querySelector("#m-body").value } }
      b.querySelector("#m-share").onclick = function () { var c = cur(); if (navigator.share) navigator.share({ title: c.subject, text: c.subject + "\n\n" + c.body }).catch(function () {}); else copyText(c.subject + "\n\n" + c.body, "הטקסט") };
      b.querySelector("#m-mail").onclick = function () { var c = cur(); location.href = "mailto:" + encodeURIComponent(c.to).replace(/%40/g, "@").replace(/%2C/gi, ",") + "?subject=" + encodeURIComponent(c.subject) + "&body=" + encodeURIComponent(c.body) };
      b.querySelector("#m-copy").onclick = function () { var c = cur(); copyText(c.subject + "\n\n" + c.body, "הטקסט") };
      b.querySelector("#m-sent").onclick = function () {
        var c = cur(), at = nowIso();
        var ps = (m.ids || []).map(function (id) { return saveAlert(id, { status: "נשלח", sent_at: at, sent_to: c.to }) });
        ps.push(logSend({ kind: m.kind, client_id: m.clientId || "", client_name: (S.clients[m.clientId] || {}).name || "", to: c.to, subject: c.subject, ids: m.ids || [] }));
        Promise.all(ps).then(function () { closeSheet(); toast("סומן כנשלח ונרשם ביומן השליחה"); renderAll() });
      };
    });
  }

  /* ================= COMPANIES ================= */
  function companyRow(cid) {
    var c = S.clients[cid], q = quality(c), A = allLive().filter(function (a) { return a.client_id === cid && isOpen(a) }), cnt = {};
    A.forEach(function (a) { cnt[a._L.urgency] = (cnt[a._L.urgency] || 0) + 1 });
    return '<button type="button" class="crow" data-company="' + esc(cid) + '"><div><b>' + esc(c.name || "ללא שם") + '</b><div class="xs muted">' + esc(sectorName(c.sector) || "לא הוגדר עיסוק") + " · " + (c.tools || []).length + " כלים</div></div>" + meter(q.pct) +
      '<div class="dots">' + (A.length ? URG.filter(function (u) { return cnt[u] }).map(function (u) { return '<span class="dot u-' + u + '"><i></i>' + cnt[u] + " " + u + "</span>" }).join("") : '<span class="dot">אין התראות פתוחות</span>') + "</div></button>";
  }
  function companyResults() {
    var q = S.cq;
    var ids = Object.keys(S.clients).filter(function (id) { var c = S.clients[id]; return !q || ((c.name || "") + " " + (c.group || "") + " " + sectorName(c.sector) + " " + (c.tools || []).map(function (t) { return t.vendor + " " + t.product }).join(" ")).toLowerCase().indexOf(q) >= 0 })
      .sort(function (a, b) { return String(S.clients[a].name).localeCompare(String(S.clients[b].name), "he") });
    return ids.length ? '<div class="list">' + ids.map(companyRow).join("") + "</div>" : '<div class="card empty">' + (Object.keys(S.clients).length ? "לא נמצאו חברות" : "אין חברות במכשיר. ייבא קובץ נתונים או צור חברה חדשה") + "</div>";
  }
  function renderCompanies() {
    var el = $("v-companies");
    el.innerHTML = '<div class="btns' + (S.clients.watchlist ? "" : " grid2") + '"><button class="btn primary' + (S.clients.watchlist ? " block" : "") + '" id="c-new">חברה חדשה</button><button class="btn" id="c-watch"' + (S.clients.watchlist ? " hidden" : "") + ">רשימת מעקב כללית</button></div>" +
      '<div class="search">' + IC.search + '<input type="search" id="c-q" placeholder="חיפוש חברה, עיסוק או כלי" value="' + esc(S.cq) + '" aria-label="חיפוש חברה"></div>' +
      '<div id="c-results">' + companyResults() + "</div>";
    bindRows(el);
    $("c-new").onclick = newCompany;
    $("c-watch").onclick = createWatchlist;
    var qt = 0; $("c-q").oninput = function (e) { clearTimeout(qt); qt = setTimeout(function () { S.cq = e.target.value.trim().toLowerCase(); var r = $("c-results"); r.innerHTML = companyResults(); bindRows(r) }, 200) };
  }
  function toolFromRow(r, i) { return { id: "k" + String(i + 1).padStart(2, "0") + Math.random().toString(36).slice(2, 4), category: r[0], vendor: r[1], product: r[2], match_vendor: r[3], match_product: r[4], match_title: r[5] || "", only_exploited: !!r[6], version: "", exposed: false } }
  function createWatchlist(silent) {
    if (S.clients.watchlist) { if (silent !== true) companyPanel("watchlist"); return Promise.resolve() }
    if (silent === true) {
      var tl = WATCH_IDX.map(function (i, n) { var t = toolFromRow(CATM.TOOLS[i], n); t.id = "t" + String(n + 1).padStart(2, "0"); return t });
      return saveClient("watchlist", { name: "רשימת מעקב כללית", sector: "other", domain: "אחר", notes: "רשימת כלי הגנה נפוצים לסריקה כללית. הוסף חברות עם המלאי והגרסאות שלהן כדי לקבל הערכת גרסה.", tlp: "TLP:AMBER", signature: defaultSignature(), tools: tl, flags: [], custom_sources: [] });
    }
    var tools = WATCH_IDX.map(function (i, n) { var t = toolFromRow(CATM.TOOLS[i], n); t.id = "t" + String(n + 1).padStart(2, "0"); return t });
    var c = { name: "רשימת מעקב כללית", sector: "other", domain: "אחר", notes: "רשימת כלי הגנה נפוצים לסריקה כללית. הוסף חברות עם המלאי והגרסאות שלהן כדי לקבל הערכת גרסה.", tlp: "TLP:AMBER", signature: defaultSignature(), tools: tools, flags: [], custom_sources: [] };
    saveClient("watchlist", c).then(function () { toast("נוצרה רשימת מעקב כללית. מריץ סריקה ראשונה…"); renderAll(); runScan(false) });
  }
  function newCompany() {
    var id = uid("c"), c = { name: "חברה חדשה", sector: "", domain: "", tlp: "TLP:AMBER", signature: defaultSignature(), tools: [], flags: [], custom_sources: [], created_at: nowIso() };
    saveClient(id, c).then(function () { renderAll(); companyPanel(id, "profile") });
  }
  function companyPanel(cid, tab) {
    var st = { tab: tab || "overview" };
    pushPanel({ title: (S.clients[cid] || {}).name || "חברה", actions: [],
      render: function () {
        var c = S.clients[cid]; if (!c) return '<div class="card empty">החברה נמחקה</div>';
        var q = quality(c), A = sortAlerts(allLive().filter(function (a) { return a.client_id === cid }));
        var tabs = [["overview", "סקירה"], ["tools", "כלים"], ["alerts", "התראות"], ["news", "ידיעות"], ["profile", "פרופיל"], ["sources", "מקורות"]];
        var html = '<div class="dhead" style="border-top-color:var(--accent)"><h2 style="font-size:1.3rem">' + esc(c.name) + '</h2><div class="small muted">' + esc(sectorName(c.sector) || "לא הוגדר עיסוק") + (c.domain ? " · " + esc(c.domain) : "") + (c.group ? " · " + esc(c.group) : "") + '</div><div style="display:flex;align-items:center;gap:8px"><span class="xs muted">שלמות הפרופיל</span>' + meter(q.pct) + "</div></div>";
        html += '<div class="chips">' + tabs.map(function (t) { return '<button type="button" class="chip" data-ct="' + t[0] + '" aria-pressed="' + (st.tab === t[0]) + '">' + t[1] + "</button>" }).join("") + "</div>";
        if (st.tab === "overview") {
          var open = A.filter(isOpen), cnt = {}; open.forEach(function (a) { cnt[a._L.urgency] = (cnt[a._L.urgency] || 0) + 1 });
          html += '<div class="kpis">' + URG.map(function (u) { return '<button type="button" class="kpi u-' + u + '" data-act=\'' + esc(JSON.stringify({ type: "alerts", client: cid, urgency: u })) + '\'><span class="n">' + (cnt[u] || 0) + '</span><span class="l">' + u + "</span></button>" }).join("") + "</div>";
          if (q.items.length) html += '<div class="card"><h3>מה חסר בפרופיל</h3><ul class="refs" style="margin-top:8px;font-size:.88rem">' + q.items.map(function (x) { return "<li>" + esc(x) + "</li>" }).join("") + "</ul></div>";
          var appr = A.filter(function (a) { return a.status === "אושר לשליחה" });
          if (appr.length) html += '<button class="btn primary block" id="co-bulk">' + IC.mail + "התראה מרוכזת (" + appr.length + " מאושרות)</button>";
          html += '<div class="sect-label">פגיעויות פתוחות מובילות</div>' + (open.length ? '<div class="list">' + open.slice(0, 5).map(alertRow).join("") + "</div>" : '<div class="card empty">אין התראות פתוחות</div>');
          var nf = newsFor(cid, 14).slice(0, 3);
          if (nf.length) html += '<div class="sect-label">ידיעות רלוונטיות</div>' + nf.map(function (x) { return newsCard(x.it, x.date) }).join("");
        } else if (st.tab === "tools") {
          html += '<button class="btn primary block" id="t-add">הוסף כלי</button>';
          html += (c.tools || []).length ? (c.tools || []).map(function (t) {
            return '<div class="tool"><div class="th"><div><b>' + esc(t.vendor + " " + t.product) + "</b><span>" + esc(t.category || "") + (t.only_exploited ? " · מנוצלות בלבד" : "") + '</span></div><button class="link" data-te="' + esc(t.id) + '">עריכה</button></div>' +
              '<div class="tv"><input data-tv="' + esc(t.id) + '" value="' + esc(t.version || "") + '" placeholder="גרסה מותקנת" aria-label="גרסה מותקנת של ' + esc(t.product) + '" autocomplete="off" autocapitalize="off" spellcheck="false"><label><span class="sw"><input type="checkbox" data-tx="' + esc(t.id) + '"' + (t.exposed ? " checked" : "") + '><span></span></span>חשוף</label></div></div>' }).join("") : '<div class="card empty">אין כלים. הוסף את כלי ההגנה של החברה כדי לקבל התראות</div>';
        } else if (st.tab === "alerts") {
          html += A.length ? '<div class="list">' + A.slice(0, 80).map(alertRow).join("") + "</div>" + (A.length > 80 ? '<button class="btn block" data-act=\'' + esc(JSON.stringify({ type: "alerts", client: cid, status: "" })) + '\'>לכל ' + A.length + " ההתראות</button>" : "") : '<div class="card empty">אין התראות לחברה</div>';
        } else if (st.tab === "news") {
          var L = newsFor(cid, 30);
          html += L.length ? L.map(function (x) { return '<div class="xs muted" style="margin:0 4px -8px">' + esc(fmt(x.date)) + " · " + esc(x.reasons.join(" · ")) + "</div>" + newsCard(x.it, x.date) }).join("") : '<div class="card empty">אין ידיעות רלוונטיות ב-30 הימים האחרונים</div>';
        } else if (st.tab === "profile") {
          var sec = SECTOR[c.sector] || {};
          html += '<div class="card form">' + PROFILE_FIELDS.slice(0, 4).map(function (f) { return '<div class="field"><label for="p-' + f[0] + '">' + f[1] + '</label><input id="p-' + f[0] + '" data-pf="' + f[0] + '" value="' + esc(c[f[0]] || "") + '"></div>' }).join("") +
            '<div class="field"><label for="p-sector">עיסוק</label><select id="p-sector" data-pf="sector"><option value="">בחר עיסוק</option>' + CAT.sectors.map(function (s) { return '<option value="' + s.id + '"' + (c.sector === s.id ? " selected" : "") + ">" + esc(s.name) + "</option>" }).join("") + "</select></div>" +
            '<div class="field"><label for="p-domain">תחום</label><select id="p-domain" data-pf="domain"><option value="">בחר תחום</option>' + (sec.domains || []).map(function (d) { return "<option" + (c.domain === d ? " selected" : "") + ">" + esc(d) + "</option>" }).join("") + "</select></div>" +
            PROFILE_FIELDS.slice(4).map(function (f) { return '<div class="field"><label for="p-' + f[0] + '">' + f[1] + '</label><input id="p-' + f[0] + '" data-pf="' + f[0] + '" value="' + esc(c[f[0]] || "") + '"' + (f[0] === "contact_emails" ? ' class="ltr" inputmode="email" autocapitalize="off"' : f[0] === "contact_phone" ? ' class="ltr" inputmode="tel"' : "") + "></div>" }).join("") +
            '<div class="field"><label for="p-tlp">סימון TLP</label><select id="p-tlp" data-pf="tlp">' + ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"].map(function (t) { return "<option" + ((c.tlp || "TLP:AMBER") === t ? " selected" : "") + ">" + t + "</option>" }).join("") + "</select></div>" +
            '<div class="field"><label for="p-signature">חתימה</label><textarea id="p-signature" data-pf="signature" style="min-height:70px">' + esc(c.signature || "") + "</textarea></div>" +
            '<div class="field"><label for="p-notes">הערות</label><textarea id="p-notes" data-pf="notes" style="min-height:70px">' + esc(c.notes || "") + "</textarea></div>" +
            '<div class="field"><span class="flabel">מאפיינים</span>' + CAT.flags.map(function (fl) { return '<label class="tog"><span class="small">' + esc(fl.name) + '</span><span class="sw"><input type="checkbox" data-flag="' + fl.id + '"' + ((c.flags || []).indexOf(fl.id) >= 0 ? " checked" : "") + "><span></span></span></label>" }).join("") + "</div>" +
            '<button class="btn primary block" id="p-save">שמור פרופיל</button></div>' +
            '<button class="btn danger block" id="p-del">' + IC.trash + "מחק חברה</button>";
        } else if (st.tab === "sources") {
          var srcs = sourcesFor(c);
          html += c.sector ? "" : '<div class="note">הגדר עיסוק בפרופיל כדי לקבל מקורות מידע ייעודיים לענף.</div>';
          html += '<div class="list">' + srcs.map(function (s) { return '<a class="crow" href="' + safeHref(s.url) + '" target="_blank" rel="noopener"><div><b>' + esc(s.name) + '</b><div class="xs muted">' + esc(s.type || "") + " · " + esc(s.why) + "</div></div><span class=\"muted\">" + IC.ext.replace("<svg", '<svg width="18" height="18"') + "</span></a>" }).join("") + "</div>";
        }
        return html;
      },
      bind: function (b, spec) {
        bindRows(b);
        b.querySelectorAll("[data-ct]").forEach(function (x) { x.onclick = function () { st.tab = x.dataset.ct; drawPanel(spec); spec.el.scrollTop = 0 } });
        var c = S.clients[cid]; if (!c) return;
        if (b.querySelector("#co-bulk")) b.querySelector("#co-bulk").onclick = function () { composeSheet(buildEmail(allLive().filter(function (a) { return a.client_id === cid && a.status === "אושר לשליחה" }).map(function (a) { return a._id }), cid)) };
        if (b.querySelector("#t-add")) b.querySelector("#t-add").onclick = function () { addToolSheet(cid) };
        b.querySelectorAll("[data-te]").forEach(function (x) { x.onclick = function () { toolSheet(cid, x.dataset.te) } });
        b.querySelectorAll("[data-tv]").forEach(function (x) { x.onchange = function () { setToolVersion(cid, x.dataset.tv, x.value) } });
        b.querySelectorAll("[data-tx]").forEach(function (x) { x.onchange = function () { var cc = clone(S.clients[cid]); cc.tools.forEach(function (t) { if (t.id === x.dataset.tx) t.exposed = x.checked }); saveClient(cid, cc).then(function () { toast(x.checked ? "סומן כחשוף לאינטרנט" : "סימון החשיפה הוסר"); bump(); renderTab() }) } });
        var sectorSel = b.querySelector("#p-sector");
        if (sectorSel) sectorSel.onchange = function () { var d = b.querySelector("#p-domain"); d.innerHTML = '<option value="">בחר תחום</option>' + ((SECTOR[sectorSel.value] || {}).domains || []).map(function (x) { return "<option>" + esc(x) + "</option>" }).join("") };
        if (b.querySelector("#p-save")) b.querySelector("#p-save").onclick = function () {
          var cc = clone(S.clients[cid]);
          b.querySelectorAll("[data-pf]").forEach(function (x) { cc[x.dataset.pf] = x.value.trim() });
          if (!cc.name) { toast("שם החברה חובה"); return }
          cc.flags = []; b.querySelectorAll("[data-flag]").forEach(function (x) { if (x.checked) cc.flags.push(x.dataset.flag) });
          var renamed = cc.name !== S.clients[cid].name;
          saveClient(cid, cc).then(function () {
            if (renamed) { spec.title = cc.name; Object.keys(S.alerts).forEach(function (k) { if (S.alerts[k].client_id === cid) { S.alerts[k].client_name = cc.name; ST.put("alerts", k, S.alerts[k]) } }) }
            toast("הפרופיל נשמר"); renderAll();
          });
        };
        if (b.querySelector("#p-del")) b.querySelector("#p-del").onclick = function () {
          var n = Object.keys(S.alerts).filter(function (k) { return S.alerts[k].client_id === cid }).length;
          confirmSheet("למחוק את " + c.name + "?", "החברה ו-" + n + " ההתראות שלה יימחקו מהמכשיר. אי אפשר לבטל. אם הם קיימים גם בקובץ הנתונים, ייבוא חוזר יחזיר אותם.", "מחק", true, function () {
            var ps = [ST.del("clients", cid)];
            Object.keys(S.alerts).forEach(function (k) { if (S.alerts[k].client_id === cid) { delete S.alerts[k]; ps.push(ST.del("alerts", k)) } });
            delete S.clients[cid];
            Promise.all(ps).then(function () { toast("החברה נמחקה"); bump(); history.back() });
          });
        };
      } });
  }
  function toolForm(t) {
    var F = [["category", "קטגוריה"], ["vendor", "יצרן"], ["product", "מוצר"], ["version", "גרסה מותקנת"], ["match_vendor", "התאמת יצרן (שמות מופרדים בפסיק)"], ["match_product", "התאמת תוכנה (* לכל המוצרים)"], ["match_title", "מילים בכותרת (אופציונלי)"]];
    return '<div class="form">' + F.map(function (f) { return '<div class="field"><label for="tf-' + f[0] + '">' + f[1] + '</label><input id="tf-' + f[0] + '" data-tf="' + f[0] + '" value="' + esc(t[f[0]] || "") + '"' + (/^(version|match_)/.test(f[0]) ? ' class="ltr" autocapitalize="off" spellcheck="false"' : "") + "></div>" }).join("") +
      '<label class="tog"><span>חשוף לאינטרנט</span><span class="sw"><input type="checkbox" id="tf-exposed"' + (t.exposed ? " checked" : "") + '><span></span></span></label>' +
      '<label class="tog"><span>התראה רק על פגיעויות מנוצלות</span><span class="sw"><input type="checkbox" id="tf-oe"' + (t.only_exploited ? " checked" : "") + '><span></span></span></label>' +
      '<p class="xs muted">שמות התוכנה להתאמה הם השמות שמופיעים בהודעות היצרן, למשל FortiOS עבור FortiGate או PAN-OS עבור Palo Alto.</p></div>';
  }
  function readToolForm(b, t) { b.querySelectorAll("[data-tf]").forEach(function (x) { t[x.dataset.tf] = x.value.trim() }); t.exposed = b.querySelector("#tf-exposed").checked; t.only_exploited = b.querySelector("#tf-oe").checked; return t }
  function toolSheet(cid, tid) {
    var c = S.clients[cid], t = clone((c.tools || []).filter(function (x) { return x.id === tid })[0]); if (!t) return;
    openSheet("עריכת כלי", toolForm(t) + '<div class="btns grid2" style="margin-top:14px"><button class="btn danger" id="tf-del">מחק כלי</button><button class="btn primary" id="tf-save">שמור</button></div>', function (b) {
      b.querySelector("#tf-save").onclick = function () {
        readToolForm(b, t);
        if (!t.vendor || !t.product) { toast("יצרן ומוצר הם שדות חובה"); return }
        var cc = clone(S.clients[cid]); cc.tools = cc.tools.map(function (x) { return x.id === tid ? t : x });
        saveClient(cid, cc).then(function () { closeSheet(); toast("הכלי נשמר"); renderAll() });
      };
      b.querySelector("#tf-del").onclick = function () { var cc = clone(S.clients[cid]); cc.tools = cc.tools.filter(function (x) { return x.id !== tid }); saveClient(cid, cc).then(function () { closeSheet(); toast("הכלי הוסר. ההתראות הקיימות נשמרו"); renderAll() }) };
    });
  }
  function addToolSheet(cid) {
    var rows = CATM.TOOLS.map(function (r, i) { return { r: r, i: i } });
    openSheet("הוספת כלי", '<div class="search" style="margin-bottom:10px">' + IC.search + '<input type="search" id="tc-q" placeholder="חיפוש יצרן או מוצר, למשל FortiGate" aria-label="חיפוש בקטלוג"></div><div class="pickl" id="tc-list"></div><button class="btn block" id="tc-custom" style="margin-top:10px">כלי שלא ברשימה</button>', function (b) {
      function draw(q) {
        q = (q || "").toLowerCase();
        b.querySelector("#tc-list").innerHTML = rows.filter(function (x) { return !q || (x.r[0] + " " + x.r[1] + " " + x.r[2]).toLowerCase().indexOf(q) >= 0 }).map(function (x) { return '<button type="button" class="pick" data-ti="' + x.i + '"><b>' + esc(x.r[1] + " " + x.r[2]) + "</b><span>" + esc(x.r[0]) + "</span></button>" }).join("") || '<div class="empty">לא נמצא. הוסף ככלי שלא ברשימה</div>';
        b.querySelectorAll("[data-ti]").forEach(function (x) { x.onclick = function () { addTool(cid, toolFromRow(CATM.TOOLS[+x.dataset.ti], (S.clients[cid].tools || []).length)) } });
      }
      draw("");
      b.querySelector("#tc-q").oninput = function (e) { draw(e.target.value) };
      b.querySelector("#tc-custom").onclick = function () {
        var t = { id: uid("k"), category: "", vendor: "", product: "", version: "", exposed: false, match_vendor: "", match_product: "", match_title: "", only_exploited: false };
        openSheet("כלי חדש", toolForm(t) + '<button class="btn primary block" id="tf-save" style="margin-top:14px">הוסף</button>', function (b2) {
          b2.querySelector("#tf-save").onclick = function () { readToolForm(b2, t); if (!t.vendor || !t.product) { toast("יצרן ומוצר הם שדות חובה"); return } if (!t.match_vendor) t.match_vendor = t.vendor; if (!t.match_product) t.match_product = t.product; addTool(cid, t) };
        });
      };
    });
  }
  function addTool(cid, t) {
    var cc = clone(S.clients[cid]); cc.tools = (cc.tools || []).concat([t]);
    saveClient(cid, cc).then(function () { closeSheet(); toast("נוסף: " + t.vendor + " " + t.product + ". הסריקה הבאה תבדוק אותו"); renderAll() });
  }

  /* ================= MORE ================= */
  function renderMore() {
    var el = $("v-more"), imp = S.meta.import, sc = lastScan(), nAl = Object.keys(S.alerts).length;
    var scanUi = S.scanning ? '<div class="prog"><div class="small">' + esc(S.scanning.label || "סורק…") + '</div><div class="bar"><b style="width:' + Math.round(100 * (S.scanning.frac || 0)) + '%"></b></div></div>' : "";
    el.innerHTML =
      '<div class="sect-label">עדכון אוטומטי</div><div class="card" style="display:grid;gap:10px">' +
        '<p class="small muted" style="line-height:1.7">האפליקציה מתעדכנת לבד בכל פתיחה: העיתון נאסף כל שעה מ-' + newsSourceCount() + ' מקורות חדשות, רשויות והודעות יצרנים, וההתראות נסרקות מול CISA ורשומות CVE. אין צורך בייבוא או בפעולה ידנית.</p>' +
        '<div class="small">עיתון: ' + (S.meta.news_updated ? "<b>" + esc(fmt(S.meta.news_updated, true)) + "</b> (" + esc(rel(S.meta.news_updated)) + ")" : "טרם הורד") + (S.meta.news_sources ? " · " + S.meta.news_sources.filter(function (x) { return x.ok }).length + " מתוך " + S.meta.news_sources.length + " מקורות זמינים" : "") + "</div>" +
        aiLine(false) +
        '<button class="btn block" id="m-refresh">' + IC.radar + "רענן עכשיו</button></div>" +
      '<div class="sect-label">נתונים</div><div class="group">' +
        '<div class="gi"><span class="gt"><b>במכשיר</b><span>' + Object.keys(S.clients).length + " חברות · " + nAl + " התראות · " + Object.keys(S.editions).length + " גיליונות · " + Object.keys(S.cves).length + ' רשומות CVE</span></span></div>' +
        '<button type="button" class="gi" id="m-export"><span class="ico" style="background:var(--ok)">' + IC.exp + '</span><span class="gt"><b>ייצוא גיבוי</b><span>כל הנתונים במכשיר, כולל סטטוסים והערות</span></span><span class="chev">‹</span></button>' +
        '<button type="button" class="gi" id="m-import"><span class="ico">' + IC.imp + '</span><span class="gt"><b>שחזור מקובץ</b><span>' + (imp ? "אחרון: " + esc(imp.file || "") + " · " + esc(fmt(imp.imported_at, true)) : "לא נדרש. רק להעברת נתונים ממכשיר אחר או מגיבוי") + '</span></span><span class="chev">‹</span></button></div>' +
      '<div class="sect-label">סריקה חיה מהמקורות</div><div class="card" style="display:grid;gap:10px">' +
        '<p class="small muted" style="line-height:1.7">הסריקה פונה ישירות לקטלוג KEV של CISA, לרשומות CVE ול-NVD, ומשווה לכלים של כל חברה לפי אותם כללים של מערכת מגדלור. רק שמות יצרנים ומספרי CVE נשלחים לשירותים האלה, לא פרטי חברות.</p>' +
        (sc ? '<div class="small">סריקה אחרונה: <b>' + esc(fmt(sc.last_scan_at, true)) + "</b> (" + esc(sc.origin === "device" ? "במכשיר" : "במערכת") + ")<br>קטלוג KEV <span class=\"mono\">" + esc(sc.kev_catalog_version || "") + "</span> · " + esc(sc.matched_cves || 0) + " פגיעויות תואמות · " + esc(sc.new_alerts || 0) + " התראות חדשות" + (sc.error_count ? ' · <span style="color:var(--high)">' + sc.error_count + " שגיאות</span>" : "") + "</div>" : '<div class="small muted">טרם בוצעה סריקה במכשיר</div>') +
        scanUi +
        '<label class="tog"><span class="small"><b>עדכון אוטומטי בפתיחה</b><br><span class="muted">סריקה מהירה כשהאפליקציה נפתחת, אם עברו יותר מ-' + AUTO_HOURS + ' שעות מהסריקה הקודמת ויש רשת</span></span><span class="sw"><input type="checkbox" id="m-auto"' + (S.settings.autoScan === false ? "" : " checked") + '><span></span></span></label>' +
        '<div class="btns grid2"><button class="btn primary" id="m-scan"' + (S.scanning ? " disabled" : "") + '>סריקה מהירה</button><button class="btn" id="m-deep"' + (S.scanning ? " disabled" : "") + ">סריקה מלאה</button></div>" +
        '<p class="xs muted">סריקה מהירה (KEV): כמה שניות. סריקה מלאה (KEV ו-NVD) בודקת גם פגיעויות חדשות שאינן ב-KEV, מאז הסריקה המלאה הקודמת. בלי מפתח NVD היא נמשכת כשלוש דקות בגלל מגבלת הקצב של NVD. השאר את האפליקציה פתוחה בזמן הסריקה.</p>' +
        '<div class="field"><label for="m-key">מפתח API של NVD (אופציונלי, מאיץ את הסריקה המלאה)</label><input id="m-key" class="ltr" type="password" autocomplete="off" autocapitalize="off" spellcheck="false" value="' + esc(S.settings.nvdKey || "") + '" placeholder="נשמר במכשיר בלבד"></div></div>' +
      '<div class="sect-label">כללי</div><div class="group">' +
        '<button type="button" class="gi" id="m-log"><span class="ico" style="background:#6b5bd2">' + IC.mail + '</span><span class="gt"><b>יומן שליחה</b><span>' + Object.keys(S.sendlog).length + ' רשומות</span></span><span class="chev">‹</span></button>' +
        '<button type="button" class="gi" id="m-method"><span class="ico" style="background:#5f6a7c">' + IC.info + '</span><span class="gt"><b>שיטה ומקורות</b><span>מאיפה מגיעים הנתונים ואיך מחושבים השדות</span></span><span class="chev">‹</span></button>' +
        (standalone() ? "" : '<button type="button" class="gi" id="m-install"><span class="ico" style="background:#0d7680">' + IC.phone + '</span><span class="gt"><b>התקנה במסך הבית</b><span>פתיחה כאפליקציה, במסך מלא ובלי רשת</span></span><span class="chev">‹</span></button>') +
      "</div>" +
      '<div class="sect-label">תצוגה</div><div class="card" style="display:grid;gap:12px">' +
        '<div><span class="flabel">ערכת צבעים</span><div class="seg" style="margin-top:6px">' + [["system", "לפי המכשיר"], ["light", "בהיר"], ["dark", "כהה"]].map(function (x) { return '<button type="button" data-theme="' + x[0] + '" aria-pressed="' + (S.settings.theme === x[0]) + '">' + x[1] + "</button>" }).join("") + "</div></div>" +
        '<div><span class="flabel">גודל טקסט</span><div class="seg" style="margin-top:6px">' + [["s", "קטן"], ["m", "רגיל"], ["l", "גדול"]].map(function (x) { return '<button type="button" data-size="' + x[0] + '" aria-pressed="' + (S.settings.size === x[0]) + '">' + x[1] + "</button>" }).join("") + "</div></div></div>" +
      '<div class="sect-label">אחסון</div><div class="card" style="display:grid;gap:10px"><div class="small muted" id="m-storage">בודק…</div><button class="btn danger block" id="m-wipe">' + IC.trash + "מחיקת כל הנתונים מהמכשיר</button></div>" +
      '<p class="xs muted" style="text-align:center;margin:6px 0 0">מגדלור לאייפון · גרסה ' + APP_VERSION + "</p>";
    $("m-import").onclick = pickFile;
    $("m-export").onclick = exportBackup;
    $("m-scan").onclick = function () { runScan(false) };
    $("m-deep").onclick = function () { runScan(true) };
    $("m-key").onchange = function (e) { S.settings.nvdKey = e.target.value.trim(); saveSettings(); toast(S.settings.nvdKey ? "המפתח נשמר במכשיר" : "המפתח הוסר") };
    $("m-auto").onchange = function (e) { S.settings.autoScan = e.target.checked; saveSettings(); toast(e.target.checked ? "העדכון האוטומטי הופעל" : "העדכון האוטומטי כבוי. הסריקה תרוץ רק כשתלחץ") };
    $("m-refresh").onclick = function () { toast("מרענן את העיתון וסורק…"); refreshAll(true) };
    $("m-log").onclick = sendlogPanel;
    $("m-method").onclick = methodPanel;
    if ($("m-install")) $("m-install").onclick = installSheet;
    el.querySelectorAll("[data-theme]").forEach(function (b) { b.onclick = function () { S.settings.theme = b.dataset.theme; saveSettings(); applyTheme(); renderMore() } });
    el.querySelectorAll("[data-size]").forEach(function (b) { b.onclick = function () { S.settings.size = b.dataset.size; saveSettings(); applyTheme(); renderMore() } });
    $("m-wipe").onclick = function () { confirmSheet("למחוק את כל הנתונים?", "כל החברות, ההתראות, הגיליונות, ההערות והסטטוסים יימחקו מהמכשיר. אי אפשר לבטל. מומלץ לייצא גיבוי קודם.", "מחק הכל", true, wipeAll) };
    Promise.all([ST.estimate(), navigator.storage && navigator.storage.persisted ? navigator.storage.persisted() : Promise.resolve(null)]).then(function (r) {
      var e = r[0], p = r[1], t = [];
      if (e && e.usage != null) t.push("בשימוש: " + (e.usage / 1048576).toFixed(1) + " MB");
      t.push(p ? "האחסון מוגן מפני מחיקה אוטומטית" : standalone() ? "האחסון של אפליקציה במסך הבית נשמר כל עוד היא מותקנת" : "באתר ב-Safari, נתונים שלא נפתחו 7 ימים עלולים להימחק. התקן במסך הבית");
      var m = $("m-storage"); if (m) m.textContent = t.join(" · ");
    });
  }
  /* whether Claude writes the newspaper in Hebrew, from the last hourly run */
  function aiStatus() {
    var a = S.meta.news_ai;
    if (!a) return { state: "off", label: "לא ידוע", detail: "עוד לא התקבל מצב מהאתר" };
    if (a.mode === "routine") {
      if (!a.ok) return { state: "error", label: "הגיליון לא הגיע", detail: "הגיליון של הבוקר מ-Claude עוד לא התקבל. בינתיים מוצגות רק ידיעות בעברית מהמקורות ופגיעויות מנוצלות מ-CISA" };
      return { state: "on", label: "פעילה", detail: "Claude כותב את העיתון בענן Anthropic כל בוקר בימים א׳ עד ה׳ · גיליון אחרון " + fmt(a.run_at, true) + " · " + (a.written || 0) + " ידיעות" };
    }
    if (!a.enabled) return { state: "off", label: "ממתינה לגיליון הראשון", detail: "העיתון של Claude מגיע כל בוקר בימים א׳ עד ה׳. עד אז הידיעות מוצגות בשפת המקור" };
    if (!a.ok) return { state: "error", label: "שגיאה", detail: a.reason === "bad_key" ? "מפתח ה-API נדחה. בדוק את המפתח ב-GitHub" : "הריצה האחרונה נכשלה. הידיעות מוצגות בשפת המקור עד הריצה הבאה" };
    var d = "Claude Opus 5.5 כותב את הידיעות בעברית" + (a.run_at ? " · ריצה אחרונה " + rel(a.run_at) : "") + (a.written ? " · נכתבו " + a.written + " ידיעות חדשות" : " · אין ידיעות חדשות לכתוב");
    if (a.refused) d += " · " + a.refused + " ידיעות נשארו בשפת המקור";
    return { state: "on", label: "פעילה", detail: d };
  }
  function aiLine(small) {
    var st = aiStatus();
    return '<div class="ailine ' + st.state + (small ? " xs" : " small") + '"><i aria-hidden="true"></i><span><b>בינה מלאכותית: ' + esc(st.label) + "</b>" + (small ? "" : '<span class="muted"> · ' + esc(st.detail) + "</span>") + "</span></div>";
  }
  function newsSourceCount() { var n = (S.meta.news_sources || []).length; return n || 25 }
  function installSheet() {
    openSheet("התקנה באייפון", '<ol class="refs" style="font-size:.95rem;line-height:1.8">' +
      '<li>פתח ב-<b>Safari</b> את הכתובת <span class="ltr">zy140774.github.io/migdalor</span>. ההתקנה עובדת רק מ-Safari.</li>' +
      "<li>לחץ על כפתור השיתוף (הריבוע עם החץ למעלה) בסרגל התחתון.</li>" +
      '<li>גלול ובחר <b>"הוספה למסך הבית"</b>, ואז <b>"הוספה"</b>.</li>' +
      "<li>פתח את מגדלור מהאייקון במסך הבית, לא מ-Safari.</li></ol>" +
      '<p class="small muted" style="margin-top:10px;line-height:1.7">מהאייקון האפליקציה נפתחת במסך מלא, שומרת את הנתונים במכשיר ועובדת גם בלי רשת. נתונים שנשמרו בזמן ששימשת בה דרך Safari לא עוברים לאייקון, לכן ייבא את הקובץ אחרי ההתקנה.</p>');
  }
  function sendlogPanel() {
    pushPanel({ title: "יומן שליחה", render: function () {
      var L = Object.keys(S.sendlog).map(function (k) { return S.sendlog[k] }).sort(function (a, b) { return String(b.at).localeCompare(String(a.at)) });
      return L.length ? '<div class="list">' + L.map(function (x) { return '<div class="crow"><div><b class="small">' + esc(x.subject || "") + '</b><div class="xs muted">' + esc(fmt(x.at, true)) + " · " + esc(x.client_name || "") + (x.to ? " · " + esc(x.to) : "") + "</div></div><span></span></div>" }).join("") + "</div>" : '<div class="card empty">עוד לא סומנו הודעות כנשלחו</div>';
    } });
  }
  function methodPanel() {
    pushPanel({ title: "שיטה ומקורות", render: function () {
      return '<div class="card method"><h3>האפליקציה</h3><p>מגדלור לאייפון עובדת עצמאית, בלי ייבוא, בלי שירות בינה מלאכותית ובלי מחשב שצריך להיות דלוק. החברות, הסטטוסים וההערות נשמרים במכשיר בלבד (IndexedDB). בכל פתיחה האפליקציה מורידה את העיתון העדכני מהאתר שלה ומריצה סריקה מהירה מול המקורות הרשמיים.</p>' +
        "<h3>העיתון היומי</h3><p>כל בוקר בימים א׳ עד ה׳ Claude כותב את הגיליון בעברית במשימה מתוזמנת בענן של Anthropic, על המנוי הקיים, ושומר אותו באתר של האפליקציה. ידיעות חשובות בעברית שמתפרסמות אחרי שהגיליון נכתב, ופגיעויות שנוספו לקטלוג של CISA, מצטרפות אליו במהלך היום. בשישי ובשבת מוצגות ידיעות בעברית מהמקורות ופגיעויות מנוצלות, עד הגיליון של יום ראשון.</p><p>בנוסף, האתר של האפליקציה אוסף כל שעה ידיעות מ-" + newsSourceCount() + " מקורות: אתרי חדשות אבטחה (BleepingComputer, SecurityWeek, The Record, The Hacker News ועוד), CISA, EDPB, הודעות האבטחה של Fortinet, Cisco ו-Palo Alto, אתרים ישראליים (אנשים ומחשבים, Geektime, TheMarker, גלובס, ynet, מסוננים לנושאי סייבר ופרטיות) והפגיעויות שנוספו לקטלוג KEV. כל ידיעה מסווגת לפי כללים קבועים: מדור, חומרה, ענפים, יצרנים ומזהי CVE. ידיעה שכמה מקורות מדווחים עליה מאוחדת לידיעה אחת ומסומנת כחשובה. כש-Claude כותב את העיתון, מהאיסוף הזה מוצגות רק ידיעות בעברית, כל אחת עם קישור לכתבה המלאה. ידיעה מקושרת לחברה כשהיא נוגעת לעיסוק שלה, ליצרן שנמצא במלאי שלה או לפגיעות שכבר יש לה התראה.</p>" +
        "<h3>מקורות</h3><ul><li><b>CISA Known Exploited Vulnerabilities</b>, מהמאגר הרשמי של CISA (<span class=\"ltr\">github.com/cisagov/kev-data</span>). קובע האם פגיעות מנוצלת בפועל, תאריך הוספה, פעולה נדרשת ושימוש בקמפייני כופרה.</li>" +
        "<li><b>CVE Program, רשומות CVE JSON 5</b>, מ-<span class=\"ltr\">cveawg.mitre.org</span>. חלק CNA הוא מה שפרסם היצרן עצמו: ציון CVSS, גרסאות מושפעות והודעת היצרן. חלק CISA-ADP מוסיף את הערכת הניצול (SSVC).</li>" +
        "<li><b>NVD</b>, לחיפוש פגיעויות חדשות לפי יצרן בסריקה המלאה. כל התאמה מאומתת מול רשומת היצרן לפני שנוצרת התראה.</li><li>בכל התראה מוצגים מועד השליפה ומועד העדכון של הרשומה, עם קישור לרשומה המקורית לאימות.</li></ul>" +
        '<h3>דחיפות (שדה מחושב)</h3><ul><li><b style="color:var(--crit)">מיידית</b>: בקטלוג KEV, או ש-CISA סימנה ניצול פעיל (SSVC Exploitation = active)</li><li><b style="color:var(--high)">גבוהה</b>: CVSS 9.0 ומעלה, או קוד הוכחה זמין (poc) עם CVSS 7.0 ומעלה</li><li><b style="color:var(--med)">בינונית</b>: CVSS בין 7.0 ל-8.9</li><li><b>נמוכה</b>: CVSS מתחת ל-7.0 או ללא ציון שפורסם</li></ul>' +
        "<h3>התאמה לכלים</h3><p>פגיעות מקושרת לכלי לפי שם היצרן והתוכנה ברשומת היצרן. כשהרשומה לא מזכירה את היצרן, ההתאמה נעשית לפי היצרן והמוצר בקטלוג KEV. סריקה מהירה בודקת פגיעויות KEV של 180 הימים האחרונים.</p>" +
        "<h3>סטטוס גרסה (הערכה אוטומטית)</h3><p>הגרסה שהוזנה במלאי מושווית לטווחים ברשומת היצרן. כשליצרן יש טווח נפרד לכל ענף, ההשוואה נעשית רק מול הענף של הלקוח. כשהטווח מנוסח בטקסט חופשי או שהענף אינו מופיע, הסטטוס הוא \"דרוש אימות\" ולא ניחוש. ההחלטה הסופית היא תמיד לפי הודעת היצרן.</p>" +
        "<h3>ציון CVSS המוצג</h3><p>לפי סדר עדיפות: ציון היצרן בגרסה 3.1, ציון היצרן בגרסה 4.0, ציון היצרן בגרסה 3.0, ואחריהם ציון CISA.</p>" +
        "<h3>שחזור מקובץ</h3><p>לא נדרש לשימוש רגיל. משמש להעברת נתונים ממכשיר אחר או מגיבוי. שחזור ממזג את הקובץ עם מה שבמכשיר, וסטטוסים והערות ששינית במכשיר נשמרים.</p>" +
        "<h3>מגבלות</h3><ul><li>ההתאמה למוצר נעשית לפי שם היצרן ושם התוכנה ברשומה. יש להזין במלאי את שם התוכנה כפי שמופיע בהודעות היצרן.</li><li>יצרנים שאינם משתתפים בתוכנית CVE או שלא פרסמו פגיעויות לא יפיקו התראות. היעדר התראה אינו הוכחה להיעדר פגיעות.</li><li>הסריקה רצה רק כשהאפליקציה פתוחה. אייפון לא מריץ סריקות ברקע לאפליקציה מסוג זה.</li></ul></div>";
    } });
  }

  /* ---------------- theme ---------------- */
  function applyTheme() {
    var r = document.documentElement, t = S.settings.theme;
    if (t === "light" || t === "dark") r.setAttribute("data-theme", t); else r.removeAttribute("data-theme");
    r.style.setProperty("--fs", { s: "15px", m: "16px", l: "17.5px" }[S.settings.size] || "16px");
  }

  /* ---------------- import / export ---------------- */
  function pickFile() { var f = $("file-in"); f.value = ""; f.click() }
  $("file-in").addEventListener("change", function (e) {
    var file = e.target.files && e.target.files[0]; if (!file) return;
    var rd = new FileReader();
    rd.onload = function () {
      var obj; try { obj = JSON.parse(rd.result) } catch (x) { toast("הקובץ אינו JSON תקין"); return }
      if (!obj || obj.format !== "migdalor-export") { toast("זה אינו קובץ נתונים של מגדלור"); return }
      var n = function (o) { return Object.keys(o || {}).length };
      confirmSheet("ייבוא נתונים", "הקובץ נוצר ב-" + fmt(obj.generated_at, true) + ": " + n(obj.clients) + " חברות, " + n(obj.alerts) + " התראות, " + n(obj.editions) + " גיליונות. הנתונים ימוזגו עם מה שבמכשיר, ושינויים שעשית במכשיר אחרי מועד הקובץ יישמרו.", "ייבא", false, function () { applyImport(obj, file.name) });
    };
    rd.onerror = function () { toast("לא ניתן לקרוא את הקובץ") };
    rd.readAsText(file);
  });
  function newer(a, b) { return !!a && (!b || String(a) > String(b)) }
  /* three-way merge: a change made on the phone is kept unless the Migdalor system changed the same thing
     since the last import; when both changed, the newer change wins */
  var TRIAGE = ["status", "analyst_note", "sent_at", "sent_to", "summary_he"];
  function pick(o, keys) { var r = {}; keys.forEach(function (k) { r[k] = o && o[k] != null ? o[k] : null }); return r }
  function same(a, b) { return JSON.stringify(a) === JSON.stringify(b) }
  function applyImport(obj, fileName) {
    var gen = obj.generated_at || "", put = { clients: {}, alerts: {}, cves: {}, editions: {}, sendlog: {} }, kept = 0;
    Object.keys(obj.clients || {}).forEach(function (id) {
      var imp = obj.clients[id], loc = S.clients[id], srvAt = imp.updated_at || gen;
      var keepLocal = loc && loc._local_at && (loc._imp_updated === srvAt || newer(loc._local_at, srvAt));
      if (keepLocal) { kept++; put.clients[id] = Object.assign({}, loc, { _imp_updated: srvAt }) }
      else put.clients[id] = Object.assign({}, imp, { _imp_updated: srvAt });
    });
    Object.keys(obj.alerts || {}).forEach(function (id) {
      var imp = obj.alerts[id], loc = S.alerts[id], srv = pick(imp, TRIAGE);
      var keepLocal = loc && loc._local_at && (same(loc._imp, srv) || newer(loc._local_at, gen));
      var m = Object.assign({}, imp, { _imp: srv });
      if (keepLocal) { kept++; Object.assign(m, pick(loc, TRIAGE), { _local_at: loc._local_at }); TRIAGE.forEach(function (k) { if (m[k] == null && !(k in imp)) delete m[k] }) }
      put.alerts[id] = m;
    });
    Object.keys(obj.cves || {}).forEach(function (id) { var loc = S.cves[id], imp = obj.cves[id]; if (loc && newer((loc.verified || {}).fetched_at, (imp.verified || {}).fetched_at)) return; put.cves[id] = imp });
    Object.keys(obj.editions || {}).forEach(function (d) {
      var imp = obj.editions[d], loc = S.editions[d], e = Object.assign({}, imp, { _imp_rev: imp.reviewed_at || null });
      if (loc && loc._local_at && (loc._imp_rev === (imp.reviewed_at || null) || newer(loc._local_at, gen))) { e.reviewed_at = loc.reviewed_at; e._local_at = loc._local_at }
      put.editions[d] = e;
    });
    (Array.isArray(obj.sendlog) ? obj.sendlog : Object.keys(obj.sendlog || {}).map(function (k) { return obj.sendlog[k] })).forEach(function (x, i) { var id = x.id || ("imp-" + (x.at || x.sent_at || i)); put.sendlog[id] = Object.assign({ id: id }, x) });
    var ps = Object.keys(put).map(function (s) { Object.assign(S[s], put[s]); return ST.putMany(s, put[s]) });
    var scans = (obj.scans || []).map(function (x) { return Object.assign({ origin: "system" }, x) });
    S.meta.scans = scans.concat(S.meta.scans || []).filter(function (x, i, arr) { return arr.findIndex(function (y) { return y.last_scan_at === x.last_scan_at }) === i }).sort(function (a, b) { return String(b.last_scan_at).localeCompare(String(a.last_scan_at)) }).slice(0, 30);
    S.meta.import = { generated_at: gen, imported_at: nowIso(), file: fileName || "", counts: { clients: Object.keys(put.clients).length, alerts: Object.keys(put.alerts).length, editions: Object.keys(put.editions).length } };
    ps.push(saveMeta());
    Promise.all(ps).then(function () {
      ST.persist();
      S.nf.date = "";
      toast("יובאו " + Object.keys(put.editions).length + " גיליונות, " + Object.keys(put.alerts).length + " התראות ו-" + Object.keys(put.clients).length + " חברות" + (kept ? ". " + kept + " שינויים שעשית במכשיר נשמרו" : ""));
      renderAll();
    }, function (e) { toast("הייבוא נכשל: " + (e && e.message || "שגיאת אחסון")) });
  }
  function exportBackup() {
    var out = { format: "migdalor-export", version: 1, generated_at: nowIso(), source: "Migdalor iPhone app", clients: S.clients, alerts: S.alerts, cves: S.cves, editions: S.editions,
      sendlog: Object.keys(S.sendlog).map(function (k) { return S.sendlog[k] }), scans: (S.meta.scans || []).slice(0, 5) };
    var name = "migdalor-backup-" + new Date().toISOString().slice(0, 10) + ".json";
    var blob = new Blob([JSON.stringify(out)], { type: "application/json" });
    try {
      var file = new File([blob], name, { type: "application/json" });
      if (navigator.canShare && navigator.canShare({ files: [file] })) { navigator.share({ files: [file], title: name }).catch(function () {}); return }
    } catch (e) {}
    var a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove() }, 1500);
    toast("הגיבוי נשמר: " + name);
  }
  function wipeAll() {
    ST.clearAll().then(function () {
      S.clients = {}; S.alerts = {}; S.cves = {}; S.editions = {}; S.sendlog = {}; S.meta = { scans: [] }; S.tasks = {};
      toast("כל הנתונים נמחקו מהמכשיר"); renderAll();
    });
  }

  /* ---------------- live scan ---------------- */
  var wake = null;
  var AUTO_HOURS = 6;
  /* when the app opens or comes back to the screen: a quick KEV scan if the last one is older than 6 hours */
  function maybeAutoScan() {
    if (S.settings.autoScan === false || S.scanning || document.hidden || !navigator.onLine || !Object.keys(S.clients).length) return;
    var last = lastScan();
    if (last && hoursSince(last.last_scan_at) < AUTO_HOURS) return;
    runScan(false, true);
  }
  /* re-render without pulling the keyboard away from someone typing */
  function renderQuiet() {
    var a = document.activeElement;
    if (a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) { bump(); renderBadge(); return }
    renderAll();
  }
  function runScan(deep, auto) {
    if (S.scanning) { if (!auto) toast("סריקה כבר רצה"); return }
    if (!Object.keys(S.clients).length) { if (!auto) toast("אין חברות לסריקה. ייבא קובץ נתונים או צור רשימת מעקב"); return }
    if (!navigator.onLine) { if (!auto) toast("אין חיבור לרשת. הסריקה דורשת רשת"); return }
    S.scanning = { label: "מתחיל…", frac: 0, auto: !!auto };
    $("btn-scan").classList.add("spin");
    try { if (!auto && navigator.wakeLock) navigator.wakeLock.request("screen").then(function (w) { wake = w }, function () {}) } catch (e) {}
    if (!auto || S.tab === "more" || S.tab === "overview") renderTab();
    var W = { kev: [0, .15], nvd: [.15, .8], records: deep ? [.8, 1] : [.15, 1] };
    ST.kvGet("kev").then(function (kc) {
      return E.scan({ clients: S.clients, alerts: S.alerts, cves: S.cves, kev: kc, deep: deep, nvdKey: S.settings.nvdKey, nvdSince: S.meta.nvd_last,
        progress: function (stage, d, t, label) {
          var w = W[stage] || [0, 1], fr = t ? d / t : 0;
          S.scanning.frac = w[0] + (w[1] - w[0]) * fr;
          S.scanning.label = stage === "kev" ? label : stage === "nvd" ? "NVD: " + label + " (" + d + "/" + t + ")" : "רשומות CVE: " + d + "/" + t;
          if (S.tab === "more") { var bar = document.querySelector("#v-more .bar b"), lab = document.querySelector("#v-more .prog .small"); if (bar) bar.style.width = Math.round(100 * S.scanning.frac) + "%"; if (lab) lab.textContent = S.scanning.label }
        } });
    }).then(function (res) {
      var ps = [];
      if (res.kev) ps.push(ST.kvSet("kev", res.kev));
      Object.assign(S.cves, res.snapshots); ps.push(ST.putMany("cves", res.snapshots));
      Object.assign(S.alerts, res.newAlerts); ps.push(ST.putMany("alerts", res.newAlerts));
      var ch = {}; Object.keys(res.changedAlerts).forEach(function (id) { ch[id] = Object.assign({}, S.alerts[id], res.changedAlerts[id]); S.alerts[id] = ch[id] }); ps.push(ST.putMany("alerts", ch));
      S.meta.scans = [res.record].concat(S.meta.scans || []).slice(0, 30);
      if (deep && !res.errors.some(function (e) { return /^NVD/.test(e) })) S.meta.nvd_last = res.record.last_scan_at;
      ps.push(saveMeta());
      return Promise.all(ps).then(function () {
        var n = res.record.new_alerts;
        if (auto) { if (n) toast("עדכון אוטומטי: " + plural(n, "התראה חדשה אחת", "התראות חדשות")); return }
        toast("הסריקה הסתיימה: " + (n ? plural(n, "התראה חדשה אחת", "התראות חדשות") : "אין התראות חדשות") + (res.errors.length ? " · " + res.errors.length + " שגיאות" : ""));
      });
    }).catch(function (e) { if (!auto) toast("הסריקה נכשלה: " + (e && e.message || "שגיאת רשת")) }).then(function () {
      S.scanning = null; $("btn-scan").classList.remove("spin");
      if (wake) { try { wake.release() } catch (e) {} wake = null }
      if (auto) renderQuiet(); else renderAll();
    });
  }

  /* ---------------- globe (brand mark) ---------------- */
  var GLOBE = { a: 0, pts: null, raf: 0 };
  var RM = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function globePoints(n) { var out = [], g = Math.PI * (3 - Math.sqrt(5)); for (var i = 0; i < n; i++) { var y = 1 - (i / (n - 1)) * 2, r = Math.sqrt(1 - y * y), t = g * i; out.push([Math.cos(t) * r, y, Math.sin(t) * r]) } return out }
  function hashIdx(str, n) { var h = 0; for (var i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) >>> 0; return h % n }
  var HOT_COL = { "מיידית": "rgba(255,110,110,A)", "גבוהה": "rgba(255,157,87,A)", "בינונית": "rgba(227,180,67,A)", "נמוכה": "rgba(227,180,67,A)" };
  /* before any data arrives the globe still carries the brand colors */
  var HOT_DEFAULT = [[57, "מיידית"], [133, "גבוהה"], [241, "מיידית"], [307, "בינונית"], [402, "גבוהה"], [468, "בינונית"], [190, "מיידית"], [355, "גבוהה"], [96, "בינונית"]].map(function (x) { return { i: x[0], c: HOT_COL[x[1]] } });
  /* one colored dot per open alert, the most urgent first */
  function hotDots() {
    var seen = {}, out = [];
    var cap = window.innerWidth < 560 ? 110 : 220;
    sortAlerts(allLive().filter(isOpen)).forEach(function (a) { var i = hashIdx(a.cve + a.client_id, 520); if (seen[i] || out.length >= cap) return; seen[i] = 1; out.push({ i: i, c: HOT_COL[a._L.urgency] || HOT_COL["בינונית"] }) });
    return out.length ? out : HOT_DEFAULT;
  }
  /* draw at the screen's real pixel density so the dots stay sharp and visible on iPhone */
  function fitCanvas(cv) {
    var css = cv.clientWidth || 96, dpr = Math.min(window.devicePixelRatio || 1, 3), px = Math.round(css * dpr);
    if (cv.width !== px) { cv.width = px; cv.height = px }
  }
  function paintGlobe(cv, logo, hot) {
    if (!cv) return;
    fitCanvas(cv);
    var ctx = cv.getContext("2d"), W = cv.width, R = W * (logo ? 0.44 : 0.355), cx = W / 2, cy = W / 2;
    if (!GLOBE.pts) GLOBE.pts = globePoints(520);
    ctx.clearRect(0, 0, W, W);
    if (logo) {
      var bg = ctx.createRadialGradient(cx - R * 0.35, cy - R * 0.45, R * 0.1, cx, cy, R * 1.05);
      bg.addColorStop(0, "#3b5bdb"); bg.addColorStop(1, "#14204a");
      ctx.fillStyle = bg; ctx.beginPath(); ctx.arc(cx, cy, R * 1.04, 0, Math.PI * 2); ctx.fill();
    } else {
      var glow = ctx.createRadialGradient(cx - R * 0.3, cy - R * 0.4, R * 0.1, cx, cy, R * 1.15);
      glow.addColorStop(0, "rgba(138,163,255,.30)"); glow.addColorStop(1, "rgba(138,163,255,0)");
      ctx.fillStyle = glow; ctx.beginPath(); ctx.arc(cx, cy, R * 1.15, 0, Math.PI * 2); ctx.fill();
      ctx.strokeStyle = "rgba(160,180,240,.35)"; ctx.lineWidth = Math.max(1, R * 0.012);
      ctx.beginPath(); ctx.ellipse(cx, cy, R * 1.32, R * 0.36, -0.35, 0, Math.PI * 2); ctx.stroke();
    }
    var a = GLOBE.a, ca = Math.cos(a), sa = Math.sin(a), tilt = 0.38, ct = Math.cos(tilt), st = Math.sin(tilt);
    var proj = function (p) { var x = p[0] * ca - p[2] * sa, z = p[0] * sa + p[2] * ca, y = p[1] * ct - z * st; z = p[1] * st + z * ct; return [cx + x * R, cy + y * R, z] };
    var step = logo ? 3 : 1;
    for (var i = 0; i < GLOBE.pts.length; i += step) {
      var q = proj(GLOBE.pts[i]), d = (q[2] + 1) / 2; if (logo && q[2] < 0) continue;
      ctx.fillStyle = "rgba(190,205,255," + (0.08 + d * (logo ? 0.8 : 0.6)).toFixed(3) + ")";
      ctx.beginPath(); ctx.arc(q[0], q[1], R * (logo ? 0.022 + 0.03 * d : 0.009 + 0.02 * d), 0, Math.PI * 2); ctx.fill();
    }
    var t = Date.now() / 600;
    (logo ? hot.slice(0, 5) : hot).forEach(function (h) {
      var q = proj(GLOBE.pts[h.i]); if (q[2] < -0.15) return;
      var d = (q[2] + 1) / 2;
      if (!logo) { var pulse = R * (0.06 + 0.035 * (Math.sin(t + h.i) + 1)); ctx.fillStyle = h.c.replace("A", (0.15 * d).toFixed(3)); ctx.beginPath(); ctx.arc(q[0], q[1], pulse, 0, Math.PI * 2); ctx.fill() }
      ctx.fillStyle = h.c.replace("A", (0.6 + 0.4 * d).toFixed(3)); ctx.beginPath(); ctx.arc(q[0], q[1], R * (logo ? 0.07 + 0.03 * d : 0.026 + 0.022 * d), 0, Math.PI * 2); ctx.fill();
    });
  }
  var HOT = [];
  function paintLogo() { HOT = hotDots(); paintGlobe($("logo"), true, HOT) }
  function paintHero() { paintLogo(); var h = $("hero-globe"); if (h) paintGlobe(h, false, HOT); globeKick() }
  function frame() {
    var h = $("hero-globe"), vis = h && S.tab === "overview" && !PANELS.length && !document.hidden;
    if (!vis || RM) { GLOBE.raf = 0; return }
    GLOBE.a += 0.0035; paintGlobe(h, false, HOT);
    GLOBE.raf = requestAnimationFrame(frame);
  }
  function globeKick() { if (!GLOBE.raf && !RM) GLOBE.raf = requestAnimationFrame(frame) }
  document.addEventListener("visibilitychange", function () { globeKick(); if (!document.hidden) refreshAll(false) });

  /* ---------------- the newspaper: built every hour on the app's own site, downloaded on every open ---------------- */
  var NEWS_BASE = (function () { try { return localStorage.getItem("mig-news-base") || "news/" } catch (e) { return "news/" } })();
  var NEWS_KEEP_DAYS = 30;
  var newsBusy = null;
  function loadNews(force) {
    if (newsBusy) return newsBusy;
    if (!navigator.onLine) return Promise.resolve(0);
    if (!force && S.meta.news_checked && hoursSince(S.meta.news_checked) < 0.25) return Promise.resolve(0);
    var get = function (path) { return fetch(NEWS_BASE + path + (NEWS_BASE.indexOf("?") < 0 ? "?t=" : "&t=") + Date.now(), { cache: "no-store" }).then(function (r) { return r.ok ? r.json() : null }) };
    newsBusy = get("index.json").then(function (idx) {
      if (!idx || !Array.isArray(idx.editions)) return 0;
      var want = idx.editions.filter(function (e) { var cur = S.editions[e.date]; if (cur && !cur.auto) return false; return !cur || cur.generated_at !== e.generated_at });
      return Promise.all(want.map(function (e) { return get(e.date + ".json").catch(function () { return null }) })).then(function (eds) {
        var put = {};
        eds.forEach(function (ed) {
          if (!ed || !ed.date || !Array.isArray(ed.items)) return;
          var cur = S.editions[ed.date];
          if (cur && cur.reviewed_at) ed.reviewed_at = cur.reviewed_at;
          S.editions[ed.date] = ed; put[ed.date] = ed;
        });
        /* the phone keeps a month of editions, and drops a day the site no longer publishes */
        var cut = new Date(Date.now() - NEWS_KEEP_DAYS * 86400000).toISOString().slice(0, 10), gone = [];
        var listed = {}; (idx.dates || idx.editions.map(function (e) { return e.date })).forEach(function (d) { listed[d] = 1 });
        var oldest = Object.keys(listed).sort()[0] || "";
        Object.keys(S.editions).forEach(function (d) { if (S.editions[d].auto && (d < cut || (oldest && d >= oldest && !listed[d]))) { delete S.editions[d]; gone.push(ST.del("editions", d)) } });
        S.meta.news_checked = nowIso(); S.meta.news_updated = idx.updated_at || S.meta.news_updated; S.meta.news_sources = idx.sources || []; S.meta.news_ai = idx.ai || null;
        return Promise.all([ST.putMany("editions", put), saveMeta()].concat(gone)).then(function () { return Object.keys(put).length });
      });
    }).catch(function () { return 0 }).then(function (n) { newsBusy = null; return n });
    return newsBusy;
  }
  /* everything that keeps the app current by itself: the newspaper and a quick scan */
  function refreshAll(force) {
    if (document.hidden) return;
    var first = !Object.keys(S.editions).length;
    loadNews(force).then(function (n) {
      if (n) { if (first || S.tab === "news" || S.tab === "overview") renderQuiet(); else { bump(); renderBadge() } }
      else if (first && S.tab === "overview") renderOverview();
      if (force) runScan(false, true); else maybeAutoScan();
    });
  }

  /* ---------------- boot ---------------- */
  document.querySelectorAll(".tabbar button").forEach(function (b) { b.onclick = function () { if (PANELS.length) { closeAllPanels(); setTimeout(function () { setTab(b.dataset.tab) }, 30) } else if (S.tab === b.dataset.tab) window.scrollTo({ top: 0, behavior: "smooth" }); else setTab(b.dataset.tab) } });
  $("btn-scan").onclick = function () { runScan(false) };
  history.replaceState({ p: 0 }, "");

  /* an open vendor row is pinned right under the top bar, whose height follows the notch and the text size */
  function measureTop() { var t = document.querySelector(".top"); if (t) document.documentElement.style.setProperty("--toph", t.offsetHeight + "px") }
  window.addEventListener("resize", measureTop);
  function boot() {
    measureTop();
    Promise.all([ST.all("clients"), ST.all("alerts"), ST.all("cves"), ST.all("editions"), ST.all("sendlog"), ST.kvGet("meta"), ST.kvGet("settings"), ST.kvGet("tasks")]).then(function (r) {
      S.clients = r[0] || {}; S.alerts = r[1] || {}; S.cves = r[2] || {}; S.editions = r[3] || {}; S.sendlog = r[4] || {};
      S.meta = r[5] || { scans: [] }; S.settings = Object.assign(S.settings, r[6] || {}); S.tasks = r[7] || {};
      applyTheme();
      var t = "overview"; try { t = sessionStorage.getItem("mig-tab") || "overview" } catch (e) {}
      bump(); setTab(t);
      /* first launch: a general watchlist of common security tools, so alerts work with no setup */
      (Object.keys(S.clients).length ? Promise.resolve() : createWatchlist(true)).then(function () { setTimeout(function () { refreshAll(false) }, 400) });
    }, function (e) {
      document.getElementById("v-overview").innerHTML = '<div class="card empty">לא ניתן לפתוח את האחסון במכשיר (' + esc(e && e.message || "") + '). אם Safari במצב גלישה פרטית, פתח בחלון רגיל.</div>';
    });
  }
  applyTheme();
  boot();
  if ("serviceWorker" in navigator && location.protocol !== "file:") {
    var hadController = !!navigator.serviceWorker.controller;
    navigator.serviceWorker.register("sw.js").catch(function () {});
    navigator.serviceWorker.addEventListener("controllerchange", function () { if (hadController) toast("עודכנה גרסה חדשה של האפליקציה. היא תיטען בפתיחה הבאה") });
  }
  window.addEventListener("online", function () { if (S.tab === "overview") renderOverview() });
})();
