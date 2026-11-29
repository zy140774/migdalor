/* Migdalor engine: matching rules, version assessment, urgency, CVE snapshots and the on-device scan.
   The matching and version rules are copied from the Migdalor web system (same rules as its scanner),
   so an alert found on the phone is judged exactly like one found by the scheduled scan. */
(function (g) {
  "use strict";

  var U_ORDER = { "מיידית": 4, "גבוהה": 3, "בינונית": 2, "נמוכה": 1 };
  var VS_ORDER = { "מושפע": 4, "דרוש אימות": 3, "לא הוזנה גרסה": 2, "לא מושפע": 1 };
  var OPEN = ["חדש", "בבדיקה", "אושר לשליחה"];
  var SEV_HE = { CRITICAL: "קריטית", HIGH: "גבוהה", MEDIUM: "בינונית", LOW: "נמוכה", NONE: "ללא" };

  var KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";
  var CVE_API = "https://cveawg.mitre.org/api/cve/";
  var NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0";
  var KEV_DAYS = 180;

  /* ---------------- matching rules (same as the web system) ---------------- */
  function norm(x) { return String(x || "").toLowerCase().replace(/[^a-z0-9]/g, "") }
  function terms(x) { return String(x || "").split(/[,\n|]/).map(norm).filter(Boolean) }
  function rawTerms(x) { return String(x || "").split(/[,\n|]/).map(function (s) { return s.trim() }).filter(Boolean) }
  function toolTerms(t) { var raw = String(t.match_product || t.product || "").trim(); return [terms(t.match_vendor || t.vendor), raw === "*" ? ["*"] : terms(raw)] }
  function vendorHit(vt, vendor) { var nv = norm(vendor); return !!nv && vt.some(function (t) { return nv.indexOf(t) >= 0 || t.indexOf(nv) >= 0 }) }
  function productHit(pt, product) { if (pt.length === 1 && pt[0] === "*") return true; var np = norm(product); if (!np) return false; if (np === "multipleproducts" || np === "allproducts") return true; return pt.some(function (t) { return np.indexOf(t) >= 0 }) }
  function vkey(x) { return (String(x).match(/\d+|[A-Za-z]+/g) || []).map(function (t) { return /^\d+$/.test(t) ? [1, parseInt(t, 10)] : [0, t.toLowerCase()] }) }
  function vcmp(a, b) { var ka = vkey(a), kb = vkey(b); for (var i = 0; i < Math.min(ka.length, kb.length); i++) { var x = ka[i], y = kb[i]; if (x[0] !== y[0]) return x[0] < y[0] ? -1 : 1; if (x[1] !== y[1]) return x[1] < y[1] ? -1 : 1 } return ka.length === kb.length ? 0 : (ka.length < kb.length ? -1 : 1) }
  function isWild(v) { return ["", "*", "0", "n/a", "unspecified", "all"].indexOf(String(v == null ? "" : v).trim()) >= 0 }
  function freeText(v) { return v != null && String(v).trim().split(/\s+/).length > 2 }
  function branchOf(v) { return (String(v).match(/\d+/g) || []).slice(0, 2).join(".") }
  function words(v) { return (String(v || "").match(/[A-Za-z]{3,}/g) || []).map(function (w) { return w.toLowerCase() }) }

  function versionStatus(clientVersion, entries) {
    var cv = String(clientVersion || "").trim();
    if (!cv) return ["לא הוזנה גרסה", "יש להזין את הגרסה המותקנת כדי לקבל הערכה"];
    if (!vkey(cv).length) return ["דרוש אימות", "פורמט הגרסה המותקנת אינו ניתן להשוואה"];
    var anyVersions = false, unaffectedHit = false, sawFree = false, cvWords = words(cv);
    for (var e = 0; e < entries.length; e++) {
      var a = entries[e];
      var vs = (a.versions || []).filter(function (v) { return String(v.versionType || "").toLowerCase() !== "git" });
      var clean = [];
      vs.forEach(function (v) {
        if (["version", "lessThan", "lessThanOrEqual"].some(function (k) { return freeText(v[k]) }) ||
            ["lessThan", "lessThanOrEqual"].some(function (k) { return v[k] && !/\d/.test(String(v[k])) })) { sawFree = true; return }
        var bw = []; ["version", "lessThan", "lessThanOrEqual"].forEach(function (k) { bw = bw.concat(words(v[k])) });
        if (bw.some(function (w) { return cvWords.indexOf(w) < 0 })) return;
        clean.push(v);
      });
      var open = clean.filter(function (v) { return isWild(v.version) && (v.lessThan || v.lessThanOrEqual) });
      if (open.length > 1) {
        var same = open.filter(function (v) { return branchOf(v.lessThan || v.lessThanOrEqual) === branchOf(cv) });
        if (!same.length) return ["דרוש אימות", "ענף הגרסה " + cv + " אינו מופיע בטווחי הרשומה, ייתכן שהענף אינו נתמך"];
        clean = clean.filter(function (v) { return open.indexOf(v) < 0 }).concat(same);
      }
      for (var i = 0; i < clean.length; i++) {
        var v = clean[i]; anyVersions = true;
        var start = v.version || "", lt = v.lessThan, lte = v.lessThanOrEqual;
        if (lt || lte) {
          var hi = lt || lte;
          var loOk = isWild(start) || vcmp(cv, start) >= 0;
          var hiOk = isWild(hi) || (lt ? vcmp(cv, hi) < 0 : vcmp(cv, hi) <= 0);
          if (loOk && hiOk) {
            var st = v.status;
            (v.changes || []).forEach(function (ch) { if (vcmp(cv, ch.at || "") >= 0) st = ch.status || st });
            if (st === "affected") return ["מושפע", "הגרסה " + cv + " נמצאת בטווח המושפע לפי רשומת היצרן"];
            if (st === "unaffected") unaffectedHit = true;
          }
        } else {
          if (vcmp(cv, start) === 0 || cv === start) {
            if (v.status === "affected") return ["מושפע", "הגרסה " + cv + " מופיעה כמושפעת ברשומת היצרן"];
            if (v.status === "unaffected") unaffectedHit = true;
          } else if (v.status === "affected" && (cv.indexOf(start + ".") === 0 || cv.indexOf(start + " ") === 0)) {
            return ["דרוש אימות", "הרשומה מציינת את ענף " + start + " כמושפע ללא טווח מדויק"];
          }
        }
      }
    }
    if (!anyVersions) return ["דרוש אימות", sawFree ? "טווח הגרסאות ברשומת היצרן מנוסח בטקסט חופשי, יש להשוות ידנית" : "רשומת היצרן אינה כוללת טווח גרסאות"];
    if (unaffectedHit) return ["לא מושפע", "הגרסה " + cv + " מופיעה כמתוקנת או לא מושפעת ברשומת היצרן"];
    var defs = entries.map(function (x) { return x.defaultStatus });
    if (defs.indexOf("affected") >= 0) return ["מושפע", "ברירת המחדל ברשומת היצרן היא מושפע לגרסאות שלא פורטו"];
    if (defs.length && defs.every(function (d) { return d === "unaffected" })) return ["לא מושפע", "הגרסה " + cv + " אינה בטווח המושפע לפי רשומת היצרן"];
    return ["דרוש אימות", "לא ניתן לקבוע מהרשומה אם הגרסה מושפעת"];
  }

  /* records of the vendor that name this tool */
  function recordHits(t, snap) {
    var tt = toolTerms(t);
    return (snap.affected_raw || []).filter(function (x) { return vendorHit(tt[0], x.vendor) && (productHit(tt[1], x.product) || productHit(tt[1], (x.vendor || "") + " " + (x.product || ""))) });
  }
  function textHasAny(text, tt) { if (!tt.length) return true; var n = norm(text); return tt.some(function (x) { return n.indexOf(x) >= 0 }) }
  function exploited(snap) { return !!((snap.kev && snap.kev.in_kev) || String((snap.ssvc || {}).Exploitation || "").toLowerCase() === "active") }
  function kevMatchesTool(k, t) {
    var tt = toolTerms(t);
    if (!vendorHit(tt[0], k.vendorProject)) return false;
    if (!(productHit(tt[1], k.product) || productHit(tt[1], (k.vendorProject || "") + " " + (k.product || "")))) return false;
    return textHasAny((k.vulnerabilityName || "") + " " + (k.shortDescription || ""), terms(t.match_title));
  }
  function snapMatchesTool(snap, t) {
    if (!recordHits(t, snap).length) return false;
    if (!textHasAny((snap.title || "") + " " + (snap.description_en || ""), terms(t.match_title))) return false;
    if (t.only_exploited && !exploited(snap)) return false;
    return true;
  }
  /* the vendor record decides when it names the vendor; otherwise the KEV entry (vendor and product) decides */
  function decide(t, snap, k) {
    var vt = toolTerms(t)[0];
    var named = snap && !snap.partial && (snap.affected_raw || []).some(function (x) { return vendorHit(vt, x.vendor) });
    if (named) return snapMatchesTool(snap, t);
    if (!k || !kevMatchesTool(k, t)) return false;
    return true;
  }

  /* ---------------- urgency (computed field) ---------------- */
  function urgencyOf(s) {
    var e = String((s.ssvc || {}).Exploitation || "").toLowerCase(), sc = s.cvss && s.cvss.score != null ? +s.cvss.score : null;
    if ((s.kev && s.kev.in_kev) || e === "active") return "מיידית";
    if (sc != null && (sc >= 9 || (e === "poc" && sc >= 7))) return "גבוהה";
    if (sc != null && sc >= 7) return "בינונית";
    return "נמוכה";
  }

  /* ---------------- CVE JSON 5 record to the snapshot the web system stores ---------------- */
  function recordJsonUrl(id) {
    var m = /^CVE-(\d{4})-(\d+)$/.exec(id); if (!m) return "";
    return "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/" + m[1] + "/" + Math.floor(parseInt(m[2], 10) / 1000) + "xxx/" + id + ".json";
  }
  function kevPart(k) {
    if (!k) return { in_kev: false };
    return { in_kev: true, date_added: k.dateAdded, due_date: k.dueDate, name: k.vulnerabilityName, notes: k.notes || "", ransomware: k.knownRansomwareCampaignUse || "Unknown",
      required_action: k.requiredAction || "", short_description: k.shortDescription || "" };
  }
  function kevLink(id) { return "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + id }
  function scoresFrom(metrics, source) {
    var out = [];
    (metrics || []).forEach(function (m) {
      [["cvssV3_1", "3.1"], ["cvssV4_0", "4.0"], ["cvssV3_0", "3.0"]].forEach(function (p) {
        var x = m[p[0]]; if (x && x.baseScore != null) out.push({ score: x.baseScore, severity: x.baseSeverity || "", source: source, vector: x.vectorString || "", version: p[1] });
      });
    });
    return out;
  }
  function rangeText(v) {
    var s = v.version, lt = v.lessThan, lte = v.lessThanOrEqual;
    if (lt) return isWild(s) ? "לפני " + lt : s + " עד לפני " + lt;
    if (lte) return isWild(s) ? "עד " + lte + " כולל" : s + " עד " + lte + " כולל";
    return isWild(s) ? "" : String(s);
  }
  /* tools: the inventory tools this CVE matched; the version ranges shown are those of their products */
  function snapshotFrom(rec, kev, kevVersion, fetchedAt, tools) {
    var md = rec.cveMetadata || {}, cont = rec.containers || {}, cna = cont.cna || {}, adps = cont.adp || [];
    var id = md.cveId;
    var cisa = adps.filter(function (a) { return /cisa-adp/i.test(((a.providerMetadata || {}).shortName) || "") })[0] || {};
    var descs = cna.descriptions || [], desc = descs.filter(function (d) { return /^en/i.test(d.lang || "") })[0] || descs[0] || {};
    var all = scoresFrom(cna.metrics, "CNA").concat(scoresFrom(cisa.metrics, "CISA-ADP"));
    var cvss = null;
    ["CNA|3.1", "CNA|4.0", "CNA|3.0", "CISA-ADP|3.1", "CISA-ADP|4.0", "CISA-ADP|3.0"].some(function (p) { cvss = all.filter(function (s) { return s.source + "|" + s.version === p })[0] || null; return !!cvss });
    var ssvc = {};
    (cisa.metrics || []).forEach(function (m) { var o = m.other; if (o && o.type === "ssvc" && o.content) (o.content.options || []).forEach(function (opt) { Object.keys(opt).forEach(function (k) { ssvc[k] = opt[k] }) }) });
    var raw = (cna.affected || []).map(function (a) { return { vendor: a.vendor || "", product: a.product || "", defaultStatus: a.defaultStatus, versions: a.versions || [] } });
    var aff = [], fixed = [];
    var mine = (tools || []).length ? raw.filter(function (a) { return tools.some(function (t) { return recordHits(t, { affected_raw: [a] }).length }) }) : [];
    var push = function (L, x) { x = String(x).trim(); if (x && L.indexOf(x) < 0) L.push(x) };
    (mine.length ? mine : raw).forEach(function (a) {
      (a.versions || []).forEach(function (v) {
        if (String(v.versionType || "").toLowerCase() === "git") return;
        if (["version", "lessThan", "lessThanOrEqual"].some(function (k) { return freeText(v[k]) })) return;
        if (v.status === "affected") {
          push(aff, rangeText(v));
          if (v.lessThan && /\d/.test(v.lessThan)) { push(fixed, v.lessThan); String(v.lessThan).split(/,\s*/).forEach(function (x) { push(fixed, x) }) }
        }
        if (v.status === "unaffected" && !isWild(String(v.version || "").toLowerCase()) && !v.lessThan && !v.lessThanOrEqual) push(fixed, v.version);
        (v.changes || []).forEach(function (ch) { if (ch.status === "unaffected" && ch.at) push(fixed, ch.at) });
      });
    });
    var refs = (cna.references || []).map(function (r) { return { url: r.url, tags: r.tags || [] } });
    var adv = refs.filter(function (r) { return r.tags.indexOf("vendor-advisory") >= 0 })[0] || refs[0];
    var patch = refs.filter(function (r) { return r.tags.indexOf("patch") >= 0 })[0];
    var s = {
      cve: id, state: md.state || "", assigner: md.assignerShortName || "", title: cna.title || (kev ? kev.vulnerabilityName || "" : ""), description_en: desc.value || "",
      published: md.datePublished || "", updated: md.dateUpdated || "",
      affected: raw.map(function (a) { return { vendor: a.vendor, product: a.product } }), affected_raw: raw,
      affected_versions: aff.slice(0, 12), fixed_versions: fixed.slice(0, 12),
      cvss: cvss, cvss_all: all, ssvc: ssvc, kev: kevPart(kev), references: refs,
      advisory_url: adv ? adv.url : null, patch_url: patch ? patch.url : null,
      links: { cve_org: "https://www.cve.org/CVERecord?id=" + id, kev: kev ? kevLink(id) : null, record_json: recordJsonUrl(id) },
      verified: { fetched_at: fetchedAt, kev_catalog_version: kevVersion || "", record_date_updated: md.dateUpdated || "" },
      snapshot: "device"
    };
    s.urgency = urgencyOf(s);
    return s;
  }
  /* when the CVE record cannot be fetched, the KEV entry alone still makes a usable snapshot */
  function snapshotFromKev(k, kevVersion, fetchedAt) {
    var s = { cve: k.cveID, state: "", assigner: "", title: k.vulnerabilityName || "", description_en: k.shortDescription || "", published: "", updated: "",
      affected: [{ vendor: k.vendorProject, product: k.product }], affected_raw: [], affected_versions: [], fixed_versions: [], cvss: null, cvss_all: [], ssvc: {},
      kev: kevPart(k), references: [], advisory_url: null, patch_url: null,
      links: { cve_org: "https://www.cve.org/CVERecord?id=" + k.cveID, kev: kevLink(k.cveID), record_json: recordJsonUrl(k.cveID) },
      verified: { fetched_at: fetchedAt, kev_catalog_version: kevVersion || "", record_date_updated: "" }, snapshot: "device-kev", partial: true };
    s.urgency = urgencyOf(s);
    return s;
  }

  /* ---------------- live view of an alert (same as the web system) ---------------- */
  function live(a, cves, clients) {
    var c = cves[a.cve] || {}, cl = clients[a.client_id];
    var L = { c: c, urgency: c.urgency || a.urgency, kev: !!(c.kev ? c.kev.in_kev : a.kev), score: c.cvss ? c.cvss.score : a.score,
              vs: a.version_status, note: a.version_note, ver: a.client_version, tools: a.tool_label, exposed: false, vendor: "" };
    L.escalated = !!(c.urgency && (U_ORDER[c.urgency] || 0) > (U_ORDER[a.urgency] || 0));
    if (cl) {
      var best = null, labels = [];
      (a.tool_ids || []).forEach(function (tid) {
        var t = (cl.tools || []).filter(function (x) { return x.id === tid })[0]; if (!t) return;
        labels.push((t.vendor + " " + t.product).trim());
        if (!L.vendor && t.vendor) L.vendor = String(t.vendor).trim();
        if (t.exposed) L.exposed = true;
        if (!c.affected_raw) return;
        var hits = recordHits(t, c);
        var r = hits.length ? versionStatus(t.version, hits) : ["דרוש אימות", "ההתאמה נמצאה בקטלוג KEV ולא ברשומת היצרן"];
        if (!String(t.version || "").trim()) r = ["לא הוזנה גרסה", "יש להזין את הגרסה המותקנת כדי לקבל הערכה"];
        if (!best || (VS_ORDER[r[0]] || 0) > (VS_ORDER[best[0]] || 0)) best = [r[0], r[1], t.version || ""];
      });
      if (best) { L.vs = best[0]; L.note = best[1]; L.ver = best[2] }
      if (labels.length) L.tools = labels.join(", ");
    }
    /* the vendor the alerts tab groups by: the inventory tool's vendor, else the CVE record's */
    if (!L.vendor) L.vendor = String(((c.affected || [])[0] || {}).vendor || String(a.tool_label || "").split(" ")[0] || "").trim();
    return L;
  }

  /* ---------------- network helpers ---------------- */
  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms) }) }
  function getJson(url, headers, timeoutMs) {
    var ctl = typeof AbortController !== "undefined" ? new AbortController() : null;
    var timer = ctl ? setTimeout(function () { ctl.abort() }, timeoutMs || 30000) : null;
    return fetch(url, { headers: headers || {}, signal: ctl ? ctl.signal : undefined, cache: "no-store" }).then(function (r) {
      if (timer) clearTimeout(timer);
      if (!r.ok) { var e = new Error("HTTP " + r.status); e.status = r.status; throw e }
      return r.json();
    }, function (e) { if (timer) clearTimeout(timer); throw e });
  }
  function pool(items, n, fn) {
    var i = 0, out = new Array(items.length);
    function next() { if (i >= items.length) return Promise.resolve(); var k = i++; return Promise.resolve(fn(items[k], k)).then(function (v) { out[k] = v }, function (e) { out[k] = { error: e } }).then(next) }
    var w = []; for (var j = 0; j < Math.min(n, items.length); j++) w.push(next());
    return Promise.all(w).then(function () { return out });
  }
  function fetchKev() { return getJson(KEV_URL, null, 60000) }
  function fetchRecord(id) {
    return getJson(CVE_API + encodeURIComponent(id), null, 25000).catch(function () { return getJson(recordJsonUrl(id), null, 25000) });
  }
  function isoDay(d) { return new Date(d).toISOString().replace(/\.\d+Z$/, ".000Z") }

  /* NVD keyword search per vendor, filtered by the tool terms before the CVE record is fetched */
  function nvdCandidates(groups, sinceIso, untilIso, apiKey, progress) {
    var found = {}, errors = [], names = Object.keys(groups), done = 0;
    var gap = apiKey ? 700 : 6500;
    function one(name) {
      var url = NVD_API + "?keywordSearch=" + encodeURIComponent(name) + "&lastModStartDate=" + encodeURIComponent(sinceIso) + "&lastModEndDate=" + encodeURIComponent(untilIso) + "&resultsPerPage=2000";
      var h = apiKey ? { apiKey: apiKey } : null;
      var attempt = function (n) {
        return getJson(url, h, 45000).catch(function (e) {
          if (n < 1 && (e.status === 403 || e.status === 429 || e.status === 503)) return sleep(31000).then(function () { return attempt(n + 1) });
          throw e;
        });
      };
      return attempt(0).then(function (d) {
        (d.vulnerabilities || []).forEach(function (v) {
          var c = v.cve || {}, ds = (c.descriptions || []).filter(function (x) { return x.lang === "en" })[0] || {};
          var text = ds.value || "";
          groups[name].forEach(function (ref) {
            var t = ref.tool, tt = toolTerms(t);
            var n = norm(text);
            var vend = tt[0].some(function (x) { return n.indexOf(x) >= 0 });
            var prod = tt[1][0] === "*" || tt[1].some(function (x) { return n.indexOf(x) >= 0 });
            if (vend && prod && textHasAny(text, terms(t.match_title))) (found[c.id] = found[c.id] || []).push(ref);
          });
        });
      }, function (e) { errors.push("NVD " + name + ": " + (e.message || e)) });
    }
    var chain = Promise.resolve();
    names.forEach(function (name, i) {
      chain = chain.then(function () { return one(name) }).then(function () { done++; progress && progress(done, names.length, name); return i < names.length - 1 ? sleep(gap) : null });
    });
    return chain.then(function () { return { found: found, errors: errors, queries: names.length } });
  }

  /* ---------------- the scan ----------------
     opts: { clients, alerts, cves, kev (cached catalog or null), deep, nvdKey, nvdSince, progress(stage, done, total, label) }
     returns everything the app should store; it writes nothing by itself. */
  function scan(opts) {
    var now = new Date(), nowIso = now.toISOString().replace(/\.\d+Z$/, "Z");
    var clients = opts.clients || {}, alerts = opts.alerts || {}, cves = opts.cves || {};
    var progress = opts.progress || function () {};
    var res = { snapshots: {}, newAlerts: {}, changedAlerts: {}, errors: [], kev: null, record: null };
    var toolRefs = [];
    Object.keys(clients).forEach(function (cid) { (clients[cid].tools || []).forEach(function (t) { toolRefs.push({ cid: cid, tool: t }) }) });

    progress("kev", 0, 1, "קטלוג KEV של CISA");
    var kevP = opts.kev && opts.kev.data && (Date.now() - new Date(opts.kev.fetched_at).getTime() < 3 * 3600 * 1000) && !opts.forceKev
      ? Promise.resolve(opts.kev)
      : fetchKev().then(function (d) { return { data: d, fetched_at: nowIso } }, function (e) { if (opts.kev && opts.kev.data) { res.errors.push("KEV לא נשלף, נעשה שימוש בעותק מ-" + opts.kev.fetched_at); return opts.kev } throw e });

    return kevP.then(function (K) {
      res.kev = K;
      var cat = K.data, kver = cat.catalogVersion, list = cat.vulnerabilities || [], byId = {};
      list.forEach(function (k) { byId[k.cveID] = k });
      var cutoff = new Date(now.getTime() - KEV_DAYS * 86400000).toISOString().slice(0, 10);
      var cand = {}; /* cve -> [{cid, tool}] */
      function add(id, ref) { var L = cand[id] = cand[id] || []; if (!L.some(function (x) { return x.cid === ref.cid && x.tool.id === ref.tool.id })) L.push(ref) }
      /* every recent KEV entry of a vendor in the inventory; the vendor record then decides which tools it hits */
      list.forEach(function (k) {
        if ((k.dateAdded || "") < cutoff) return;
        toolRefs.forEach(function (ref) { if (vendorHit(toolTerms(ref.tool)[0], k.vendorProject)) add(k.cveID, ref) });
      });
      progress("kev", 1, 1, "קטלוג KEV " + kver);

      /* alerts that became exploited since they were created */
      Object.keys(alerts).forEach(function (id) {
        var a = alerts[id], k = byId[a.cve], s = cves[a.cve];
        if (k && s && !(s.kev && s.kev.in_kev)) {
          var ns = JSON.parse(JSON.stringify(s)); ns.kev = kevPart(k); ns.links = ns.links || {}; ns.links.kev = kevLink(a.cve); ns.urgency = urgencyOf(ns);
          ns.verified = Object.assign({}, ns.verified || {}, { kev_catalog_version: kver, fetched_at: nowIso });
          res.snapshots[a.cve] = ns;
        }
      });

      var nvdP = Promise.resolve({ found: {}, errors: [], queries: 0 });
      if (opts.deep) {
        var groups = {};
        toolRefs.forEach(function (ref) { if (ref.tool.only_exploited) return; rawTerms(ref.tool.match_vendor || ref.tool.vendor).forEach(function (v) { var k = v.trim(); var key = Object.keys(groups).filter(function (x) { return x.toLowerCase() === k.toLowerCase() })[0] || k; (groups[key] = groups[key] || []).push(ref) }) });
        var since = opts.nvdSince ? new Date(opts.nvdSince) : new Date(now.getTime() - 7 * 86400000);
        var minSince = new Date(now.getTime() - 110 * 86400000);
        if (since < minSince) since = minSince;
        nvdP = nvdCandidates(groups, isoDay(since), isoDay(now), opts.nvdKey, function (d, t, name) { progress("nvd", d, t, name) });
      }
      return nvdP.then(function (N) {
        res.errors = res.errors.concat(N.errors);
        Object.keys(N.found).forEach(function (id) { N.found[id].forEach(function (ref) { add(id, Object.assign({ nvd: true }, ref)) }) });
        var ids = Object.keys(cand);
        /* fetch a record when we have none, or it is a fresh KEV match */
        var need = ids.filter(function (id) { var s = cves[id]; return !s || s.partial || (byId[id] && !(s.kev && s.kev.in_kev)) || cand[id].some(function (r) { return r.nvd }) });
        var done = 0;
        progress("records", 0, need.length, "רשומות CVE");
        return pool(need, 4, function (id) {
          return fetchRecord(id).then(function (rec) {
            res.snapshots[id] = snapshotFrom(rec, byId[id], kver, nowIso, cand[id].map(function (r) { return r.tool }));
          }, function (e) {
            if (byId[id]) res.snapshots[id] = snapshotFromKev(byId[id], kver, nowIso);
            res.errors.push(id + ": " + (e.message || e));
          }).then(function () { done++; progress("records", done, need.length, id) });
        }).then(function () {
          var matched = 0;
          ids.forEach(function (id) {
            var snap = res.snapshots[id] || cves[id];
            if (!snap) return;
            var refs = cand[id].filter(function (r) { return decide(r.tool, snap, byId[id]) });
            if (!refs.length) return;
            matched++;
            var byC = {};
            refs.forEach(function (r) { (byC[r.cid] = byC[r.cid] || []).push(r.tool) });
            Object.keys(byC).forEach(function (cid) {
              var aid = cid + "__" + id, cl = clients[cid], tools = byC[cid];
              var cur = alerts[aid];
              if (cur) {
                var tids = (cur.tool_ids || []).slice(), grew = false;
                tools.forEach(function (t) { if (tids.indexOf(t.id) < 0) { tids.push(t.id); grew = true } });
                if (grew) res.changedAlerts[aid] = { tool_ids: tids };
                return;
              }
              var a = { client_id: cid, client_name: cl.name || "", cve: id, tool_ids: tools.map(function (t) { return t.id }),
                tool_label: tools.map(function (t) { return (t.vendor + " " + t.product).trim() }).join(", "), tool_category: tools[0].category || "",
                urgency: snap.urgency, score: snap.cvss ? snap.cvss.score : null, kev: !!(snap.kev && snap.kev.in_kev),
                client_version: "", version_status: "", version_note: "", status: "חדש", analyst_note: "", sent_at: null, sent_to: "",
                created_at: nowIso, last_scan_at: nowIso, origin: "device" };
              var tmp = {}; tmp[id] = snap; var tc = {}; tc[cid] = cl;
              var L = live(a, tmp, tc); a.version_status = L.vs || "לא הוזנה גרסה"; a.version_note = L.note || ""; a.client_version = L.ver || "";
              res.newAlerts[aid] = a;
            });
          });
          res.record = { last_scan_at: nowIso, mode: opts.deep ? "deep" : "kev", kev_catalog_version: kver, kev_count: list.length, kev_days: KEV_DAYS,
            cves_checked: ids.length, matched_cves: matched, new_alerts: Object.keys(res.newAlerts).length, new_snapshots: Object.keys(res.snapshots).length,
            nvd_queries: N.queries, error_count: res.errors.length, errors: res.errors.slice(0, 20), origin: "device" };
          return res;
        });
      });
    });
  }

  /* refresh one CVE from the source, for the alert screen */
  function refreshOne(id, kevCache, tools) {
    var now = new Date().toISOString().replace(/\.\d+Z$/, "Z");
    var k = null, ver = "";
    if (kevCache && kevCache.data) { ver = kevCache.data.catalogVersion; (kevCache.data.vulnerabilities || []).some(function (x) { if (x.cveID === id) { k = x; return true } return false }) }
    return fetchRecord(id).then(function (rec) { return snapshotFrom(rec, k, ver, now, tools) });
  }

  var api = { U_ORDER: U_ORDER, VS_ORDER: VS_ORDER, OPEN: OPEN, SEV_HE: SEV_HE, KEV_URL: KEV_URL,
    norm: norm, terms: terms, toolTerms: toolTerms, vendorHit: vendorHit, productHit: productHit, vcmp: vcmp, versionStatus: versionStatus,
    recordHits: recordHits, kevMatchesTool: kevMatchesTool, snapMatchesTool: snapMatchesTool, decide: decide, urgencyOf: urgencyOf,
    snapshotFrom: snapshotFrom, snapshotFromKev: snapshotFromKev, live: live, scan: scan, refreshOne: refreshOne, fetchKev: fetchKev, fetchRecord: fetchRecord };
  g.MigEngine = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
