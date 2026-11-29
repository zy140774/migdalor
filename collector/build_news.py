#!/usr/bin/env python3
"""Migdalor news collector: builds the daily newspaper with no AI service and no manual step.

Runs every hour on GitHub Actions (see .github/workflows/site.yml). It reads public RSS/Atom feeds
of security news outlets, government agencies and vendor advisories plus the CISA KEV catalog,
classifies every story by fixed rules (section, severity, industries, vendors, CVEs, Israel),
merges stories that several outlets cover, and writes one edition per day:

  <out>/news/index.json          dates, sources and their status
  <out>/news/YYYY-MM-DD.json     the edition for that day (same shape the app already renders)

Older days are carried over from the live site, so feeds that keep only recent items lose nothing.
Standard library only.

Usage: python3 build_news.py --site https://zy140774.github.io/migdalor --out _site
"""
import argparse
import hashlib
import html
import json
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

try:
    from zoneinfo import ZoneInfo
    TZ = ZoneInfo("Asia/Jerusalem")
except Exception:  # pragma: no cover
    TZ = timezone(timedelta(hours=2))

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"
KEEP_DAYS = 30  # the app keeps a month of editions
FRESH_HOURS = 72
PER_FEED = 30

# kind: news (security outlet), he (general Hebrew outlet, filtered to security topics), gov, reg, psirt
SOURCES = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "news", "en"),
    ("SecurityWeek", "https://www.securityweek.com/feed/", "news", "en"),
    ("The Record", "https://therecord.media/feed", "news", "en"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "news", "en"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml", "news", "en"),
    ("CyberScoop", "https://cyberscoop.com/feed/", "news", "en"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/", "news", "en"),
    ("Security Affairs", "https://securityaffairs.com/feed", "news", "en"),
    ("Help Net Security", "https://www.helpnetsecurity.com/feed/", "news", "en"),
    ("The Register", "https://www.theregister.com/security/headlines.atom", "news", "en"),
    ("Infosecurity Magazine", "https://www.infosecurity-magazine.com/rss/news/", "news", "en"),
    ("DataBreaches.net", "https://www.databreaches.net/feed/", "news", "en"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed_full.xml", "news", "en"),
    ("CISA", "https://www.cisa.gov/cybersecurity-advisories/all.xml", "gov", "en"),
    ("CISA News", "https://www.cisa.gov/news.xml", "gov", "en"),
    ("EDPB", "https://www.edpb.europa.eu/feed/news_en", "reg", "en"),
    ("Fortinet PSIRT", "https://filestore.fortinet.com/fortiguard/rss/ir.xml", "psirt", "en"),
    ("Cisco PSIRT", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", "psirt", "en"),
    ("Palo Alto Networks PSIRT", "https://security.paloaltonetworks.com/rss.xml", "psirt", "en"),
    ("אנשים ומחשבים", "https://www.pc.co.il/feed/", "he", "he"),
    ("Geektime", "https://www.geektime.co.il/feed/", "he", "he"),
    ("TheMarker", "https://www.themarker.com/srv/tm-technation", "he", "he"),
    ("גלובס", "https://www.globes.co.il/webservice/rss/rssfeeder.asmx/FeederNode?iID=594", "he", "he"),
    ("ynet", "https://www.ynet.co.il/Integration/StoryRss545.xml", "he", "he"),
]
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"

# vendors whose advisories matter most to the companies Migdalor follows
WATCH_VENDORS = ["Fortinet", "Check Point", "Cisco", "Microsoft", "Citrix", "NetScaler", "Palo Alto", "VMware", "Ivanti",
                 "SonicWall", "Veeam", "CrowdStrike", "SentinelOne", "CyberArk", "BeyondTrust", "Zscaler", "Splunk", "F5"]
VENDORS = WATCH_VENDORS + ["Google", "Chrome", "Apple", "Android", "Linux", "Oracle", "SAP", "Atlassian", "Confluence", "Jira",
    "Juniper", "Broadcom", "Okta", "Cloudflare", "AWS", "Amazon", "Azure", "Salesforce", "GitLab", "GitHub", "Progress", "MOVEit",
    "ConnectWise", "ScreenConnect", "Kaseya", "SolarWinds", "WordPress", "Drupal", "Mozilla", "Firefox", "Adobe", "Zoom", "Slack",
    "Synology", "QNAP", "D-Link", "TP-Link", "Netgear", "Ubiquiti", "Siemens", "Schneider Electric", "Rockwell", "Mitel",
    "Trend Micro", "Sophos", "Wiz", "Snowflake", "MongoDB", "Docker", "Kubernetes", "Jenkins", "Apache", "Nginx", "OpenSSL",
    "Rackspace", "Samsung", "Intel", "AMD", "Nvidia", "Dell", "HPE", "Hewlett Packard", "Lenovo", "Zyxel", "WatchGuard",
    "Kiteworks", "Island", "Netskope", "Entra", "Exchange", "SharePoint", "Windows", "Outlook", "Microsoft 365", "Teams", "Okta"]

SECTOR_KW = {
    "automotive": ["automotive", "carmaker", "car maker", "vehicle", "dealership", "auto parts", "toyota", "volkswagen", "tesla", "jaguar land rover", "ev charging", "רכב", "יבואנית"],
    "realestate": ["real estate", "property management", "mortgage", "realty", "title company", "landlord", "נדל\"ן", "נדלן", "משכנתא"],
    "logistics": ["logistics", "shipping", "freight", "maritime", "courier", "trucking", "warehouse", "port of", "airline", "airport", "לוגיסטיקה", "שילוח", "נמל", "משלוחים"],
    "capital": ["hedge fund", "investment firm", "asset manag", "wealth manag", "brokerage", "stock exchange", "insurer", "insurance", "pension", "קרן גידור", "בית השקעות", "בורסה", "ביטוח", "פנסיה"],
    "finance": ["bank", "banking", "fintech", "payment", "credit card", "crypto", "cryptocurrency", "atm", "בנק", "פינטק", "כרטיסי אשראי", "קריפטו"],
    "health": ["hospital", "healthcare", "health care", "medical", "patient", "pharma", "clinic", "בית חולים", "קופת חולים", "רפואי"],
    "tech": ["software", "developer", "github", "npm", "pypi", "open source", "open-source", "saas", "supply chain attack", "ci/cd", "תוכנה", "מפתחים"],
    "incubator": ["startup", "start-up", "venture capital", "accelerator", "incubator", "סטארט-אפ", "סטארטאפ", "הון סיכון", "חממה"],
    "industry": ["manufactur", "industrial", "scada", "plc", "factory", "ics advisory", "תעשייה", "מפעל"],
    "retail": ["retail", "retailer", "e-commerce", "ecommerce", "shopping", "קמעונאות", "רשת חנויות"],
    "energy": ["energy", "utility", "utilities", "power grid", "oil and gas", "pipeline", "electric", "אנרגיה", "חברת החשמל"],
}
HE_SECURITY = ["סייבר", "האקר", "פריצ", "מתקפ", "תקיפ", "דליפ", "הדלפ", "כופר", "פישינג", "דיוג", "נוזק", "וירוס", "חולש", "פגיעות",
               "אבטחת מידע", "הגנת הפרטיות", "פרטיות", "מערך הסייבר", "ransomware", "הונאה", "זליגת מידע", "נפרצ", "השבתה", "בוטנט",
               "סייבר התקפי", "אבטחה", "בינה מלאכותית", "deepfake", "דיפפייק"]
SEV_RULES = [
    ("קריטי", ["zero-day", "0-day", "zero day", "actively exploited", "exploited in the wild", "under active exploitation", "under attack",
               "emergency directive", "emergency patch", "mass exploitation", "cvss 10", "cvss 9", "critical flaw", "critical vulnerability",
               "ransomware attack", "supply chain attack", "יום אפס", "מנוצלת", "מתקפת כופר", "קריטית", "מתקפת שרשרת אספקה"]),
    ("גבוה", ["breach", "hacked", "data leak", "stolen", "ransomware", "cyberattack", "cyber attack", "exploit", "rce",
             "remote code execution", "compromised", "outage", "extortion", "wiper", "פריצה", "מתקפה", "דליפ", "כופר", "נפרצ", "השבתה", "מתקפת סייבר"]),
    ("בינוני", ["vulnerability", "vulnerabilities", "patch", "flaw", "malware", "phishing", "campaign", "botnet", "advisory", "infostealer",
               "backdoor", "חולשה", "פגיעות", "פישינג", "נוזקה", "בוטנט"]),
]
SEC_RULES = [
    ("זמינות ושירותי ענן", ["outage", "down for", "disruption", "service interruption", "degraded", "השבתה", "תקלה", "נפילת"]),
    ("רגולציה", ["regulat", " fined", " fine ", "penalty", "gdpr", "nis2", "dora", "sec charges", "ftc", "lawsuit", "settlement", "legislation",
                 "bill ", "directive", "court", "indict", "sentenced", "charged", "arrested", "extradit", "sanction", "רגולציה", "חוק", "הצעת חוק",
                 "תיקון 13", "הרשות להגנת הפרטיות", "קנס", "רשות ניירות ערך", "בנק ישראל", "הנחיה", "כתב אישום", "נעצר", "בית המשפט"]),
    ("פרטיות ובינה מלאכותית", ["privacy", "personal data", " ai ", "ai-", "artificial intelligence", "llm", "chatgpt", "openai", "anthropic",
                                "deepfake", "biometric", "facial recognition", "פרטיות", "בינה מלאכותית", "מידע אישי", "ביומטרי"]),
    ("אירועים בארגונים", ["breach", "hacked", "ransomware attack", "data leak", "cyberattack", "cyber attack", "stolen", "compromised", "extortion",
                          "confirms", "discloses", "פריצה", "מתקפה", "דליפ", "נפרצ", "מתקפת סייבר", "מתקפת כופר"]),
    ("איומים", ["apt", "threat actor", "campaign", "malware", "botnet", "phishing", "infostealer", "backdoor", "espionage", "hacktivist",
                "nation-state", "state-sponsored", "נוזק", "פישינג", "קבוצת תקיפה", "ריגול", "האקרים"]),
]
VULN_WORDS = ["vulnerability", "vulnerabilities", "patch", "flaw", "cve-", "zero-day", "0-day", "advisory", "security update", "חולשה", "פגיעות", "עדכון אבטחה"]
STOP = set("the and for with from that this into over after about amid says said will have has are was were been their its new how why what when "
           "more than just your you our not but can could may might also hackers hacker attack attacks security cyber data users "
           "flaw flaws vulnerability vulnerabilities attackers exploited exploit critical warns gives allows patch patched update updates "
           "reveals report reports via using used".split())
SEV_RANK = {"קריטי": 4, "גבוה": 3, "בינוני": 2, "מידע": 1}

# vulnerability types of the CISA catalog in Hebrew, most specific first
VULN_TYPES = [
    (r"use[- ]after[- ]free", "שימוש בזיכרון ששוחרר (Use-After-Free)"),
    (r"out[- ]of[- ]bounds write", "כתיבה מחוץ לגבולות הזיכרון"),
    (r"out[- ]of[- ]bounds read", "קריאה מחוץ לגבולות הזיכרון"),
    (r"buffer overflow|buffer overread", "גלישת חוצץ"),
    (r"type confusion", "בלבול טיפוסים (Type Confusion)"),
    (r"sql injection", "הזרקת SQL"),
    (r"command injection", "הזרקת פקודות"),
    (r"code injection|template injection|expression language injection", "הזרקת קוד"),
    (r"deserialization", "דה-סריאליזציה לא בטוחה"),
    (r"path traversal|directory traversal", "מעבר נתיבים (Path Traversal)"),
    (r"server[- ]side request forgery|\bssrf\b", "זיוף בקשות מצד השרת (SSRF)"),
    (r"cross[- ]site scripting|\bxss\b", "הזרקת סקריפט (XSS)"),
    (r"cross[- ]site request forgery|\bcsrf\b", "זיוף בקשות (CSRF)"),
    (r"authentication bypass|improper authentication|missing authentication", "עקיפת אימות"),
    (r"authorization|access control", "בקרת גישה לקויה"),
    (r"privilege escalation|privilege management|elevation of privilege|privileges", "הסלמת הרשאות"),
    (r"hard[- ]?coded", "פרטי גישה מקודדים בתוכנה"),
    (r"unrestricted upload|file upload", "העלאת קבצים ללא הגבלה"),
    (r"code execution", "הרצת קוד מרחוק"),
    (r"information disclosure|exposure of sensitive|sensitive information", "חשיפת מידע רגיש"),
    (r"memory corruption", "השחתת זיכרון"),
    (r"race condition", "מרוץ תהליכים (Race Condition)"),
    (r"input validation", "אימות קלט לקוי"),
    (r"bypass", "עקיפת מנגנון אבטחה"),
    (r"denial[- ]of[- ]service", "מניעת שירות"),
]


def kev_body(k):
    """The catalog entry in Hebrew; vendor, product and CVE names stay as they are."""
    vendor, product, cve = k.get("vendorProject", ""), k.get("product", ""), k.get("cveID", "")
    text = (k.get("vulnerabilityName", "") + " " + k.get("shortDescription", "")).lower()
    kind = next((he for rx, he in VULN_TYPES if re.search(rx, text)), "")
    body = "רשות הסייבר האמריקאית CISA הוסיפה את " + cve + " לקטלוג הפגיעויות המנוצלות בפועל. "
    body += ("מדובר בפגיעות מסוג " + kind + " ב-" + vendor + " " + product + "." if kind else "הפגיעות היא ב-" + vendor + " " + product + ".")
    if (k.get("knownRansomwareCampaignUse") or "") == "Known":
        body += " ידוע על שימוש בה בקמפייני כופרה."
    if k.get("dueDate"):
        body += " מועד הטיפול לפי CISA: " + ".".join(reversed(k["dueDate"].split("-"))) + "."
    return body + " יש להתקין את העדכון של היצרן או ליישם את ההנחיות שלו."


HEB_CHARS = re.compile(r"[\u0590-\u05FF]")
LAT_CHARS = re.compile(r"[A-Za-z]")


def is_hebrew(x):
    """A story the app can show as is: written by Claude, or mostly Hebrew (names of companies and products may stay in English)."""
    if x.get("ai") or x.get("kind") == "claude":
        return True
    t = (x.get("title") or "") + " " + (x.get("body") or "")
    return len(HEB_CHARS.findall(t)) >= len(LAT_CHARS.findall(t))
# roundups, podcasts, events and promotions are not news items
SKIP_TITLE = re.compile(r"^(week in review|weekly|this week in|podcast|webinar|sponsored|isc stormcast|stormcast|holiday hack|"
                        r"\[webinar\]|\[podcast\]|new product|product showcase|industry moves|funding)|"
                        r"(challenge 20\d\d|is now open|released, \(|deal of the day|black friday deal)", re.I)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def log(*a):
    print(*a, file=sys.stderr)


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, application/json, */*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def local(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def child_text(el, *names):
    for c in el:
        if local(c.tag) in names and (c.text or "").strip():
            return c.text.strip()
    return ""


def clean(text, limit=300):
    t = re.sub(r"<[^>]+>", " ", text or "")
    t = html.unescape(html.unescape(t))
    t = re.sub(r"\s+", " ", t).strip()
    t = re.sub(r"(The post .* appeared first on .*)$", "", t).strip()
    t = re.sub(r"\s*(Read more|Continue reading|המשך קריאה)\s*\.*$", "", t, flags=re.I).strip()
    if len(t) > limit:
        cut = t[:limit].rsplit(" ", 1)[0]
        t = cut.rstrip(",;:-") + "…"
    return t


def parse_date(s):
    if not s:
        return None
    s = s.strip()
    try:
        d = parsedate_to_datetime(s)
    except Exception:
        d = None
    if d is None:
        for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
            try:
                d = datetime.strptime(s.replace("Z", "+0000") if fmt != "%Y-%m-%dT%H:%M:%SZ" else s, fmt)
                break
            except Exception:
                continue
    if d is None:
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except Exception:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc)


def parse_feed(raw):
    root = ET.fromstring(raw)
    out = []
    for el in root.iter():
        name = local(el.tag)
        if name == "item":
            link = child_text(el, "link")
            if not link:
                for c in el:
                    if local(c.tag) == "guid" and (c.text or "").startswith("http"):
                        link = c.text.strip()
            desc = child_text(el, "description") or child_text(el, "encoded", "summary")
            out.append({"title": child_text(el, "title"), "link": link, "desc": desc,
                        "date": parse_date(child_text(el, "pubDate", "date", "published", "updated"))})
        elif name == "entry":
            link = ""
            for c in el:
                if local(c.tag) == "link" and c.get("href") and c.get("rel", "alternate") == "alternate":
                    link = c.get("href")
                    break
            out.append({"title": child_text(el, "title"), "link": link, "desc": child_text(el, "summary", "content"),
                        "date": parse_date(child_text(el, "published", "updated"))})
    return out


def has_any(text, words):
    return any(w in text for w in words)


def word_hit(text, word):
    w = word.lower()
    if re.search(r"[֐-׿]", w) or " " in w or len(w) > 4:
        return w in text
    return re.search(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])", text) is not None


def classify(it, kind, lang):
    t = (" " + it["title"] + " " + it["body"] + " ").lower()
    title = (" " + it["title"] + " ").lower()
    cves = sorted(set(c.upper() for c in CVE_RE.findall(it["title"] + " " + it["body"])))
    vendors = []
    for v in VENDORS:
        if word_hit(title, v) or word_hit(t, v):
            if v not in vendors:
                vendors.append(v)
    sectors = [s for s, kws in SECTOR_KW.items() if any(word_hit(t, k) for k in kws)]
    israel = lang == "he" or bool(re.search(r"\bisrael(i)?\b", t)) or "ישראל" in t
    sev = "מידע"
    for name, words in SEV_RULES:
        if has_any(t, words):
            sev = name
            break
    if kind == "psirt":
        sev = "קריטי" if "critical" in t else "גבוה" if " high" in t else "בינוני"
    section = None
    if kind in ("psirt",) or cves or (kind == "gov" and "icsa-" in t) or has_any(title, VULN_WORDS):
        section = "פגיעויות"
    if not section:
        for name, words in SEC_RULES:
            if has_any(t, words):
                section = name
                break
    if section == "רגולציה":
        section = "רגולציה בישראל" if israel and lang == "he" else "רגולציה בעולם"
    if kind == "reg" and section not in ("רגולציה בעולם", "פרטיות ובינה מלאכותית"):
        section = "רגולציה בעולם"
    if not section:
        section = "ישראל" if lang == "he" else "איומים"
    if section in ("רגולציה בעולם", "רגולציה בישראל") and sev in ("בינוני",):
        sev = "מידע"
    it.update({"cves": cves, "vendors": vendors[:6], "sectors": sectors[:4], "israel": israel, "severity": sev, "section": section})
    return it


def item_id(url, title):
    return "n" + hashlib.sha1((url or title).encode("utf-8")).hexdigest()[:10]


def collect_feeds(now):
    items, status = [], []
    fresh_cut = now - timedelta(hours=FRESH_HOURS)
    for name, url, kind, lang in SOURCES:
        try:
            entries = parse_feed(fetch(url))
            kept = 0
            for e in entries[:120]:
                if not e["title"] or not e["link"]:
                    continue
                d = e["date"] or now
                if d < fresh_cut or d > now + timedelta(hours=2):
                    continue
                title = clean(e["title"], 240)
                if SKIP_TITLE.search(title):
                    continue
                body = clean(e["desc"], 320)
                if body.lower().startswith(title.lower()[:60]):
                    body = body[len(title):].strip(" -:|") or body
                if kind == "he" and not has_any((title + " " + body).lower(), HE_SECURITY):
                    continue
                it = {"id": item_id(e["link"], title), "title": title, "body": body, "source_name": name, "source_url": e["link"],
                      "published_at": d.isoformat().replace("+00:00", "Z"), "lang": lang, "kind": kind}
                items.append(classify(it, kind, lang))
                kept += 1
                if kept >= PER_FEED:
                    break
            status.append({"name": name, "url": url, "ok": True, "items": kept})
            log("ok", name, kept)
        except Exception as ex:  # one source failing never stops the edition
            status.append({"name": name, "url": url, "ok": False, "error": str(ex)[:120]})
            log("FAIL", name, ex)
    return items, status


def collect_kev(now):
    try:
        kev = json.loads(fetch(KEV_URL, 60))
    except Exception as ex:
        log("FAIL KEV", ex)
        return [], [], {"name": "CISA KEV", "ok": False, "error": str(ex)[:120]}
    items, deadlines = [], []
    cut = (now - timedelta(days=3)).date().isoformat()
    dl_cut = (now - timedelta(days=21)).date().isoformat()
    today = now.astimezone(TZ).date().isoformat()
    for k in kev.get("vulnerabilities", []):
        added = k.get("dateAdded") or ""
        vendor, product, cve = k.get("vendorProject", ""), k.get("product", ""), k.get("cveID", "")
        if added >= dl_cut and (k.get("dueDate") or "") >= today:
            deadlines.append({"date": k.get("dueDate"), "title": "מועד CISA לטיפול ב-" + cve + " (" + vendor + " " + product + ")",
                              "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + cve})
        if added < cut:
            continue
        d = datetime.fromisoformat(added + "T12:00:00+00:00")
        body = kev_body(k)
        it = {"id": item_id("kev-" + cve, cve), "title": "פגיעות מנוצלת חדשה בקטלוג של CISA: " + vendor + " " + product + " (" + cve + ")",
              "body": body, "source_name": "CISA KEV",
              "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + cve,
              "published_at": d.isoformat().replace("+00:00", "Z"), "lang": "he", "kind": "kev",
              "cves": [cve], "vendors": [vendor], "sectors": [], "israel": False, "severity": "קריטי", "section": "פגיעויות",
              "kev": {"vendor": vendor, "product": product, "due": k.get("dueDate"), "name": k.get("vulnerabilityName", "")}}
        items.append(it)
    deadlines.sort(key=lambda x: x["date"])
    return items, deadlines[:12], {"name": "CISA KEV", "ok": True, "items": len(items)}


def tokens(title):
    return set(w for w in re.findall(r"[a-z0-9֐-׿][a-z0-9֐-׿\-\.]{3,}", title.lower()) if w not in STOP)


def merge_duplicates(items):
    """Stories that several outlets cover become one item that lists every source."""
    items = sorted(items, key=lambda x: (-SEV_RANK.get(x["severity"], 0), x["published_at"]))
    groups = []
    for it in items:
        tk = tokens(it.get("orig_title") or it["title"])  # stories already written in Hebrew match by their original title
        placed = False
        for g in groups:
            lead = g[0]
            if lead["source_name"] == it["source_name"]:
                continue
            shared_cve = set(lead["cves"]) & set(it["cves"])
            lt = tokens(lead.get("orig_title") or lead["title"])
            jac = len(lt & tk) / max(1, len(lt | tk))
            shared_vendor = set(lead["vendors"]) & set(it["vendors"])
            strong = [w for w in (lt & tk) if len(w) >= 5]
            if "kev" in (lead.get("kind"), it.get("kind")):
                same = bool(shared_cve)  # catalog entries share a template title; only the CVE says they are one story
            else:
                same = shared_cve or jac >= 0.34 or (shared_vendor and jac >= 0.22) or (len(strong) >= 2 and jac >= 0.15)
            if same:
                g.append(it)
                placed = True
                break
        if not placed:
            groups.append([it])
    out = []
    for g in groups:
        lead = dict(g[0])
        others = list(lead.get("also") or [])
        for o in g[1:]:
            others += [x for x in (o.get("also") or []) if x["name"] not in [y["name"] for y in others] and x["name"] != lead["source_name"]]
            if o["source_name"] not in [x["name"] for x in others] and o["source_name"] != lead["source_name"]:
                others.append({"name": o["source_name"], "url": o["source_url"]})
            for f in ("cves", "vendors", "sectors"):
                if lead.get("kind") == "kev" and f != "sectors":
                    continue  # a catalog entry keeps exactly its own CVE and vendor
                lead[f] = sorted(set(lead[f]) | set(o[f]))[:6]
            lead["israel"] = lead["israel"] or o["israel"]
            if SEV_RANK.get(o["severity"], 0) > SEV_RANK.get(lead["severity"], 0):
                lead["severity"] = o["severity"]
        lead["also"] = others
        out.append(lead)
    return out


def score(it):
    s = SEV_RANK.get(it["severity"], 0) * 10 + len(it.get("also", [])) * 9
    if any(v in WATCH_VENDORS or v.startswith("Palo Alto") for v in it["vendors"]):
        s += 6
    if it.get("kind") == "kev":
        s += 4
    if it["israel"]:
        s += 3
    return s


def build_edition(date, items, deadlines, now, n_sources):
    items = merge_duplicates(items)
    for it in items:
        it["_score"] = score(it)
    items.sort(key=lambda x: -x["_score"])
    # top: several outlets, or critical, or high severity on a vendor the clients use; never filler
    tops = [it for it in items if it["_score"] >= 34 or len(it.get("also", [])) >= 1][:10]
    if len(tops) < 4:
        tops += [it for it in items if it not in tops and SEV_RANK.get(it["severity"], 0) >= 3][:4 - len(tops)]
    top_ids = set(it["id"] for it in tops)
    tasks = []
    for it in items:
        k = it.get("kev")
        if k and any(w.lower() in (k["vendor"] + " " + k["product"]).lower() for w in WATCH_VENDORS):
            tasks.append("לבדוק אם " + k["vendor"] + " " + k["product"] + " בשימוש אצל הלקוחות ולעדכן בעקבות " + it["cves"][0] +
                         (" (מועד CISA " + k["due"] + ")" if k.get("due") else ""))
        elif it.get("kind") == "psirt" and it["severity"] == "קריטי":
            tasks.append("לבדוק את הודעת " + it["source_name"].replace(" PSIRT", "") + ": " + it["title"][:120])
    clean_items = []
    for n, it in enumerate(items, 1):
        pub = it["published_at"][:10]
        row = {"id": it["id"], "title": it["title"], "body": it["body"], "source_name": it["source_name"], "source_url": it["source_url"],
               "published": pub, "section": it["section"], "severity": it["severity"], "sectors": it["sectors"], "vendors": it["vendors"],
               "cves": it["cves"], "israel": it["israel"], "top": it["id"] in top_ids, "lang": it["lang"], "also": it.get("also", []),
               "kind": it.get("kind", "news"), "published_at": it.get("published_at")}
        for k in ("ai", "orig_title", "orig_body"):
            if k in it:
                row[k] = it[k]
        clean_items.append(row)
    head = clean_items[0] if clean_items else None
    summary = [x["title"] for x in clean_items if x["top"]][:6]
    return {"date": date, "auto": True, "generated_at": now.isoformat().replace("+00:00", "Z"),
            "window": "איסוף אוטומטי מ-" + str(n_sources) + " מקורות",
            "headline": {"title": head["title"], "body": head["body"], "source_name": head["source_name"], "source_url": head["source_url"]} if head else {},
            "summary": summary, "items": clean_items, "tasks": tasks[:8], "deadlines": deadlines, "reviewed_at": None}


def load_previous(site):
    """Earlier editions from the live site, so the archive survives feeds that only keep recent items."""
    prev = {}
    if not site:
        return prev
    try:
        idx = json.loads(fetch(site.rstrip("/") + "/news/index.json"))
    except Exception as ex:
        log("no previous index", ex)
        return prev
    for d in idx.get("dates", [])[:KEEP_DAYS]:
        try:
            prev[d] = json.loads(fetch(site.rstrip("/") + "/news/" + d + ".json"))
        except Exception as ex:
            log("previous", d, ex)
    return prev


AI_DAYS = 3  # Claude writes the last three days; older editions keep what they have
SECTION_SET = {"אירועים בארגונים", "פגיעויות", "איומים", "זמינות ושירותי ענן", "ישראל", "רגולציה בישראל", "רגולציה בעולם", "פרטיות ובינה מלאכותית"}


def load_routine_editions(ai_dir):
    """Editions written by the morning Claude routine in Anthropic's cloud (ai-news/YYYY-MM-DD.json), newest per day."""
    eds = {}
    if not ai_dir or not os.path.isdir(ai_dir):
        return eds
    for root, _dirs, files in os.walk(ai_dir):
        if os.path.basename(root) != "ai-news":
            continue
        for f in files:
            if not re.match(r"^\d{4}-\d{2}-\d{2}\.json$", f):
                continue
            try:
                with open(os.path.join(root, f), encoding="utf-8") as fh:
                    ed = json.load(fh)
            except Exception as ex:
                log("bad routine edition", f, ex)
                continue
            if not isinstance(ed, dict) or not isinstance(ed.get("items"), list) or not ed["items"]:
                continue
            d = ed.get("date") or f[:10]
            if d not in eds or str(ed.get("generated_at", "")) > str(eds[d].get("generated_at", "")):
                eds[d] = ed
    return eds


def merge_routine(rule_ed, rt, d):
    """Claude's edition is the day's newspaper; stories the hourly job found after Claude finished are added below it."""
    items = []
    seen_urls, seen_cves = set(), set()
    for n, x in enumerate(rt.get("items", []), 1):
        if not isinstance(x, dict) or not x.get("title"):
            continue
        sec = x.get("section") if x.get("section") in SECTION_SET else "איומים"
        sev = x.get("severity") if x.get("severity") in SEV_RANK else "מידע"
        url = x.get("source_url") or ""
        items.append({"id": "c" + d.replace("-", "") + "-" + str(x.get("id") or n), "title": x["title"], "body": x.get("body", ""),
                      "source_name": x.get("source_name", ""), "source_url": url, "published": x.get("published") or d,
                      "section": sec, "severity": sev, "sectors": [s for s in (x.get("sectors") or []) if s in SECTOR_KW],
                      "vendors": x.get("vendors") or [], "cves": x.get("cves") or [], "israel": bool(x.get("israel")),
                      "top": bool(x.get("top")), "lang": "he", "also": [], "kind": "claude", "ai": True})
        seen_urls.add(url)
        seen_cves.update(x.get("cves") or [])
    written_at = str(rt.get("generated_at") or "")
    for x in (rule_ed or {}).get("items", []):
        if x.get("source_url") in seen_urls or (x.get("cves") and set(x["cves"]) & seen_cves) or not is_hebrew(x):
            continue  # the newspaper is in Hebrew: stories in other languages wait for Claude's next edition
        if x.get("kind") != "kev" and SEV_RANK.get(x.get("severity"), 0) < 2:
            continue  # Claude already chose the day's stories; only significant later ones join
        late = str(x.get("published_at") or (x.get("published") or "") + "T23:59:59Z") > written_at
        if x.get("kind") == "kev" or late:  # new exploited vulnerabilities and later news of the day
            y = dict(x)
            y["top"] = False
            items.append(y)
    h = rt.get("headline") or {}
    return {"date": d, "auto": True, "generated_at": (rule_ed or {}).get("generated_at") or written_at, "ai_at": written_at, "ai_source": "routine",
            "window": (rt.get("window") or "24 שעות אחרונות") + " · נכתב על ידי Claude",
            "headline": {"title": h.get("title", ""), "body": h.get("body", ""), "source_name": h.get("source_name", ""), "source_url": h.get("source_url", "")},
            "summary": rt.get("summary") or [], "items": items, "tasks": rt.get("tasks") or [],
            "deadlines": rt.get("deadlines") or (rule_ed or {}).get("deadlines", []), "reviewed_at": None}


def routine_status(eds, now):
    """What the app shows when the newspaper comes from the Claude routine."""
    if not eds:
        return None
    latest = max(eds)
    ed = eds[latest]
    local = now.astimezone(TZ)
    today = local.date().isoformat()
    workday = local.weekday() in (6, 0, 1, 2, 3)  # Sunday to Thursday
    late = workday and local.hour >= 9 and latest != today
    return {"enabled": True, "ok": not late, "mode": "routine", "model": "Claude", "run_at": ed.get("generated_at"), "last_date": latest,
            "written": len(ed.get("items", [])), "refused": 0, "editions": len(eds), "reason": "late" if late else None, "tokens": {"in": 0, "out": 0}}


def ai_setup(now_iso):
    """Claude writes in Hebrew only when the job has an API key; otherwise the rule-based edition stands."""
    st = {"enabled": False, "ok": False, "model": None, "run_at": now_iso, "written": 0, "refused": 0,
          "tokens_in": 0, "tokens_out": 0, "errors": [], "editions": 0}
    if not os.environ.get("ANTHROPIC_API_KEY"):
        st["reason"] = "no_key"
        return st, None
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import ai_writer
        client = ai_writer.make_client()
    except Exception as ex:
        st.update({"enabled": True, "reason": "setup_failed"})
        st["errors"].append(type(ex).__name__ + ": " + str(ex)[:160])
        return st, None
    st.update({"enabled": True, "ok": True, "model": ai_writer.MODEL})
    return st, client


def carry_ai(ed, prev_ed):
    """Keep the Hebrew text and the day's picks from the previous run for stories that did not change."""
    if not prev_ed:
        return
    old = {x["id"]: x for x in prev_ed.get("items", [])}
    for x in ed.get("items", []):
        p = old.get(x["id"])
        if p and p.get("ai") and not x.get("ai"):
            for k in ("title", "body", "orig_title", "orig_body", "section", "severity", "sectors", "israel", "ai", "lang"):
                if k in p:
                    x[k] = p[k]
    if prev_ed.get("ai_at"):
        tops = set(x["id"] for x in prev_ed.get("items", []) if x.get("top"))
        for x in ed.get("items", []):
            if x["id"] in old:
                x["top"] = x["id"] in tops
        for k in ("headline", "summary", "tasks", "ai_ids", "ai_at", "window"):
            if k in prev_ed:
                ed[k] = prev_ed[k]
        hid = (prev_ed.get("headline") or {}).get("source_url")
        ed["items"].sort(key=lambda x: (x.get("source_url") != hid, not x.get("top")))


def ai_edition(client, ed, prev_ed, st, now_iso, n_sources):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import ai_writer
    carry_ai(ed, prev_ed)
    before = sum(1 for x in ed.get("items", []) if x.get("ai"))
    try:
        ai_writer.write_items(client, ed.get("items", []), st)
    except Exception as ex:
        st["ok"] = False
        st["auth_failed"] = type(ex).__name__ in ("AuthenticationError", "PermissionDeniedError")
        st["reason"] = "bad_key" if st["auth_failed"] else "error"
        return
    changed = sum(1 for x in ed.get("items", []) if x.get("ai")) != before
    ids = [x["id"] for x in ed.get("items", [])]
    new_ids = [i for i in ids if i not in set(ed.get("ai_ids") or [])]
    hours = 99.0
    if ed.get("ai_at"):
        try:
            hours = (datetime.fromisoformat(now_iso.replace("Z", "+00:00")) - datetime.fromisoformat(ed["ai_at"].replace("Z", "+00:00"))).total_seconds() / 3600
        except Exception:
            pass
    # the day's picks are rewritten when enough new stories arrived, at most every few hours otherwise
    if not ed.get("ai_at") or len(new_ids) >= 3 or (new_ids and hours >= 4):
        if ai_writer.write_edition(client, ed, st):
            st["editions"] += 1
            changed = True
    if ed.get("ai_at"):
        ed["window"] = "נכתב בעברית על ידי Claude מ-" + str(n_sources) + " מקורות"
    if changed:
        ed["generated_at"] = now_iso


def ai_public(st):
    """What the app shows as the AI status."""
    out = {"enabled": st["enabled"], "ok": st["ok"] and not st.get("auth_failed"), "model": st["model"], "run_at": st["run_at"],
           "written": st["written"], "refused": st["refused"], "editions": st["editions"], "reason": st.get("reason"),
           "tokens": {"in": st["tokens_in"], "out": st["tokens_out"]}}
    if st["errors"]:
        out["errors"] = st["errors"][:3]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--site", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--ai-dir", default="")
    a = ap.parse_args()
    now = datetime.now(timezone.utc)
    items, status = collect_feeds(now)
    kev_items, deadlines, kev_status = collect_kev(now)
    status.append(kev_status)
    items += kev_items
    prev = load_previous(a.site)
    by_day, known = {}, {}
    for d, ed in prev.items():  # items of earlier runs keep their merged sources and join the new ones
        for x in ed.get("items", []):
            r = dict(x)
            r.setdefault("published_at", (x.get("published") or d) + "T12:00:00Z")
            r.setdefault("kind", "kev" if x.get("source_name") == "CISA KEV" else "news")
            by_day.setdefault(d, {})[x["id"]] = r
            known.setdefault(d, set()).update([x.get("source_url")] + [o.get("url") for o in x.get("also", [])])
    for it in items:
        day = datetime.fromisoformat(it["published_at"].replace("Z", "+00:00")).astimezone(TZ).date().isoformat()
        cur = by_day.setdefault(day, {})
        if it.get("kind") == "kev" and it["id"] in cur:
            cur[it["id"]].update({"title": it["title"], "body": it["body"], "lang": "he", "kev": it["kev"]})
        elif it["id"] not in cur and it["source_url"] not in known.get(day, set()):
            cur[it["id"]] = it
    today = now.astimezone(TZ).date()
    routine = load_routine_editions(a.ai_dir)
    log("routine editions", sorted(routine))
    for d in routine:
        by_day.setdefault(d, {})
    days = sorted([d for d in by_day if d >= (today - timedelta(days=KEEP_DAYS - 1)).isoformat()], reverse=True)
    n_ok = sum(1 for s in status if s.get("ok"))
    os.makedirs(os.path.join(a.out, "news"), exist_ok=True)
    now_iso = now.isoformat().replace("+00:00", "Z")
    ai_status, ai_client = ai_setup(now_iso)
    ai_days = set((today - timedelta(days=i)).isoformat() for i in range(AI_DAYS))
    written = []
    for d in days:
        raw = []
        for it in by_day[d].values():
            r = dict(it)
            r.setdefault("lang", "en")
            r.setdefault("also", [])
            raw.append(r)
        if routine and d not in routine:
            raw = [r for r in raw if is_hebrew(r)]  # with Claude writing the newspaper, only Hebrew stories are shown
            if not raw:
                continue
        ed = build_edition(d, raw, deadlines if d == today.isoformat() else prev.get(d, {}).get("deadlines", []), now, n_ok)
        if d in routine:
            ed = merge_routine(ed, routine[d], d)  # Claude's edition from the cloud routine is the day's newspaper
        elif not routine and d != today.isoformat() and d in prev and len(prev[d].get("items", [])) >= len(ed["items"]):
            ed = prev[d]  # a closed day keeps its edition unless new items arrived for it
        if d in routine:
            pass
        elif ai_client and d in ai_days:
            ai_edition(ai_client, ed, prev.get(d), ai_status, now_iso, n_ok)
            if ai_status.get("auth_failed"):
                ai_client = None
        else:
            carry_ai(ed, prev.get(d))
        p = prev.get(d)
        if p and p.get("generated_at") and all(json.dumps(p.get(k), sort_keys=True) == json.dumps(ed.get(k), sort_keys=True) for k in ("items", "headline", "summary", "tasks", "window")):
            ed["generated_at"] = p["generated_at"]  # unchanged edition keeps its stamp, so phones do not download it again
        with open(os.path.join(a.out, "news", d + ".json"), "w", encoding="utf-8") as fh:
            json.dump(ed, fh, ensure_ascii=False, separators=(",", ":"))
        written.append({"date": d, "generated_at": ed.get("generated_at"), "items": len(ed.get("items", [])),
                        "ai_items": sum(1 for x in ed.get("items", []) if x.get("ai"))})
    index = {"updated_at": now_iso, "dates": [w["date"] for w in written], "editions": written,
             "sources": status, "ai": routine_status(routine, now) or ai_public(ai_status)}
    with open(os.path.join(a.out, "news", "index.json"), "w", encoding="utf-8") as fh:
        json.dump(index, fh, ensure_ascii=False, separators=(",", ":"))
    log("editions", len(written), "today items", written[0]["items"] if written else 0, "sources ok", n_ok, "/", len(status))


if __name__ == "__main__":
    main()
