"""Hebrew newspaper writing with Claude, used by build_news.py when ANTHROPIC_API_KEY is set.

Only new stories are sent, in batches. Each story comes back with a Hebrew title and a two or three
sentence summary written from the supplied text only, plus a checked section, severity and industries.
A short second call picks the day's headline, top stories, executive summary and tasks.
If anything fails, the edition keeps its rule-based version and the status says why.
"""
import json
import os
import time

MODEL = "claude-opus-5-5"
BATCH = 15
MAX_ITEMS_PER_RUN = int(os.environ.get("AI_MAX_ITEMS", "90"))
SECTIONS = ["אירועים בארגונים", "פגיעויות", "איומים", "זמינות ושירותי ענן", "ישראל", "רגולציה בישראל", "רגולציה בעולם", "פרטיות ובינה מלאכותית"]
SEVERITIES = ["קריטי", "גבוה", "בינוני", "מידע"]
SECTORS = {
    "capital": "שוק ההון וקרנות השקעה", "finance": "פיננסים, בנקאות ופינטק", "realestate": "נדל\"ן והשקעות נדל\"ן",
    "logistics": "לוגיסטיקה ושינוע", "automotive": "רכב ותחבורה", "health": "בריאות וציוד רפואי", "tech": "פיתוח תוכנה וטכנולוגיה",
    "incubator": "חממות טכנולוגיות והון סיכון", "industry": "תעשייה וייצור", "retail": "קמעונאות ומסחר", "energy": "אנרגיה ותשתיות",
}

STYLE = (
    "You write items for \"מגדלור\", a daily cyber, regulation and privacy newspaper in HEBREW for an Israeli CISO and GRC consultant "
    "whose clients include automotive, real estate, logistics, hedge funds, software and incubators.\n"
    "Rules for every text you write:\n"
    "- Hebrew. Keep company, product, malware, group and source names, CVE IDs and version numbers in their original form.\n"
    "- Use ONLY facts present in the supplied title and excerpt. Never add numbers, dates, victims or claims that are not there. "
    "If the excerpt is thin, write less rather than guess.\n"
    "- No em dashes, en dashes, semicolons or smart quotes. No URLs, no markup, no emoji.\n"
    "- Plain professional tone, short sentences, active voice.\n"
)
ITEM_TASK = (
    "For each story write:\n"
    "title: a Hebrew headline of up to 14 words that says what happened.\n"
    "body: two or three Hebrew sentences. First what happened, then why it matters to organizations or what to check, "
    "only when that follows from the supplied text.\n"
    "section: one of the allowed sections. פגיעויות for vulnerabilities and patches, אירועים בארגונים for attacks or breaches at named "
    "organizations, איומים for campaigns, malware and threat actors, זמינות ושירותי ענן for outages, רגולציה בישראל or רגולציה בעולם for "
    "laws, regulators, fines, court cases and arrests, פרטיות ובינה מלאכותית for privacy and AI, ישראל for other Israeli cyber news.\n"
    "severity: קריטי for active exploitation, zero-days, major breaches or ransomware at large organizations; גבוה for confirmed attacks, "
    "breaches and serious vulnerabilities; בינוני for other vulnerabilities, malware and campaigns; מידע for regulation, research and general news.\n"
    "sectors: industry ids the story directly concerns, or an empty list.\n"
    "israel: true only if the story concerns Israel or Israeli organizations.\n"
    "Return every story you received, with its id unchanged."
)
EDITION_TASK = (
    "Below are today's stories, already in Hebrew. Choose:\n"
    "headline_id: the single most important story of the day for an Israeli CISO.\n"
    "top_ids: 6 to 10 most important stories, favoring stories several outlets cover, active exploitation, major breaches, "
    "and advisories from Fortinet, Check Point, Cisco, Microsoft, Citrix, Palo Alto, VMware or Ivanti.\n"
    "summary: 4 to 6 Hebrew bullets, one sentence each, covering the top stories.\n"
    "tasks: 3 to 6 short Hebrew action items for the security team, each grounded in a specific story.\n"
    "Use only ids that appear in the list."
)


def item_schema():
    return {"type": "object", "additionalProperties": False, "required": ["items"], "properties": {"items": {"type": "array", "items": {
        "type": "object", "additionalProperties": False, "required": ["id", "title", "body", "section", "severity", "sectors", "israel"],
        "properties": {"id": {"type": "string"}, "title": {"type": "string"}, "body": {"type": "string"},
                       "section": {"type": "string", "enum": SECTIONS}, "severity": {"type": "string", "enum": SEVERITIES},
                       "sectors": {"type": "array", "items": {"type": "string", "enum": list(SECTORS)}}, "israel": {"type": "boolean"}}}}}}


def edition_schema():
    return {"type": "object", "additionalProperties": False, "required": ["headline_id", "top_ids", "summary", "tasks"], "properties": {
        "headline_id": {"type": "string"}, "top_ids": {"type": "array", "items": {"type": "string"}},
        "summary": {"type": "array", "items": {"type": "string"}}, "tasks": {"type": "array", "items": {"type": "string"}}}}


class Refused(Exception):
    pass


def make_client():
    import anthropic
    return anthropic.Anthropic(max_retries=3, timeout=180)


def call(client, user, schema, max_tokens=16000):
    kw = dict(model=MODEL, max_tokens=max_tokens, system=STYLE, messages=[{"role": "user", "content": user}],
              output_config={"effort": "low", "format": {"type": "json_schema", "schema": schema}})
    try:
        # on a safety decline the API re-runs the request on a fallback model in the same call
        r = client.beta.messages.create(betas=["server-side-fallback-2026-07-01"], fallbacks="default", **kw)
    except Exception as e:
        if type(e).__name__ != "BadRequestError":
            raise
        r = client.messages.create(**kw)
    if r.stop_reason == "refusal":
        raise Refused(getattr(getattr(r, "stop_details", None), "category", None) or "refusal")
    if r.stop_reason == "max_tokens":
        raise ValueError("response cut at max_tokens")
    text = next(b.text for b in r.content if b.type == "text")
    u = r.usage
    return json.loads(text), {"in": getattr(u, "input_tokens", 0) or 0, "out": getattr(u, "output_tokens", 0) or 0}


def clean_text(s):
    s = (s or "").replace("—", ",").replace("–", "-").replace(";", ",")
    for a, b in (("“", "\""), ("”", "\""), ("‘", "'"), ("’", "'")):
        s = s.replace(a, b)
    return " ".join(s.split())


def write_items(client, items, status):
    """Hebrew title and body for stories not yet written; updates the dicts in place."""
    todo = [it for it in items if not it.get("ai")][:MAX_ITEMS_PER_RUN]
    for i in range(0, len(todo), BATCH):
        chunk = todo[i:i + BATCH]
        payload = [{"id": it["id"], "source": it["source_name"], "title": it.get("orig_title") or it["title"],
                    "excerpt": it.get("orig_body") or it["body"], "rule_section": it["section"], "rule_severity": it["severity"]} for it in chunk]
        user = ITEM_TASK + "\nAllowed sectors: " + json.dumps(SECTORS, ensure_ascii=False) + "\n\nStories:\n" + json.dumps(payload, ensure_ascii=False)
        try:
            data, usage = call(client, user, item_schema())
        except Refused as e:
            status["refused"] += len(chunk)
            status["errors"].append("refused: " + str(e))
            continue
        except Exception as e:
            status["errors"].append(type(e).__name__ + ": " + str(e)[:160])
            if type(e).__name__ in ("AuthenticationError", "PermissionDeniedError"):
                raise
            continue
        status["tokens_in"] += usage["in"]
        status["tokens_out"] += usage["out"]
        by_id = {x["id"]: x for x in data.get("items", [])}
        for it in chunk:
            x = by_id.get(it["id"])
            if not x or not x.get("title") or not x.get("body"):
                continue
            it.setdefault("orig_title", it["title"])
            it.setdefault("orig_body", it["body"])
            it["title"] = clean_text(x["title"])
            it["body"] = clean_text(x["body"])
            if it.get("kind") != "kev":  # catalog entries keep the facts they came with
                it["section"] = x["section"]
                it["severity"] = x["severity"]
                it["sectors"] = sorted(set(x.get("sectors") or []))[:4]
                it["israel"] = bool(x.get("israel")) or it.get("lang") == "he"
            it["ai"] = True
            it["lang"] = "he"
            status["written"] += 1
        time.sleep(1)


def write_edition(client, ed, status):
    items = ed.get("items", [])
    if not items:
        return False
    ids = [x["id"] for x in items]
    payload = [{"id": x["id"], "title": x["title"], "section": x["section"], "severity": x["severity"],
                "sources": 1 + len(x.get("also", []))} for x in items[:80]]
    try:
        data, usage = call(client, EDITION_TASK + "\n\nStories:\n" + json.dumps(payload, ensure_ascii=False), edition_schema(), 8000)
    except Exception as e:
        status["errors"].append("edition " + type(e).__name__ + ": " + str(e)[:160])
        return False
    status["tokens_in"] += usage["in"]
    status["tokens_out"] += usage["out"]
    tops = [i for i in data.get("top_ids", []) if i in ids][:10]
    head = data.get("headline_id") if data.get("headline_id") in ids else (tops[0] if tops else ids[0])
    if head not in tops:
        tops.insert(0, head)
    for x in items:
        x["top"] = x["id"] in tops
    items.sort(key=lambda x: (x["id"] != head, not x["top"]))
    h = items[0]
    ed["headline"] = {"title": h["title"], "body": h["body"], "source_name": h["source_name"], "source_url": h["source_url"]}
    ed["summary"] = [clean_text(s) for s in data.get("summary", [])][:6]
    ai_tasks = [clean_text(s) for s in data.get("tasks", [])][:6]
    if ai_tasks:
        ed["tasks"] = ai_tasks
    ed["ai_ids"] = ids
    ed["ai_at"] = status["run_at"]
    return True
