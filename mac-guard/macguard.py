#!/usr/bin/env python3
"""MacGuard - סורק אבטחה ביתי למק, לראוטר ולחשבונות, עם התראות לטלפון.

ספריית התקן בלבד (ללא pip). פקודות:
  setup            הגדרה ראשונית (התראות לטלפון, מיילים, מפתחות)
  scan             סריקה מלאה + דוח HTML
  run              מחזור ניטור אחד (launchd מריץ אותו כל כמה דקות)
  accept           אישור המצב הנוכחי כ"תקין" (אחרי שבדקת התראה)
  test-alert       שליחת התראת בדיקה לטלפון
  check-password   בדיקה אם סיסמה דלפה (k-anonymity, הסיסמה לא נשלחת)
"""
import concurrent.futures as cf
import datetime as dt
import email.header
import getpass
import hashlib
import html
import imaplib
import ipaddress
import json
import os
import plistlib
import random
import re
import secrets
import shutil
import socket
import sqlite3
import string
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HOME = Path.home()
APP_DIR = HOME / ".macguard"
CONFIG = APP_DIR / "config.json"
STATE = APP_DIR / "state.json"
LOG = APP_DIR / "macguard.log"
REPORT = APP_DIR / "report.html"
IS_MAC = sys.platform == "darwin"
UA = "MacGuard-home-security/1.0"

SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEV_HE = {"critical": "קריטי", "high": "גבוה", "medium": "בינוני", "low": "נמוך", "info": "מידע"}

# חיבורים לרשת המקומית (ראוטר) עוקפים פרוקסי
LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


# ---------------------------------------------------------------- כלים כלליים
def log(msg):
    APP_DIR.mkdir(exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"{dt.datetime.now():%Y-%m-%d %H:%M:%S} {msg}\n")


def run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, str(e)


def load_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def save_json(path, data):
    APP_DIR.mkdir(exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def finding(fid, sev, title, detail="", fix=""):
    return {"id": fid, "sev": sev, "title": title, "detail": detail, "fix": fix}


def http_json(url, headers=None, data=None, timeout=15, local=False):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, **(headers or {})})
    opener = LOCAL_OPENER if local else urllib.request.build_opener()
    with opener.open(req, timeout=timeout) as r:
        body = r.read()
    return json.loads(body) if body else None


# ---------------------------------------------------------------- Keychain
def kc_get(name):
    if not IS_MAC:
        return os.environ.get("MACGUARD_" + name.upper().replace("-", "_"))
    rc, out = run(["security", "find-generic-password", "-s", "macguard", "-a", name, "-w"])
    return out.strip() if rc == 0 else None


def kc_set_interactive(name, prompt):
    """שומר סוד ב-Keychain. הכלי security מבקש את הערך בעצמו, כך שהוא לא עובר דרך הסקריפט."""
    print(prompt)
    subprocess.run(["security", "add-generic-password", "-U", "-s", "macguard", "-a", name, "-w"])


# ---------------------------------------------------------------- התראות
def notify(cfg, title, message, sev="high"):
    prio = {"critical": 5, "high": 4, "medium": 3}.get(sev, 2)
    sent = False
    topic = cfg.get("ntfy_topic")
    if topic:
        payload = {"topic": topic, "title": title, "message": message[:3500], "priority": prio,
                   "tags": ["rotating_light" if prio >= 4 else "warning"]}
        try:
            http_json(cfg.get("ntfy_server", "https://ntfy.sh"), data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json"})
            sent = True
        except (urllib.error.URLError, OSError, ValueError) as e:
            log(f"ntfy failed: {e}")
    tg_token, tg_chat = kc_get("telegram-token"), cfg.get("telegram_chat_id")
    if tg_token and tg_chat:
        try:
            http_json(f"https://api.telegram.org/bot{tg_token}/sendMessage",
                      data=json.dumps({"chat_id": tg_chat, "text": f"{title}\n\n{message}"}).encode(),
                      headers={"Content-Type": "application/json"})
            sent = True
        except (urllib.error.URLError, OSError, ValueError) as e:
            log(f"telegram failed: {e}")
    if IS_MAC:
        safe = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')
        run(["osascript", "-e", f'display notification "{safe(message[:200])}" with title "{safe(title)}" sound name "Basso"'])
    return sent


# ================================================================= בדיקות מק
def check_system_hardening():
    out = []
    rc, s = run(["csrutil", "status"])
    if "enabled" not in s.lower():
        out.append(finding("sip_off", "critical", "הגנת המערכת (SIP) כבויה",
                           s.strip(), "הפעל מחדש למצב Recovery והרץ: csrutil enable"))
    rc, s = run(["spctl", "--status"])
    if "enabled" not in s:
        out.append(finding("gatekeeper_off", "high", "Gatekeeper כבוי – אפשר להריץ תוכנות לא חתומות",
                           s.strip(), "sudo spctl --master-enable"))
    rc, s = run(["fdesetup", "status"])
    if "FileVault is On" not in s:
        out.append(finding("filevault_off", "high", "הדיסק לא מוצפן (FileVault כבוי)",
                           s.strip(), "הגדרות מערכת ← פרטיות ואבטחה ← FileVault ← הפעל"))
    fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    rc, s = run([fw, "--getglobalstate"])
    if "enabled" not in s.lower():
        out.append(finding("firewall_off", "high", "חומת האש של המק כבויה", s.strip(),
                           "הגדרות מערכת ← רשת ← חומת אש ← הפעל"))
    else:
        rc, s = run([fw, "--getstealthmode"])
        if "enabled" not in s.lower() and "on" not in s.lower():
            out.append(finding("stealth_off", "low", "מצב חמקני (Stealth) בחומת האש כבוי", "",
                               "חומת אש ← אפשרויות ← הפעל מצב חמקני"))
    su = "/Library/Preferences/com.apple.SoftwareUpdate"
    for key, label in [("AutomaticCheckEnabled", "בדיקת עדכונים אוטומטית"),
                       ("CriticalUpdateInstall", "התקנת עדכוני אבטחה אוטומטית"),
                       ("ConfigDataInstall", "עדכון הגדרות אבטחה (XProtect)")]:
        rc, s = run(["defaults", "read", su, key])
        if rc == 0 and s.strip() == "0":
            out.append(finding(f"autoupd_{key}", "medium", f"{label} כבויה", "",
                               "הגדרות מערכת ← כללי ← עדכון תוכנה ← עדכונים אוטומטיים ← הפעל הכל"))
    rc, s = run(["defaults", "read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"])
    if rc == 0 and s.strip():
        out.append(finding("autologin", "medium", f"כניסה אוטומטית ללא סיסמה מופעלת ({s.strip()})", "",
                           "הגדרות מערכת ← משתמשים וקבוצות ← כניסה אוטומטית ← כבוי"))
    return out


def check_pending_updates():
    rc, s = run(["softwareupdate", "-l"], timeout=240)
    if "No new software available" in s or rc != 0:
        return []
    items = re.findall(r"Label:\s*(.+)", s) or re.findall(r"^\s*\*\s*(.+)$", s, re.M)
    if not items:
        return []
    sev = "high" if any(re.search(r"macOS|Security|Safari", i) for i in items) else "medium"
    return [finding("updates_pending", sev, f"ממתינים {len(items)} עדכוני תוכנה", "\n".join(items),
                    "הגדרות מערכת ← כללי ← עדכון תוכנה ← עדכן עכשיו")]


def listening_ports():
    """פורטים שהמק מאזין להם (מכל הממשקים, לא רק localhost)."""
    rc, s = run(["netstat", "-anv", "-p", "tcp"]) if IS_MAC else run(["ss", "-ltnH"])
    ports = set()
    for line in s.splitlines():
        if "LISTEN" not in line and IS_MAC:
            continue
        parts = line.split()
        addr = parts[3] if IS_MAC and len(parts) > 3 else (parts[3] if len(parts) > 3 else "")
        m = re.search(r"[.:](\d+)$", addr)
        if not m or addr.startswith(("127.", "::1", "[::1]", "localhost")):
            continue
        ports.add(int(m.group(1)))
    return sorted(ports)


def port_owners():
    rc, s = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
    owners = {}
    for line in s.splitlines()[1:]:
        m = re.search(r":(\d+) \(LISTEN\)", line)
        if m:
            owners.setdefault(int(m.group(1)), line.split()[0])
    return owners


SHARING_PORTS = {22: ("כניסה מרחוק (SSH) פתוחה", "high", "שיתוף ← כניסה מרחוק ← כבוי"),
                 5900: ("שיתוף מסך פתוח", "high", "שיתוף ← שיתוף מסך ← כבוי"),
                 3283: ("ניהול מרחוק (ARD) פתוח", "high", "שיתוף ← ניהול מרחוק ← כבוי"),
                 445: ("שיתוף קבצים (SMB) פתוח", "medium", "שיתוף ← שיתוף קבצים ← כבוי אם לא צריך"),
                 548: ("שיתוף קבצים (AFP) פתוח", "medium", "שיתוף ← שיתוף קבצים ← כבוי")}


def check_network_listeners(state, cur):
    out = []
    ports = listening_ports()
    cur["listen_ports"] = ports
    owners = port_owners()
    for p in ports:
        if p in SHARING_PORTS:
            t, sev, fix = SHARING_PORTS[p]
            out.append(finding(f"sharing_{p}", sev, t, f"פורט {p}", "הגדרות מערכת ← כללי ← " + fix))
    base = state["baseline"].get("listen_ports")
    if base is not None:
        for p in set(ports) - set(base) - set(SHARING_PORTS):
            out.append(finding(f"new_listen_{p}", "medium", f"תוכנה חדשה מאזינה לחיבורים מהרשת בפורט {p}",
                               f"תהליך: {owners.get(p, 'לא ידוע (ייתכן שירות מערכת)')}",
                               "אם אינך מזהה את התוכנה – הסר אותה. אחרת: python3 ~/.macguard/macguard.py accept"))
    return out


# ---- פריטי הפעלה אוטומטית (המקום מס' 1 שבו נוזקות למק מתיישבות)
LAUNCH_DIRS = [HOME / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
INTERPRETERS = {"sh", "bash", "zsh", "python", "python3", "perl", "ruby", "osascript", "node", "curl"}
SUSPECT_DIRS = ("/tmp/", "/private/tmp/", "/var/tmp/", "/Users/Shared/", "/private/var/folders/", "/var/folders/")


def sig_info(path):
    """(status, authority). status: apple / valid / unsigned / invalid / missing"""
    if not os.path.exists(path):
        return "missing", ""
    rc, s = run(["codesign", "-dv", "--verbose=2", path])
    if "not signed at all" in s:
        return "unsigned", ""
    auth = re.findall(r"Authority=(.+)", s)
    rcv, sv = run(["codesign", "--verify", "--strict", path])
    if rcv != 0:
        return "invalid", sv.strip()[:200]
    first = auth[0] if auth else ""
    if first.startswith("Software Signing") or first == "Apple Mac OS Application Signing":
        return "apple", first
    return "valid", first


def launch_items():
    items = {}
    for d in LAUNCH_DIRS:
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.plist")):
            try:
                with open(f, "rb") as fh:
                    pl = plistlib.load(fh)
            except Exception:
                items[str(f)] = {"prog": "", "args": [], "label": "", "broken": True}
                continue
            args = pl.get("ProgramArguments") or []
            prog = pl.get("Program") or (args[0] if args else "")
            items[str(f)] = {"prog": prog, "args": [str(a) for a in args], "label": pl.get("Label", "")}
    return items


def check_persistence(state, cur):
    out = []
    items = launch_items()
    cur["launch_items"] = {k: hashlib.sha256(json.dumps(v, sort_keys=True).encode()).hexdigest()[:16]
                           for k, v in items.items()}
    base = state["baseline"].get("launch_items")
    for path, it in items.items():
        if it["label"] == "com.macguard.monitor":  # השירות של MacGuard עצמו
            continue
        prog, args = it["prog"], it["args"]
        reasons = []
        all_paths = [prog] + args
        if any(p.startswith(SUSPECT_DIRS) for p in all_paths):
            reasons.append("מריץ קובץ מתיקייה זמנית/משותפת")
        if any(re.search(r"/\.[^/]+", p) for p in all_paths if p.startswith("/")):
            reasons.append("מריץ קובץ מוסתר (שם שמתחיל בנקודה)")
        if os.path.basename(prog) in INTERPRETERS:
            reasons.append(f"מפעיל סקריפט דרך {os.path.basename(prog)}")
            if any("base64" in a or "curl " in a or "| sh" in a for a in args):
                reasons.append("מוריד/מפענח קוד בזמן ריצה")
        elif prog:
            st, auth = sig_info(prog)
            if st in ("unsigned", "invalid"):
                reasons.append("הקובץ אינו חתום דיגיטלית" if st == "unsigned" else "החתימה הדיגיטלית פגומה")
            elif st == "missing":
                reasons.append("הקובץ שהפריט מפעיל לא קיים")
        is_new = base is not None and path not in base
        changed = base is not None and path in base and base[path] != cur["launch_items"][path]
        detail = f"קובץ: {path}\nמפעיל: {' '.join(args) or prog}"
        fix = ("אם אינך מזהה – מחק את קובץ ה-plist, הפעל מחדש והרץ סריקה. "
               "אם זו תוכנה מוכרת: python3 ~/.macguard/macguard.py accept")
        if reasons:
            sev = "critical" if (is_new and len(reasons) > 1) else "high"
            out.append(finding(f"persist_susp:{path}", sev, "פריט הפעלה אוטומטית חשוד",
                               detail + "\nסיבות: " + "; ".join(reasons), fix))
        elif is_new or changed:
            out.append(finding(f"persist_new:{path}:{cur['launch_items'][path]}", "medium",
                               "נוסף פריט שרץ אוטומטית בהפעלת המק" if is_new else "פריט הפעלה אוטומטית השתנה",
                               detail, fix))
    return out


def check_profiles(state, cur):
    """פרופילי תצורה – דרך נפוצה של נוזקות פרסום להשתלט על הדפדפן."""
    rc, s = run(["profiles", "list"])
    profs = sorted(set(re.findall(r"profileIdentifier:\s*(\S+)", s)))
    cur["profiles"] = profs
    base = state["baseline"].get("profiles")
    out = []
    if base is not None:
        for p in set(profs) - set(base):
            out.append(finding(f"profile_new:{p}", "high", "הותקן פרופיל תצורה חדש", p,
                               "הגדרות מערכת ← פרטיות ואבטחה ← פרופילים: אם לא התקנת – הסר"))
    return out


def check_dns_proxy_hosts(state, cur):
    out = []
    rc, s = run(["scutil", "--dns"]) if IS_MAC else (0, Path("/etc/resolv.conf").read_text())
    dns = sorted(set(re.findall(r"nameserver(?:\[\d+\])?\s*:?\s*([\d.:a-fA-F]+)", s)))
    cur["dns"] = dns
    base = state["baseline"].get("dns")
    if base is not None and dns != base:
        out.append(finding("dns_changed:" + ",".join(dns), "high", "שרתי ה-DNS של המחשב השתנו",
                           f"היה: {', '.join(base)}\nעכשיו: {', '.join(dns)}",
                           "שינוי DNS לא צפוי = סימן קלאסי לנוזקה/השתלטות. אם החלפת רשת Wi-Fi זה תקין: accept"))
    if IS_MAC:
        rc, s = run(["scutil", "--proxy"])
        on = [k for k in ("HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable")
              if re.search(rf"{k}\s*:\s*1", s)]
        cur["proxy"] = on
        if on and on != state["baseline"].get("proxy"):
            out.append(finding("proxy_on:" + ",".join(on), "high", "מוגדר פרוקסי שמנתב את הגלישה שלך",
                               s.strip()[:500], "הגדרות מערכת ← רשת ← פרטים ← פרוקסי: כבה אם לא הגדרת בעצמך"))
    try:
        h = Path("/etc/hosts").read_text(errors="replace")
    except OSError:
        h = ""
    cur["hosts"] = hashlib.sha256(h.encode()).hexdigest()
    if state["baseline"].get("hosts") not in (None, cur["hosts"]):
        extra = [l for l in h.splitlines() if l.strip() and not l.startswith("#")
                 and not re.match(r"^\s*(127\.0\.0\.1|255\.255\.255\.255|::1|fe80::1%lo0)\s", l)]
        out.append(finding("hosts_changed:" + cur["hosts"][:12], "high", "הקובץ /etc/hosts שונה",
                           "\n".join(extra[:20]), "נוזקות משנות אותו כדי להפנות אתרים (בנקים, מייל) לאתרים מזויפים"))
    return out


REMOTE_TOOLS = ["AnyDesk", "TeamViewer", "RustDesk", "Splashtop", "LogMeIn", "ScreenConnect",
                "ConnectWise", "UltraViewer", "Supremo", "AweSun", "ToDesk", "Zoho Assist", "GoToAssist"]


def check_apps():
    out = []
    apps = list(Path("/Applications").glob("*.app")) + list((HOME / "Applications").glob("*.app"))
    names = {a.stem: a for a in apps}
    rc, ps = run(["ps", "-axo", "comm"])
    for t in REMOTE_TOOLS:
        hit = [n for n in names if t.lower() in n.lower()] or ([t] if t.lower() in ps.lower() else [])
        if hit:
            out.append(finding(f"remote_tool:{t}", "medium", f"מותקנת תוכנת שליטה מרחוק: {hit[0]}",
                               "נוכלים ('תמיכה טכנית', 'בנק', 'חברת אשראי') משתמשים בתוכנות כאלה כדי להשתלט על המחשב.",
                               "אם לא אתה התקנת או שאינך משתמש בה – מחק אותה מתיקיית Applications"))
    for name in ("WhatsApp", "Signal", "Telegram"):
        app = names.get(name)
        if not app:
            continue
        st, auth = sig_info(str(app))
        if st in ("unsigned", "invalid"):
            out.append(finding(f"tampered:{name}", "critical", f"אפליקציית {name} במחשב שונתה / לא חתומה",
                               f"{app}\n{auth}", "מחק את האפליקציה והורד מחדש רק מה-App Store או מהאתר הרשמי"))
    return out


def check_applications_gatekeeper():
    """בדיקה יומית: אפליקציות שמערכת ההפעלה לא מאשרת (לא חתומות/לא מאומתות)."""
    out = []
    apps = list(Path("/Applications").glob("*.app")) + list((HOME / "Applications").glob("*.app"))

    def assess(app):
        rc, s = run(["spctl", "-a", "-t", "exec", "-vv", str(app)], timeout=60)
        return app, rc, s

    with cf.ThreadPoolExecutor(6) as ex:
        for app, rc, s in ex.map(assess, apps):
            if rc != 0 and "rejected" in s:
                out.append(finding(f"app_rejected:{app.name}", "medium", f"אפליקציה לא מאומתת ע\"י אפל: {app.stem}",
                                   s.strip()[:300], "אם הורדת אותה מאתר לא רשמי – מחק והתקן מהמקור הרשמי"))
    return out


def check_downloads(state, cfg):
    """קבצים חדשים בהורדות: אימות Gatekeeper + ClamAV אם מותקן."""
    out = []
    dl = HOME / "Downloads"
    since = state["last"].get("downloads", time.time() - 86400)
    state["last"]["downloads"] = time.time()
    try:
        new = [p for p in dl.iterdir() if p.stat().st_mtime > since]
    except OSError:
        return out
    clam = shutil.which("clamdscan") or shutil.which("clamscan")
    for p in new:
        kind = {".pkg": "install", ".mpkg": "install", ".dmg": "open", ".app": "exec"}.get(p.suffix.lower())
        if kind:
            cmd = ["spctl", "-a", "-vv", "-t", kind] + (["--context", "context:primary-signature"] if kind == "open" else []) + [str(p)]
            rc, s = run(cmd, timeout=90)
            if rc != 0 and "rejected" in s:
                out.append(finding(f"dl_rejected:{p.name}", "high", f"קובץ שהורדת לא מאומת ע\"י אפל: {p.name}",
                                   s.strip()[:300], "אל תפתח אותו. מחק אותו אם אינך בטוח במקור"))
        if clam:
            rc, s = run([clam, "--no-summary", "-r", str(p)], timeout=300)
            if rc == 1:
                out.append(finding(f"virus:{p.name}", "critical", f"זוהה וירוס בקובץ שהורדת: {p.name}",
                                   s.strip()[:500], "מחק את הקובץ מיד ורוקן את האשפה"))
    return out


def check_tcc(state, cur):
    """אילו תוכנות קיבלו הרשאה לקרוא הקשות מקלדת, לצלם מסך או לשלוט במחשב."""
    services = {"kTCCServiceListenEvent": "ניטור הקשות מקלדת",
                "kTCCServiceAccessibility": "שליטה במחשב (נגישות)",
                "kTCCServiceScreenCapture": "הקלטת מסך",
                "kTCCServicePostEvent": "הדמיית מקלדת/עכבר"}
    grants, readable = set(), False
    for db in (HOME / "Library/Application Support/com.apple.TCC/TCC.db",
               Path("/Library/Application Support/com.apple.TCC/TCC.db")):
        try:
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            rows = con.execute("SELECT service, client FROM access WHERE auth_value=2").fetchall()
            con.close()
            readable = True
            grants |= {f"{s}|{c}" for s, c in rows if s in services}
        except sqlite3.Error:
            continue
    if not readable:
        return [finding("tcc_unreadable", "info", "לא ניתן לבדוק הרשאות מקלדת/מסך",
                        "", "הגדרות ← פרטיות ואבטחה ← גישה מלאה לדיסק ← הוסף את python3 (ראה README)")]
    cur["tcc"] = sorted(grants)
    base = state["baseline"].get("tcc")
    out = []
    if base is not None:
        for g in sorted(grants - set(base)):
            s, c = g.split("|", 1)
            out.append(finding(f"tcc_new:{g}", "high", f"תוכנה קיבלה הרשאת {services[s]}: {c}",
                               "כך פועלות תוכנות ריגול ו-keyloggers.",
                               "אם לא אישרת זאת – הגדרות ← פרטיות ואבטחה ← בטל את ההרשאה ומחק את התוכנה"))
    return out


# ================================================================= ראוטר ורשת ביתית
def default_gateway():
    if IS_MAC:
        rc, s = run(["route", "-n", "get", "default"])
        m = re.search(r"gateway:\s*([\d.]+)", s)
        return m.group(1) if m else None
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            f = line.split()
            if f[1] == "00000000":
                return socket.inet_ntoa(bytes.fromhex(f[2])[::-1])
    except OSError:
        pass
    return None


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


ROUTER_PORTS = {21: ("FTP", "high"), 23: ("Telnet", "critical"), 22: ("SSH", "medium"),
                139: ("NetBIOS", "medium"), 445: ("SMB שיתוף קבצים", "medium"), 80: ("ממשק ניהול HTTP", "info"),
                443: ("ממשק ניהול HTTPS", "info"), 8080: ("ממשק ניהול חלופי", "low"), 8443: ("ממשק ניהול חלופי", "low"),
                7547: ("TR-069 (ניהול מרחוק של ספק האינטרנט)", "info"), 5000: ("UPnP/שירות", "low"),
                49152: ("UPnP", "low"), 1900: ("UPnP", "low"), 53: ("DNS", "info"), 8291: ("Winbox", "medium")}


def tcp_open(host, port, timeout=0.7):
    with socket.socket() as s:
        s.settimeout(timeout)
        return s.connect_ex((host, port)) == 0


def upnp_mappings(timeout=2.5):
    """מאתר את הראוטר ב-UPnP ומחזיר את רשימת הפורטים שנפתחו לאינטרנט (לרוב ע\"י תוכנות - או נוזקות)."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
           "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    locations = set()
    try:
        s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            data, _ = s.recvfrom(4096)
            m = re.search(rb"(?im)^location:\s*(\S+)", data)
            if m:
                locations.add(m.group(1).decode())
    except OSError:
        pass
    finally:
        s.close()
    if not locations:
        return None
    maps = []
    for loc in locations:
        try:
            xml = LOCAL_OPENER.open(loc, timeout=4).read().decode(errors="replace")
        except (OSError, ValueError):
            continue
        for svc in ("WANIPConnection", "WANPPPConnection"):
            m = re.search(rf"<serviceType>(urn:schemas-upnp-org:service:{svc}:\d)</serviceType>.*?<controlURL>([^<]+)</controlURL>",
                          xml, re.S)
            if not m:
                continue
            stype, ctrl = m.groups()
            base = re.match(r"(https?://[^/]+)", loc).group(1)
            url = ctrl if ctrl.startswith("http") else base + ("" if ctrl.startswith("/") else "/") + ctrl
            for i in range(128):
                body = (f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                        f's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                        f'<u:GetGenericPortMappingEntry xmlns:u="{stype}"><NewPortMappingIndex>{i}</NewPortMappingIndex>'
                        f'</u:GetGenericPortMappingEntry></s:Body></s:Envelope>')
                req = urllib.request.Request(url, data=body.encode(), headers={
                    "Content-Type": 'text/xml; charset="utf-8"',
                    "SOAPAction": f'"{stype}#GetGenericPortMappingEntry"'})
                try:
                    r = LOCAL_OPENER.open(req, timeout=4).read().decode(errors="replace")
                except (OSError, ValueError):
                    break
                g = lambda tag: (re.search(rf"<{tag}>([^<]*)</{tag}>", r) or [None, ""])[1]
                maps.append(f"{g('NewProtocol')} {g('NewExternalPort')} -> {g('NewInternalClient')}:{g('NewInternalPort')} ({g('NewPortMappingDescription')})")
            return maps
    return []


def lan_devices():
    ip = local_ip()
    if ip:
        # שליחת חבילה ריקה לכל כתובת ב-/24 ממלאת את טבלת ה-ARP בלי ping
        net = ipaddress.ip_network(ip + "/24", strict=False)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for h in net.hosts():
            try:
                s.sendto(b"", (str(h), 9))
            except OSError:
                pass
        s.close()
        time.sleep(2)
    rc, out = run(["arp", "-an"])
    devs = {}
    for m in re.finditer(r"\(([\d.]+)\) at ([0-9a-f:]{11,17})", out, re.I):
        mac = ":".join(x.zfill(2) for x in m.group(2).lower().split(":"))
        if mac not in ("ff:ff:ff:ff:ff:ff",) and not mac.startswith("01:00:5e"):
            devs[mac] = m.group(1)
    return devs


def check_router(state, cur):
    out = []
    gw = default_gateway()
    if not gw:
        return [finding("no_gateway", "info", "לא נמצא ראוטר (אין חיבור רשת?)")]
    with cf.ThreadPoolExecutor(16) as ex:
        res = dict(zip(ROUTER_PORTS, ex.map(lambda p: tcp_open(gw, p), ROUTER_PORTS)))
    open_ports = sorted(p for p, o in res.items() if o)
    cur["router_ports"] = open_ports
    for p in open_ports:
        name, sev = ROUTER_PORTS[p]
        if SEV[sev] >= SEV["medium"]:
            out.append(finding(f"router_port_{p}", sev, f"בראוטר פתוח שירות {name} (פורט {p})",
                               f"ראוטר: {gw}", "היכנס לממשק הניהול של הראוטר וכבה את השירות, או בקש מתמיכת yes לכבות"))
    if 80 in open_ports and 443 not in open_ports:
        out.append(finding("router_http_only", "low", "ממשק הניהול של הראוטר זמין רק ב-HTTP לא מוצפן",
                           f"http://{gw}", "השתמש בסיסמת ניהול חזקה וייחודית; אל תתחבר לממשק מרשת אורחים"))
    base_ports = state["baseline"].get("router_ports")
    if base_ports is not None:
        for p in set(open_ports) - set(base_ports):
            out.append(finding(f"router_newport_{p}", "high", f"נפתח פורט חדש בראוטר: {p} ({ROUTER_PORTS[p][0]})",
                               "ייתכן שינוי הגדרות או פריצה לראוטר", "בדוק בממשק הראוטר מה השתנה; החלף סיסמת ניהול"))
    maps = upnp_mappings()
    if maps is not None:
        cur["upnp"] = sorted(maps)
        out.append(finding("upnp_on", "low", "UPnP מופעל בראוטר – תוכנות יכולות לפתוח פורטים לאינטרנט לבד",
                           "", "אם אין לך קונסולת משחק/מצלמה שצריכה זאת – כבה UPnP בממשק הראוטר"))
        base = state["baseline"].get("upnp")
        for m in maps:
            if base is None or m not in base:
                sev = "high" if base is not None else "medium"
                out.append(finding(f"upnp_map:{m}", sev, "פורט פתוח מהאינטרנט אל מחשב בבית (UPnP)", m,
                                   "אם אינך מזהה את התוכנה/מכשיר – כבה UPnP בראוטר ובדוק את המכשיר"))
    devs = lan_devices()
    cur["lan_devices"] = devs
    base_devs = state["baseline"].get("lan_devices")
    if base_devs is not None:
        for mac, ip in devs.items():
            if mac not in base_devs:
                priv = int(mac.split(":")[0], 16) & 2
                note = " (כתובת פרטית מתחלפת – כנראה טלפון/אייפד)" if priv else ""
                out.append(finding(f"lan_new:{mac}", "medium", f"מכשיר חדש התחבר לרשת הביתית: {ip}{note}",
                                   f"MAC: {mac}", "אם זה לא מכשיר שלך – החלף סיסמת Wi-Fi בראוטר. אם שלך: accept"))
    # בדיקת חטיפת DNS: שם שלא קיים חייב להחזיר "לא נמצא"
    fake = "".join(random.choices(string.ascii_lowercase, k=14)) + ".example.com"
    try:
        addr = socket.gethostbyname(fake)
        out.append(finding("dns_hijack", "high", "תשובות DNS מזויפות – ייתכן שהראוטר/הרשת נפרצו",
                           f"{fake} -> {addr}", "החלף ב-DNS של הראוטר ל-1.1.1.2 / 9.9.9.9, עדכן קושחה, החלף סיסמת ניהול"))
    except OSError:
        pass
    return out


# ================================================================= מייל
def check_hibp(cfg, state):
    key = kc_get("hibp-key")
    emails = cfg.get("emails", [])
    if not emails:
        return []
    if not key:
        return [finding("hibp_nokey", "info", "בדיקת דליפות מייל לא פעילה (חסר מפתח HIBP)", "",
                        "ראה README – מפתח של haveibeenpwned.com; או בדוק ידנית באתר")]
    out = []
    known = state.setdefault("breaches", {})
    for i, mail in enumerate(emails):
        if i:
            time.sleep(7)
        try:
            data = http_json(f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(mail)}"
                             "?truncateResponse=false", headers={"hibp-api-key": key})
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            log(f"hibp {e.code}")
            continue
        except (urllib.error.URLError, OSError):
            continue
        for b in data or []:
            name = b.get("Name")
            sev = "high" if "Passwords" in b.get("DataClasses", []) else "medium"
            out.append(finding(f"breach:{mail}:{name}", sev, f"המייל {mail} הופיע בדליפה: {b.get('Title', name)}",
                               f"תאריך: {b.get('BreachDate')}\nמידע שדלף: {', '.join(b.get('DataClasses', []))}",
                               "החלף סיסמה באתר הזה ובכל אתר שבו השתמשת באותה סיסמה; הפעל אימות דו-שלבי"))
        known[mail] = [b.get("Name") for b in data or []]
    return out


SEC_WORDS = ["security alert", "התראת אבטחה", "new sign-in", "כניסה חדשה", "sign-in attempt", "ניסיון כניסה",
             "password changed", "הסיסמה שונתה", "recovery", "שחזור", "2-step", "אימות דו-שלבי", "new device",
             "מכשיר חדש", "forwarding", "העברה", "suspicious", "חשוד"]
SEC_SENDERS = ["no-reply@accounts.google.com", "account-security-noreply@accountprotection.microsoft.com",
               "security@facebookmail.com", "security@mail.instagram.com", "noreply@id.apple.com"]


def check_mail_security_alerts(cfg, state):
    """קורא (רק כותרות) הודעות אבטחה מגוגל/מיקרוסופט/אפל/פייסבוק – כניסה ממכשיר חדש, שינוי סיסמה וכו'."""
    acct = cfg.get("imap")
    if not acct:
        return []
    pw = kc_get("imap-password")
    if not pw:
        return [finding("imap_nopw", "info", "ניטור התראות אבטחה במייל לא פעיל (חסרה סיסמת אפליקציה)")]
    seen = state.setdefault("mail_seen", [])
    out = []
    try:
        M = imaplib.IMAP4_SSL(acct.get("host", "imap.gmail.com"), timeout=30)
        M.login(acct["user"], pw)
        M.select("INBOX", readonly=True)
        since = (dt.date.today() - dt.timedelta(days=3)).strftime("%d-%b-%Y")
        for sender in SEC_SENDERS:
            typ, data = M.search(None, f'(FROM "{sender}" SINCE {since})')
            for num in (data[0].split() if typ == "OK" and data and data[0] else []):
                typ, msg = M.fetch(num, "(BODY.PEEK[HEADER.FIELDS (SUBJECT DATE MESSAGE-ID)])")
                raw = msg[0][1].decode(errors="replace") if msg and msg[0] else ""
                mid = (re.search(r"(?im)^message-id:\s*(.+)$", raw) or [None, num.decode()])[1].strip()
                if mid in seen:
                    continue
                seen.append(mid)
                subj_raw = (re.search(r"(?im)^subject:\s*(.+(?:\r?\n[ \t].+)*)", raw) or [None, ""])[1]
                subj = str(email.header.make_header(email.header.decode_header(subj_raw.replace("\r\n", ""))))
                if any(w in subj.lower() for w in SEC_WORDS):
                    out.append(finding(f"mailsec:{mid}", "high", f"התראת אבטחה מחשבון: {subj}", f"מאת: {sender}",
                                       "אם זה לא אתה – החלף סיסמה מיד, נתק מכשירים לא מוכרים ובדוק כללי העברת מייל"))
        M.logout()
    except (imaplib.IMAP4.error, OSError) as e:
        out.append(finding("imap_err", "low", "לא הצלחתי להתחבר לתיבת המייל לבדיקת התראות", str(e)[:200]))
    del seen[:-500]
    return out


# ================================================================= מנוע
def periodic(state, key, hours, fn):
    """מריץ בדיקה כבדה רק פעם ב-X שעות ושומר את התוצאה בין הריצות."""
    last = state["last"].get(key, 0)
    if time.time() - last < hours * 3600 and key in state["cache"]:
        return state["cache"][key]
    try:
        res = fn()
    except Exception as e:  # בדיקה אחת שנכשלה לא תפיל את כל הניטור
        log(f"{key} failed: {e!r}")
        return state["cache"].get(key, [])
    state["cache"][key] = res
    state["last"][key] = time.time()
    return res


def collect(cfg, state, full=False):
    cur, findings = {}, []
    steps = []
    if IS_MAC:
        steps += [("hardening", lambda: check_system_hardening()),
                  ("listeners", lambda: check_network_listeners(state, cur)),
                  ("persistence", lambda: check_persistence(state, cur)),
                  ("profiles", lambda: check_profiles(state, cur)),
                  ("dns", lambda: check_dns_proxy_hosts(state, cur)),
                  ("apps", lambda: check_apps()),
                  ("tcc", lambda: check_tcc(state, cur)),
                  ("downloads", lambda: check_downloads(state, cfg))]
    else:
        steps += [("dns", lambda: check_dns_proxy_hosts(state, cur)),
                  ("listeners", lambda: check_network_listeners(state, cur))]
    steps.append(("router", lambda: check_router(state, cur)))
    for name, fn in steps:
        try:
            findings += fn()
        except Exception as e:
            log(f"check {name} failed: {e!r}")
    hrs = 0 if full else 1
    if IS_MAC:
        findings += periodic(state, "softwareupdate", hrs or 12, check_pending_updates)
        findings += periodic(state, "gatekeeper_apps", hrs or 24, check_applications_gatekeeper)
    findings += periodic(state, "hibp", hrs or 24, lambda: check_hibp(cfg, state))
    findings += check_mail_security_alerts(cfg, state)
    for k, v in cur.items():  # בריצה ראשונה: המצב הנוכחי הופך לבסיס
        state["baseline"].setdefault(k, v)
    state["current"] = cur
    findings.sort(key=lambda f: -SEV[f["sev"]])
    return findings


def new_state():
    return {"baseline": {}, "alerted": {}, "last": {}, "cache": {}}


def cmd_run(cfg, quiet=True):
    state = load_json(STATE, new_state())
    for k, v in new_state().items():
        state.setdefault(k, v)
    findings = collect(cfg, state)
    threshold = SEV[cfg.get("alert_min", "medium")]
    now_ids = {f["id"] for f in findings}
    fresh = [f for f in findings if f["id"] not in state["alerted"] and SEV[f["sev"]] >= threshold]
    if fresh:
        top = fresh[0]["sev"]
        if len(fresh) == 1:
            f = fresh[0]
            title, msg = f"MacGuard [{SEV_HE[f['sev']]}] {f['title']}", f"{f['detail']}\n\nמה לעשות: {f['fix']}".strip()
        else:
            title = f"MacGuard: {len(fresh)} בעיות אבטחה חדשות"
            msg = "\n".join(f"• [{SEV_HE[f['sev']]}] {f['title']}" for f in fresh[:12])
            msg += "\n\nלפרטים: python3 ~/.macguard/macguard.py scan"
        notify(cfg, title, msg, top)
        for f in fresh:
            state["alerted"][f["id"]] = time.time()
            log(f"ALERT [{f['sev']}] {f['title']} | {f['detail'][:200]}")
    # בעיה שנפתרה תתריע שוב אם תחזור
    state["alerted"] = {k: v for k, v in state["alerted"].items() if k in now_ids}
    save_json(STATE, state)
    if not quiet:
        print(f"{len(findings)} ממצאים, {len(fresh)} התראות חדשות נשלחו")
    return findings


MANUAL = [
    ("וואטסאפ", ["בטלפון: הגדרות ← מכשירים מקושרים – נתק כל מכשיר שאינך מזהה (זו דרך הפריצה הנפוצה ביותר).",
                 "הגדרות ← חשבון ← אימות דו-שלבי – הפעל וקבע PIN.",
                 "לעולם אל תמסור קוד בן 6 ספרות שהגיע ב-SMS, גם לא ל'חבר' שמבקש בוואטסאפ."]),
    ("מייל (Gmail)", ["myaccount.google.com/security-checkup – עבור על כל ההמלצות.",
                      "הפעל אימות דו-שלבי עם אפליקציה או מפתח (Passkey), לא רק SMS.",
                      "Gmail ← הגדרות ← העברה ו-POP/IMAP + מסננים: ודא שאין העברה אוטומטית לכתובת זרה."]),
    ("ראוטר yes", ["החלף את סיסמת הניהול של הראוטר (לא סיסמת ה-Wi-Fi) לסיסמה ארוכה וייחודית.",
                   "Wi-Fi: הצפנת WPA2-AES או WPA3, סיסמה של 12+ תווים, כבה WPS.",
                   "כבה UPnP וניהול מרחוק (Remote Management) אם אינך צריך.",
                   "צור רשת אורחים למצלמות, טלוויזיה ומכשירים חכמים.",
                   "אם אינך מצליח להיכנס להגדרות – התמיכה של yes יכולה לבצע זאת עבורך."]),
    ("מק", ["השתמש במנהל סיסמאות (Passwords של אפל) – סיסמה שונה לכל אתר.",
            "התקן תוכנות רק מה-App Store או מאתר היצרן.",
            "מומלץ להוסיף: BlockBlock ו-KnockKnock של Objective-See (חינם) להגנה בזמן אמת על פריטי הפעלה."]),
]


def cmd_scan(cfg):
    state = load_json(STATE, new_state())
    for k, v in new_state().items():
        state.setdefault(k, v)
    print("סורק... (עד כמה דקות בפעם הראשונה)")
    findings = collect(cfg, state, full=True)
    save_json(STATE, state)
    icons = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
    print()
    if not any(SEV[f["sev"]] >= SEV["medium"] for f in findings):
        print("✅ לא נמצאו בעיות אבטחה משמעותיות.")
    for f in findings:
        print(f"{icons[f['sev']]} [{SEV_HE[f['sev']]}] {f['title']}")
        if f["detail"]:
            print("   " + f["detail"].replace("\n", "\n   "))
        if f["fix"]:
            print("   ← " + f["fix"])
    rows = "".join(
        f"<div class='f {f['sev']}'><b>{SEV_HE[f['sev']]}</b> {html.escape(f['title'])}"
        f"<pre>{html.escape(f['detail'])}</pre><p>{html.escape(f['fix'])}</p></div>" for f in findings)
    manual = "".join(f"<h3>{html.escape(t)}</h3><ul>" + "".join(f"<li>{html.escape(i)}</li>" for i in items) + "</ul>"
                     for t, items in MANUAL)
    REPORT.write_text(f"""<!doctype html><html dir="rtl" lang="he"><meta charset="utf-8">
<title>דוח MacGuard</title><style>
body{{font-family:-apple-system,Arial;max-width:860px;margin:24px auto;padding:0 16px;background:#f6f7f9;color:#111}}
.f{{background:#fff;border-radius:10px;padding:12px 16px;margin:10px 0;border-right:6px solid #999}}
.critical{{border-color:#d00}}.high{{border-color:#f60}}.medium{{border-color:#e6b800}}.low{{border-color:#39f}}
pre{{white-space:pre-wrap;color:#555;font-size:13px;direction:ltr;text-align:left}}</style>
<h1>דוח אבטחה – {dt.datetime.now():%d/%m/%Y %H:%M}</h1>{rows or '<p>✅ לא נמצאו בעיות.</p>'}
<h2>בדיקות שחייבים לעשות ידנית</h2>{manual}</html>""", encoding="utf-8")
    print(f"\nדוח מלא: {REPORT}")
    print("\nבדיקות ידניות (אי אפשר לבדוק אותן מהמחשב):")
    for t, items in MANUAL:
        print(f"  {t}:")
        for i in items:
            print(f"   - {i}")
    if IS_MAC:
        run(["open", str(REPORT)])


def cmd_accept():
    state = load_json(STATE, new_state())
    cur = state.get("current", {})
    state["baseline"].update(cur)
    state["alerted"] = {}
    save_json(STATE, state)
    print("המצב הנוכחי סומן כתקין. מעכשיו תקבל התראה רק על שינויים חדשים.")


def cmd_check_password():
    pw = getpass.getpass("הקלד סיסמה לבדיקה (לא תוצג ולא תישלח): ")
    h = hashlib.sha1(pw.encode()).hexdigest().upper()
    req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{h[:5]}", headers={"User-Agent": UA})
    body = urllib.request.urlopen(req, timeout=15).read().decode()
    for line in body.splitlines():
        suf, _, cnt = line.partition(":")
        if suf == h[5:]:
            print(f"⚠️  הסיסמה הזו הופיעה ב-{int(cnt):,} דליפות! אל תשתמש בה בשום מקום.")
            return
    print("✅ הסיסמה לא נמצאה בדליפות ידועות.")


def cmd_setup():
    cfg = load_json(CONFIG, {})
    print("=== הגדרת MacGuard ===\n")
    if not cfg.get("ntfy_topic"):
        cfg["ntfy_topic"] = "macguard-" + secrets.token_urlsafe(12).replace("_", "").replace("-", "").lower()
    print("1) התראות לטלפון:")
    print("   התקן בטלפון את האפליקציה ntfy (חינם, App Store / Google Play)")
    print(f"   לחץ + והירשם לנושא:  {cfg['ntfy_topic']}")
    print("   (שמור את השם בסוד – מי שיודע אותו יכול לקרוא את ההתראות)\n")
    emails = input("2) כתובות מייל לניטור דליפות (מופרדות בפסיק, Enter לדילוג): ").strip()
    if emails:
        cfg["emails"] = [e.strip() for e in emails.split(",") if e.strip()]
    if IS_MAC and input("3) יש לך מפתח API של haveibeenpwned.com? (y/N): ").lower() == "y":
        kc_set_interactive("hibp-key", "   הדבק את המפתח (יישמר ב-Keychain):")
    if IS_MAC and input("4) לנטר התראות אבטחה של גוגל/מיקרוסופט בתיבת ה-Gmail? (y/N): ").lower() == "y":
        cfg["imap"] = {"host": "imap.gmail.com", "user": input("   כתובת Gmail: ").strip()}
        print("   צור 'סיסמת אפליקציה' ב- myaccount.google.com/apppasswords (נדרש אימות דו-שלבי)")
        kc_set_interactive("imap-password", "   הדבק את סיסמת האפליקציה (יישמרה ב-Keychain, הגישה לקריאה בלבד):")
    if IS_MAC and input("5) לשלוח התראות גם לטלגרם? (y/N): ").lower() == "y":
        kc_set_interactive("telegram-token", "   הדבק את ה-token של הבוט (מ-@BotFather):")
        cfg["telegram_chat_id"] = input("   chat id: ").strip()
    cfg.setdefault("alert_min", "medium")
    save_json(CONFIG, cfg)
    print("\nשולח התראת בדיקה...")
    ok = notify(cfg, "MacGuard מחובר ✅", "מעכשיו תקבל לכאן התראות אבטחה מהמק.", "medium")
    print("נשלח! בדוק את הטלפון." if ok else "השליחה נכשלה – בדוק חיבור לאינטרנט.")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "scan"
    cfg = load_json(CONFIG, {})
    if cmd == "setup":
        cmd_setup()
    elif cmd == "scan":
        cmd_scan(cfg)
    elif cmd == "run":
        cmd_run(cfg, quiet="-v" not in sys.argv)
    elif cmd == "accept":
        cmd_accept()
    elif cmd == "test-alert":
        print("נשלח" if notify(cfg, "MacGuard – בדיקה", "אם קיבלת את זה, ההתראות עובדות.", "medium") else "נכשל")
    elif cmd == "check-password":
        cmd_check_password()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
