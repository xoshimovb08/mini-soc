#!/usr/bin/env python3
"""Mini SOC — Log Analyzer (CLI versiyasi).

SSH (auth.log) va nginx/apache (access.log) loglaridan hujumlarni aniqlaydi
va har bir alertni MITRE ATT&CK texnikasi bilan bog'laydi.

Ishlatish:
    python3 analyzer.py samples/auth.log samples/access.log
    python3 analyzer.py /var/log/auth.log --json report.json
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from urllib.parse import unquote_plus

YEAR = datetime.now().year

# ---------- 1. PARSING ----------
RX_SYS = re.compile(r"^(\w{3})\s+(\d{1,2}) (\d\d:\d\d:\d\d) \S+ (\S+?)(?:\[\d+\])?: (.*)$")
RX_ISO = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\S* \S+ (\S+?)(?:\[\d+\])?: (.*)$")
RX_PRE = re.compile(r"(?:Connection closed by|Disconnected from|Connection reset by) (?:authenticating|invalid) user (\S*) (\S+) port \d+ \[preauth\]")
RX_FAIL = re.compile(r"Failed password for (invalid user )?(\S+) from (\S+)")
RX_INVALID = re.compile(r"Invalid user (\S*) from (\S+)")
RX_ACCEPT = re.compile(r"Accepted (\S+) for (\S+) from (\S+)")
RX_SUDO = re.compile(r"^\s*(\S+) : .*?USER=(\S+) ; COMMAND=(.*)$")
RX_WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\d+|-)(?: "[^"]*" "([^"]*)")?')


def parse_line(raw, src):
    m = RX_WEB.match(raw)
    if m:
        ts = datetime.strptime(m[2].split()[0], "%d/%b/%Y:%H:%M:%S")
        path = m[4]
        return dict(kind="web", ts=ts, ip=m[1], method=m[3], path=path,
                    dec=unquote_plus(unquote_plus(path)), status=int(m[5]),
                    ua=m[7] or "", raw=raw, src=src)
    if m := RX_SYS.match(raw):
        ts = datetime.strptime(f"{YEAR} {m[1]} {m[2]} {m[3]}", "%Y %b %d %H:%M:%S")
        prog, msg = m[4], m[5]
    elif m := RX_ISO.match(raw):
        ts = datetime.strptime(m[1], "%Y-%m-%dT%H:%M:%S")
        prog, msg = m[2], m[3]
    else:
        return None
    e = dict(kind="ssh", ts=ts, raw=raw, src=src, type="other")
    if x := RX_FAIL.search(msg):
        e.update(type="fail", user=x[2], ip=x[3])
    elif x := RX_INVALID.search(msg):
        e.update(type="invalid", user=x[1], ip=x[2])
    elif x := RX_ACCEPT.search(msg):
        e.update(type="accept", method=x[1], user=x[2], ip=x[3])
    elif x := RX_PRE.search(msg):
        e.update(type="preauth", user=x[1] or "?", ip=x[2])
    elif prog == "sudo" and (x := RX_SUDO.match(msg)):
        e.update(type="sudo", user=x[1], runas=x[2], cmd=x[3].strip())
    return e


# ---------- 2. DETECTION RULES ----------
WEB_RULES = [
    ("SQLI", "SQL injection urinishi", "High", "T1190",
     r"(\bunion\b[\s\S]*\bselect\b|\b(or|and)\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+|'\s*--|\bsleep\s*\(\s*\d+|information_schema|\bselect\b[\s\S]+\bfrom\b)"),
    ("XSS", "XSS urinishi", "Medium", "T1190", r"(<\s*script|javascript:|\bon(error|load|mouseover)\s*=|<\s*svg|<\s*iframe)"),
    ("LFI", "Path traversal / LFI urinishi", "High", "T1190", r"(\.\.[/\\]|/etc/(passwd|shadow)|/proc/self|php://|win\.ini)"),
    ("CMDI", "Buyruq inyeksiyasi", "High", "T1059", r"(;|\|\|?|&&|\$\(|`)\s*(id|whoami|cat|uname|wget|curl|nc|bash|sh|ls)\b"),
    ("SENS", "Maxfiy fayl/panelni qidirish", "Medium", "T1595.003",
     r"(/\.env\b|/\.git/|/wp-(admin|login)|/phpmyadmin|/server-status|/backup|\.(sql|bak|old)(\?|$)|/config\.php)"),
]
WEB_RULES = [(i, n, s, t, re.compile(r, re.I)) for i, n, s, t, r in WEB_RULES]
SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|gobuster|dirbuster|dirb|wfuzz|ffuf|masscan|zgrab|nuclei|hydra)", re.I)
SHELL_CMD = re.compile(r"(/bin/(ba|z)?sh|\bsu\b|wget|curl|\bnc\b|chmod \+s|/tmp/)")


def sliding_max(events, seconds):
    """`seconds` oynasi ichida eng ko'p nechta hodisa bo'lganini topadi."""
    best = j = 0
    for i in range(len(events)):
        while (events[i]["ts"] - events[j]["ts"]).total_seconds() > seconds:
            j += 1
        best = max(best, i - j + 1)
    return best


def detect(events):
    alerts = []

    def add(rule, name, sev, tech, ip, evidence, note, user=None):
        alerts.append(dict(rule=rule, name=name, severity=sev, mitre=tech, ip=ip, user=user,
                           count=len(evidence), first=min(e["ts"] for e in evidence),
                           last=max(e["ts"] for e in evidence), note=note,
                           evidence=[e["raw"] for e in evidence[:5]]))

    web = defaultdict(list)
    for e in events:
        if e["kind"] == "web":
            web[e["ip"]].append(e)
    for ip, lst in web.items():
        for rid, name, sev, tech, rx in WEB_RULES:
            hits = [e for e in lst if rx.search(e["dec"])]
            if not hits:
                continue
            ok = [e for e in hits if e["status"] == 200]
            if rid == "SQLI" and ok:
                sev = "Critical"
            add(rid, name, sev, tech, ip, hits,
                f"{len(ok)} ta so'rovga 200 javob — muvaffaqiyatli bo'lishi mumkin" if ok else "Barchasi rad etilgan")
        tools = defaultdict(list)
        for e in lst:
            if m := SCANNER_UA.search(e["ua"]):
                tools[m[1].lower()].append(e)
        for tool, hits in tools.items():
            add("SCAN", f"Hujum vositasi: {tool}", "Medium", "T1595.002", ip, hits, "User-Agent bo'yicha")
        nf = sorted([e for e in lst if e["status"] == 404], key=lambda e: e["ts"])
        if (peak := sliding_max(nf, 60)) >= 20:
            add("DIRB", "Katalog brute-force (404 toshqini)", "Medium", "T1595.003", ip, nf, f"1 daqiqada {peak} ta 404")
        ws = [e for e in lst if re.search(r"\.(php|jsp|asp|aspx|cgi|pht|phtml)(\?|$)", e["path"], re.I) and e["status"] == 200
              and (re.search(r"(shell|cmd|c99|r57|b374k|upload|backdoor|wso)", e["path"], re.I) or e["method"] == "POST" or "cmd=" in e["dec"])]
        if ws:
            add("WEBSHELL", "Web shell belgisi", "Critical", "T1505.003", ip, ws, "Joylangan skriptga 200 javob — masofaviy buyruq bajarilishi mumkin")
        leak = [e for e in lst if e["status"] == 200 and re.search(r"(/\.env\b|/\.git/|\.(sql|bak|old)(\?|$)|/config\.php\.bak|/backup)", e["dec"], re.I)]
        if leak:
            add("LEAK", "Maxfiy faylga muvaffaqiyatli kirish (sizish)", "High", "T1552.001", ip, leak, "Maxfiy fayl 200 qaytardi — parol/kalit sizgan bo'lishi mumkin")

    ssh = [e for e in events if e["kind"] == "ssh"]
    fails = [e for e in ssh if e["type"] in ("fail", "invalid", "preauth")]
    by_ip = defaultdict(list)
    for e in fails:
        by_ip[e["ip"]].append(e)
    bf_ips = set()
    for ip, lst in by_ip.items():
        f = [e for e in lst if e["type"] == "fail"] or [e for e in lst if e["type"] == "preauth"]
        f.sort(key=lambda e: e["ts"])
        users = sorted({e["user"] for e in lst})
        if (peak := sliding_max(f, 300)) >= 10:
            bf_ips.add(ip)
            add("SSHBF", "SSH brute-force", "High", "T1110.001", ip, f, f"5 daqiqada {peak} ta xato", ", ".join(users))
        if len(users) >= 6:
            bf_ips.add(ip)
            add("SPRAY", "Password spraying", "Medium", "T1110.003", ip, lst, f"{len(users)} xil login")

    compromised = {}
    for a in (e for e in ssh if e["type"] == "accept"):
        prev = [f for f in fails if f["ip"] == a["ip"] and f["ts"] <= a["ts"]]
        if a["ip"] in bf_ips and prev:
            compromised[a["user"]] = a
            add("BFOK", "Brute-force'dan keyin muvaffaqiyatli kirish", "Critical", "T1078", a["ip"],
                prev[-3:] + [a], f"{len(prev)} xatodan so'ng kirildi", a["user"])
    for s in (e for e in ssh if e["type"] == "sudo"):
        c = compromised.get(s["user"])
        ip = c["ip"] if c else "-"
        if re.search(r"(bash\s+-i|/dev/tcp/|nc\s+-e|mkfifo|socat\s|python3?\s+-c\s+['\"]?import\s+socket|sh\s+-i\s+>&)", s["cmd"]):
            add("REVSHELL", "Reverse shell belgisi", "Critical", "T1059.004", ip, [s], f"Teskari ulanish: {s['cmd']}", s["user"])
        elif re.search(r"\b(useradd|adduser|usermod\s+-aG\s+sudo|usermod\s+-G)\b", s["cmd"]):
            add("NEWUSER", "Yangi foydalanuvchi / huquq (persistence)", "High", "T1136.001", ip, [s], f"Backdoor akkaunt bo'lishi mumkin: {s['cmd']}", s["user"])
        elif c and s["ts"] >= c["ts"]:
            add("PRIV", "Buzilgan akkauntdan root huquqi", "Critical", "T1548.003", c["ip"], [s], s["cmd"], s["user"])
        elif SHELL_CMD.search(s["cmd"]):
            add("SUDOSH", "sudo orqali shubhali buyruq", "Low", "T1548.003", "-", [s], s["cmd"], s["user"])
    for a in (e for e in ssh if e["type"] == "accept" and e["ts"].hour < 5):
        if compromised.get(a["user"]) is not a:
            add("OFFHOURS", "Ish vaqtidan tashqari kirish (tun)", "Low", "T1078", a["ip"], [a], "Yarim tundan keyin kirish — tekshiring", a["user"])

    # bir xil qoida+IP (NEWUSER/REVSHELL/PRIV) bir nechta buyruqdan kelsa — birlashtirish
    mergeset, out, seen = {"PRIV", "NEWUSER", "REVSHELL"}, [], {}
    for a in alerts:
        key = (a["rule"], a["ip"])
        if a["rule"] in mergeset and key in seen:
            m = seen[key]
            m["count"] += a["count"]
            m["last"] = max(m["last"], a["last"])
        else:
            seen[key] = a
            out.append(a)
    alerts = out

    infer = {
        "BFOK": "Haqiqiy foydalanuvchi parolni xato yozib, keyin to'g'ri kiritgan bo'lishi mumkin",
        "SQLI": "200 javob haqiqiy ma'lumot qaytarganini logning o'zi tasdiqlamaydi",
        "XSS": "200 javob — sahifa ochildi degani, skript bajarilgani emas",
        "PRIV": "buyruq logda bor, lekin zarar yetkazganini log aytmaydi",
        "OFFHOURS": "tunda kirish o'z-o'zidan hujum emas — tungi smena yoki vaqt mintaqasi bo'lishi mumkin",
    }
    for a in alerts:
        fp = infer.get(a["rule"], "")
        if a["rule"] in ("SQLI", "XSS") and "200 javob" not in a["note"]:
            fp = ""
        a["basis"] = "Taxmin" if fp else "Fakt"
        a["fp"] = fp
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    return sorted(alerts, key=lambda a: (order[a["severity"]], a["first"]))


def classify_ip(ip):
    if ip.startswith("127.") or ip == "::1":
        return "mahalliy (localhost)"
    if re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", ip):
        return "ichki tarmoq"
    if re.match(r"^(203\.0\.113\.|198\.51\.100\.|192\.0\.2\.)", ip):
        return "hujjat diapazoni (namuna)"
    return "tashqi (internet)"


def ip_dossier(ip, events):
    ev = [e for e in events if e.get("ip") == ip]
    web = [e for e in ev if e["kind"] == "web"]
    ssh = [e for e in ev if e["kind"] == "ssh"]
    users = sorted({e["user"] for e in ssh if e.get("user")})
    tools = sorted({SCANNER_UA.search(e["ua"])[1].lower() for e in web if SCANNER_UA.search(e.get("ua", ""))})
    accepts = [e["user"] for e in ssh if e["type"] == "accept"]
    sudos = [e["cmd"] for e in ssh if e["type"] == "sudo"]
    span = (max(e["ts"] for e in ev) - min(e["ts"] for e in ev)).total_seconds() if ev else 0
    tags = []
    if tools:
        tags.append("avtomatik vosita (" + ", ".join(tools) + ")")
    if len(users) >= 6:
        tags.append("login enumeratsiyasi")
    if accepts:
        tags.append("KIRISHGA ERISHGAN")
    return dict(n=len(ev), span=span, users=users, tools=tools, accepts=accepts, sudos=sudos, tags=tags)


# ---------- 3. OUTPUT ----------
COLORS = {"Critical": "\033[1;97;41m", "High": "\033[1;33m", "Medium": "\033[93m", "Low": "\033[94m"}


def main():
    ap = argparse.ArgumentParser(description="Mini SOC — log analyzer")
    ap.add_argument("files", nargs="+", help="auth.log / access.log fayllari")
    ap.add_argument("--json", help="natijani JSON faylga yozish")
    args = ap.parse_args()

    events = []
    for path in args.files:
        with open(path, encoding="utf-8", errors="replace") as fh:
            events += [e for line in fh if line.strip() and (e := parse_line(line.rstrip("\n"), path))]
    events.sort(key=lambda e: e["ts"])
    alerts = detect(events)

    tty = sys.stdout.isatty()
    print(f"\n Mini SOC — {len(events)} qator tahlil qilindi, {len(alerts)} ta alert\n")
    for a in alerts:
        sev = f"{COLORS[a['severity']]} {a['severity']:<8}\033[0m" if tty else f"[{a['severity']}]"
        who = a["ip"] + (f" ({a['user']})" if a["user"] else "")
        print(f" {sev} [{a['basis']}] {a['name']:<40} {who:<30} x{a['count']:<4} {a['mitre']}")
        print(f"          {a['first']:%d.%m %H:%M:%S} · {a['note']}")
        if a["fp"]:
            print(f"          ⚠ taxmin: {a['fp']}")
    score = defaultdict(int)
    for a in alerts:
        if a["ip"] != "-":
            score[a["ip"]] = min(100, score[a["ip"]] + {"Critical": 40, "High": 20, "Medium": 10, "Low": 3}[a["severity"]])
    print("\n Eng xavfli IP'lar:")
    for ip, s in sorted(score.items(), key=lambda x: -x[1])[:5]:
        print(f"   {ip:<18} {'█' * (s // 5):<20} {s}")

    attacker_ips = sorted({a["ip"] for a in alerts if a["ip"] != "-"}, key=lambda i: -score[i])
    if attacker_ips:
        print("\n IP tahqiqoti (xulq-atvor izlari, shaxs emas):")
        for ip in attacker_ips:
            d = ip_dossier(ip, events)
            print(f"\n   {ip}  —  {classify_ip(ip)}")
            print(f"     hodisa: {d['n']}, faollik: {round(d['span'])}s · tabiati: {', '.join(d['tags']) or 'urinish'}")
            if d["users"]:
                print(f"     sinalgan loginlar: {', '.join(d['users'][:12])}")
            if d["tools"]:
                print(f"     vositalar: {', '.join(d['tools'])}")
            print(f"     kirgan: {', '.join(d['accepts']) if d['accepts'] else 'yoq'}")
            if d["sudos"]:
                print(f"     kirgandan keyin: {' | '.join(d['sudos'][:5])}")
            if classify_ip(ip).startswith("tashqi"):
                print(f"     tekshirish: https://ipinfo.io/{ip}  https://www.abuseipdb.com/check/{ip}")
        print("\n Eslatma: IP taxminiy joy/provayderni beradi, haqiqiy shaxsni emas.")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(alerts, fh, ensure_ascii=False, indent=2, default=str)
        print(f"\n JSON hisobot: {args.json}")


if __name__ == "__main__":
    main()
