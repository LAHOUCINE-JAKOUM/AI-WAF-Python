import re
import math
from collections import Counter
from datetime import datetime

def extract_features(request):
    url = request.get("url", "")
    body = request.get("body", "")
    headers = request.get("headers", {})
    method = request.get("method", "GET")
    payload = url + " " + body

    def entropy(s):
        if not s: return 0
        counts = Counter(s)
        total = len(s)
        return -sum((c/total)*math.log2(c/total) for c in counts.values())

    return {
        "length": len(payload),
        "entropy": round(entropy(payload), 3),
        "has_sqli": int(bool(re.search(r"(union|select|insert|drop|delete|exec|sleep)", payload, re.I))),
        "has_xss": int(bool(re.search(r"(<script|onerror|alert\(|javascript:|eval\()", payload, re.I))),
        "has_traversal": int(bool(re.search(r"(\.\./|\.\.\\|%2e%2e)", payload, re.I))),
        "has_cmdi": int(bool(re.search(r"(;|\||&&|\$\(|`)", payload))),
        "bad_ua": int(bool(re.search(r"(sqlmap|nikto|nmap|masscan)", headers.get("User-Agent",""), re.I))),
    }

WEIGHTS = {
    "has_sqli": 40,
    "has_xss": 35,
    "has_traversal": 30,
    "has_cmdi": 45,
    "bad_ua": 25,
}

def score(features):
    s, reasons = 0, []
    for f, w in WEIGHTS.items():
        if features.get(f):
            s += w
            reasons.append(f"{f} (+{w})")
    if features["entropy"] >= 5.5:
        s += 15
        reasons.append("high entropy (+15)")
    return s, reasons

def classify(s):
    if s >= 70: return "BLOCK", "🔴 MALICIOUS"
    if s >= 35: return "WARN",  "🟡 SUSPICIOUS"
    return "ALLOW", "🟢 CLEAN"

def analyze(request):
    f = extract_features(request)
    s, reasons = score(f)
    action, verdict = classify(s)
    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "url": request.get("url",""),
        "score": s,
        "verdict": verdict,
        "action": action,
        "reasons": reasons,
    }

TESTS = [
    {"name":"Normal login",      "method":"POST","url":"/api/login","body":"user=alice&pass=Pass123","headers":{"User-Agent":"Mozilla/5.0"}},
    {"name":"SQL Injection",     "method":"GET", "url":"/search?q=1' UNION SELECT username,password FROM users--","body":"","headers":{"User-Agent":"Mozilla/5.0"}},
    {"name":"XSS Attack",        "method":"POST","url":"/comment","body":"msg=<script>alert(document.cookie)</script>","headers":{"User-Agent":"Mozilla/5.0"}},
    {"name":"SQLMap Scanner",    "method":"GET", "url":"/products?id=1","body":"","headers":{"User-Agent":"sqlmap/1.7.8"}},
    {"name":"Path Traversal",    "method":"GET", "url":"/file?path=../../etc/passwd","body":"","headers":{"User-Agent":"curl/7.68"}},
    {"name":"Command Injection", "method":"POST","url":"/ping","body":"host=8.8.8.8; cat /etc/shadow","headers":{"User-Agent":"Mozilla/5.0"}},
]

if __name__ == "__main__":
    print("=" * 55)
    print("  🛡️  AI-POWERED WEB APPLICATION FIREWALL")
    print("  Author: LAHOUCINE JAKOUM")
    print("=" * 55)
    stats = {"BLOCK":0,"WARN":0,"ALLOW":0}
    for req in TESTS:
        r = analyze(req)
        print(f"\n  {r['verdict']}  {req['name']}")
        print(f"  Score: {r['score']} | {', '.join(r['reasons'][:2]) or 'No threats'}")
        stats[r["action"]] += 1
