import re
import math
from collections import Counter
from datetime import datetime, timezone

MAX_PAYLOAD_LENGTH = 10000

def extract_features(request):
    if not isinstance(request, dict):
        raise TypeError("request must be a dictionary")
    url = request.get("url", "")
    body = request.get("body", "")
    headers = request.get("headers", {})
    if not isinstance(url, str) or not isinstance(body, str):
        raise ValueError("url and body must be strings")
    if not isinstance(headers, dict):
        raise ValueError("headers must be a dictionary")
    user_agent = headers.get("User-Agent", "")
    if not isinstance(user_agent, str):
        raise ValueError("User-Agent must be a string")

    payload = url + " " + body
    if len(payload) > MAX_PAYLOAD_LENGTH:
        raise ValueError(
            "combined url and body must not exceed {} characters".format(
                MAX_PAYLOAD_LENGTH
            )
        )

    def entropy(s):
        if not s:
            return 0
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
        "bad_ua": int(bool(re.search(r"(sqlmap|nikto|nmap|masscan)", user_agent, re.I))),
    }

WEIGHTS = {
    "has_sqli": 40,
    "has_xss": 35,
    "has_traversal": 30,
    "has_cmdi": 45,
    "bad_ua": 25,
}

def score(features):
    if not isinstance(features, dict) or "entropy" not in features:
        raise ValueError("features must include an entropy value")
    entropy = features["entropy"]
    if (
        isinstance(entropy, bool)
        or not isinstance(entropy, (int, float))
        or not math.isfinite(entropy)
        or entropy < 0
    ):
        raise ValueError("entropy must be a finite non-negative number")
    for feature in WEIGHTS:
        if type(features.get(feature)) is not int or features[feature] not in (0, 1):
            raise ValueError("{} must be integer 0 or 1".format(feature))

    s, reasons = 0, []
    for f, w in WEIGHTS.items():
        if features.get(f):
            s += w
            reasons.append(f"{f} (+{w})")
    if entropy >= 5.5:
        s += 15
        reasons.append("high entropy (+15)")
    return s, reasons

def classify(s):
    if type(s) is not int or s < 0:
        raise ValueError("score must be a non-negative integer")
    if s >= 70:
        return "HIGH_SCORE_REVIEW", "🔴 HIGH SCORE — MANUAL REVIEW"
    if s >= 35:
        return "ELEVATED_SCORE_REVIEW", "🟡 ELEVATED SCORE — MANUAL REVIEW"
    return "LOW_SCORE", "🟢 LOW SCORE — NO RULE MATCH"

def analyze(request):
    f = extract_features(request)
    s, reasons = score(f)
    band, verdict = classify(s)
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "url": request.get("url",""),
        "score": s,
        "band": band,
        "verdict": verdict,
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
    print("  Offline Heuristic Request Scorer — no traffic enforcement")
    print("  Author: LAHOUCINE JAKOUM")
    print("=" * 55)
    stats = {"HIGH_SCORE_REVIEW":0,"ELEVATED_SCORE_REVIEW":0,"LOW_SCORE":0}
    for req in TESTS:
        r = analyze(req)
        print(f"\n  {r['verdict']}  {req['name']}")
        print(f"  Score: {r['score']} | {', '.join(r['reasons'][:2]) or 'No threats'}")
        stats[r["band"]] += 1
