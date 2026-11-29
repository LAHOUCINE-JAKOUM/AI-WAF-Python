# AI-WAF-Python — Offline Heuristic Request Scorer

This repository contains a small, offline Python demonstration that scores
synthetic request dictionaries with regular expressions and entropy. Despite
the repository name, it is **not** an integrated web application firewall:
it does not receive HTTP traffic, enforce a policy, or block requests. It
does not use AI or machine learning.

The score bands are illustrative manual-review suggestions, not a security
verdict. A low score does not establish that a request is safe; the rules can
produce false positives and false negatives.

## Requirements

- Python 3.8+
- No third-party dependencies

## Run on Windows

From this repository directory:

```powershell
python -X utf8 waf.py
```

The command analyzes only the fixed synthetic examples in `TESTS`. To use the
library functions, pass a dictionary with string `url` and `body` values and an
optional `headers` dictionary. The combined URL and body are limited to 10,000
characters.

## Demonstration score bands

- Scores below 35: `LOW_SCORE` / “LOW SCORE — NO RULE MATCH”
- Scores 35–69: `ELEVATED_SCORE_REVIEW` / manual review suggestion
- Scores 70 and above: `HIGH_SCORE_REVIEW` / manual review suggestion

For the included cases, SQL injection scores 40 and command injection scores
45, so both fall in the elevated-review band. A sample containing both SQL
injection and XSS indicators scores 75 and falls in the high-review band.
These labels do not enforce traffic policy.

## Tests

Run the standard-library tests with:

```powershell
python -m unittest discover -s tests -v
```

Tests cover feature extraction, malformed and oversized input, entropy and
score thresholds, and output labels.

## Safe scope

No HTTP listener, network calls, persistence, alert transport, or traffic
enforcement is implemented. Do not use this scorer as an operational firewall
or rely on its output for security decisions.

## Author

**LAHOUCINE JAKOUM** — Cybersecurity & AI Enthusiast 🇲🇦  
📧 houssainjacoum91@gmail.com
