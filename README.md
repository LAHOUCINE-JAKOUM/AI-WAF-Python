# 🛡️ AI-Powered Web Application Firewall (AI-WAF)

> Detect SQLi, XSS, Path Traversal & Command Injection in real-time using Python

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square)
![Security](https://img.shields.io/badge/Category-Cybersecurity-red?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)

---

## 🚀 Features
- 🔴 SQL Injection detection
- 🎭 XSS attack detection
- 📂 Path traversal detection
- 💻 Command injection detection
- 🤖 Malicious scanner fingerprinting (SQLMap, Nikto, Nmap...)
- 📊 Risk scoring system with verdict: ALLOW / WARN / BLOCK

---

## 📦 Installation & Usage
```bash
git clone https://github.com/houssainjacoum91-hue/AI-WAF-Python
cd AI-WAF-Python
python waf.py
```

---

## 📊 Output Example
```
🔴 MALICIOUS  SQL Injection
  Score: 40 | has_sqli (+40)

🔴 MALICIOUS  Command Injection  
  Score: 45 | has_cmdi (+45)

🟢 CLEAN  Normal login
  Score: 0 | No threats
```

---

## 🧠 How it Works
1. **Feature Extraction** — analyzes URL, body, headers & entropy
2. **Scoring Engine** — weighted rules for each attack type
3. **Decision** — ALLOW / WARN / BLOCK based on total score

---

## 👨‍💻 Author
**LAHOUCINE JAKOUM** — Cybersecurity & AI Enthusiast 🇲🇦  
📧 houssainjacoum91@gmail.com
