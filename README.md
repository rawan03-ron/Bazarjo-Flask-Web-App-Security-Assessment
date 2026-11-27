# 🕸️ Bazarjo Web Application Security Assessment (`Python / Flask`)

**Security Assessor:** Rawan Semrin  
**Target Application:** Bazarjo Local E-Commerce Portal (`http://127.0.0.1:5000` — `Python 3.11 / Flask`)  
**Program:** NCSC — Masar Cybersecurity Training (Web Application Security & Exploitation)  
**Standards & Taxonomy:** `OWASP Top 10 (2021)` | `CWE-79` | `CWE-78` | `CWE-798`  
**Classification:** `TLP:WHITE` — Educational & Offensive Security Portfolio Case Study  

---

## 1. Executive Summary & Environment Setup

A dynamic and static security assessment was conducted against **Bazaarjo's** local **Flask** web application (`app.py`). During initial environment initialization, the server was observed running with **Flask Interactive Debugger enabled (`Debug mode: on`)** alongside **three (`3`) exploitable application vulnerabilities**: **OS Command Injection (`Critical`)**, **Stored Cross-Site Scripting (`Medium/High`)**, and a **Hardcoded Session Secret Key (`Medium`)**.

| Finding ID | Vulnerability | Affected Endpoint / File | Severity (`CVSS`) | OWASP Top 10 (2021) |
| :---: | :--- | :--- | :---: | :---: |
| **`VULN-01`** | **OS Command Injection (`RCE`)** | `/inventory/check` (`app.py:226`) | **Critical (`9.8`)** | `A03:2021` – Injection |
| **`VULN-02`** | **Stored Cross-Site Scripting (`XSS`)** | `/products` (*Add Product Form*) | **Medium (`6.5`)** | `A03:2021` – Injection |
| **`VULN-03`** | **Hardcoded Flask `SECRET_KEY` & Debug Mode** | `app.py:19` (`app.secret_key`) | **Medium (`6.1`)** | `A05:2021` / `A02:2021` |

<p align="center">
  <img src="images/01-flask-debug-environment-setup.png" alt="Local Flask Server Deployment with Active Debugger" width="850" />
</p>
---

## 2. Detailed Vulnerability Findings & Proof of Concept (`PoC`)

### 2.1 `VULN-01`: OS Command Injection (`Critical — CWE-78`)
* **Affected Component:** *Inventory Check* feature (`/inventory/check`) — `app.py` (`Line 226`).
* **Technical Root Cause:** User-controlled `SKU` input is concatenated directly into a shell command string passed to `subprocess.check_output(cmd, shell=True)` without input sanitization or parameterization, allowing shell metacharacters (`;`, `&&`, `|`) to chain arbitrary OS commands.
* **Proof of Concept:** Submitted `P1; whoami` in the `SKU` input field; `legacy_inventory_tool` executed followed immediately by the injected `whoami` command in the response output block.

<p align="center">
  <img src="images/03-os-command-injection-inventory.png" alt="OS Command Injection Proof of Concept in Inventory Check" width="850" />
</p>

### 2.2 `VULN-02`: Stored Cross-Site Scripting (`Medium — CWE-79`)
* **Affected Component:** *Add Product* form on `/products`.
* **Technical Root Cause:** The application persists raw user input from the product `Name` field directly into `data.json` and renders it inside the product catalog template without contextual HTML output encoding.
* **Proof of Concept:** Injected `<script>alert('Vulnerable_by_Rawan')</script>` as a new product name; the payload was stored persistently and rendered inside the *Available Products* list for all visiting users.

<p align="center">
  <img src="images/02-stored-xss-product-name.png" alt="Stored XSS Payload Rendered in Product List" width="850" />
</p>

### 2.3 `VULN-03`: Hardcoded Flask `SECRET_KEY` (`Medium — CWE-798`)
* **Affected Component:** Application configuration (`app.py`, `Line 19`).
* **Technical Root Cause:** The cryptographic signing key (`app.secret_key = 'moms-secret-key'`) is hardcoded as a weak static string directly in source control, enabling attackers with source access to forge or tamper with signed Flask session cookies.

<p align="center">
  <img src="images/04-hardcoded-flask-secret-key.png" alt="Hardcoded Secret Key in app.py Source Code" width="850" />
</p>

---

## 3. Remediation & Hardening Recommendations

1. **Eliminate Shell Execution (`VULN-01`):** Replace `subprocess.check_output(cmd, shell=True)` with an argument array (`subprocess.check_output(["legacy_inventory_tool", sku], shell=False)`) and enforce strict alphanumeric regex validation (`^[A-Za-z0-9-]+$`) on `SKU` values.
2. **Enforce Contextual Output Encoding & `CSP` (`VULN-02`):** Ensure Jinja2 auto-escaping is active across all templates (avoiding `Markup()` / `|safe` on untrusted strings) and deploy a strict `Content-Security-Policy` (`CSP`) header.
3. **Externalize Secrets & Disable Debug Mode (`VULN-03`):** Load `SECRET_KEY` dynamically from environment variables (`os.environ.get("SECRET_KEY")`) using a cryptographically random 256-bit key (`secrets.token_hex(32)`), and disable `debug=True` in production deployments.
