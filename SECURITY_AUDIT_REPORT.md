# Security Audit Report — CodeAlpha Task 3 (Secure Coding Review)

## 1. Scope & Methodology
- **Target Language & Stack:** Python 3 / Flask / SQLite web authentication and utility module.
- **Methodology:** Automated Abstract Syntax Tree (`ast`) static analysis via the Flask workbench (`analyzer.py`) combined with manual source-to-sink code review.

## 2. Summary of Findings & Remediations

| Line | Vulnerability | CWE | Severity | Remediation Applied |
|---|---|---|---|---|
| 8 | Hardcoded Secret Key (`SECRET_KEY`) | CWE-798 | High | Loaded secret from `os.environ.get("APP_SECRET_KEY")`. |
| 11 | Weak Password Hash (`hashlib.md5`) | CWE-328 | Medium | Replaced MD5 with salted `werkzeug.security` password hashing. |
| 15 | SQL Injection (`f"SELECT ... '{username}'"`) | CWE-89 | Critical | Replaced f-string interpolation with parameterized `?` query placeholders. |
| 19 | OS Command Injection (`os.system("ping ... " + host)`) | CWE-78 | High | Replaced `os.system` with `subprocess.run(["ping", "-c", "1", host], shell=False)`. |
| 22 | Insecure Deserialization (`pickle.loads`) | CWE-502 | Critical | Removed `pickle.loads` on untrusted session payloads in favor of safe data formats. |
| 25 | Flask Debug Mode Enabled (`debug=True`) | CWE-489 | Medium | Disabled debug mode (`debug=False`) and bound explicitly to `127.0.0.1`. |

## 3. Secure Coding Recommendations
1. **Parameterize all database queries** — never concatenate or interpolate user input into SQL strings.
2. **Externalize secrets** — keep keys, tokens, and credentials out of source control using environment variables or secret stores.
3. **Avoid shell invocation** — pass argument arrays with `shell=False` instead of building shell command strings.
4. **Use modern password hashing** — use Argon2, bcrypt, or PBKDF2/scrypt helpers rather than raw MD5/SHA-1.