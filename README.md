# CodeAlpha_Secure_Coding_Review

Interactive **Secure Coding Review Workbench** built with a **Python Flask** backend (`ast` static analyzer) and a browser UI for **CodeAlpha Cybersecurity Internship — Task 3**.

## Features
- **Python AST Static Security Analyzer (`analyzer.py`):** Detects SQL Injection (CWE-89), OS Command Injection (CWE-78), Hardcoded Secrets (CWE-798), Weak Hashes (CWE-328), Arbitrary Code Execution (CWE-95), Insecure Deserialization (CWE-502), and Debug Mode exposure (CWE-489).
- **Interactive Before/After Comparison:** Compare vulnerable Python code against remediated secure code directly in the browser with sub-millisecond AST scan timing and one-click Markdown report export.
- **Audit Documentation (`SECURITY_AUDIT_REPORT.md`):** Complete CWE-mapped vulnerability breakdown and secure coding checklist.

## Run Locally
```bash
python3 -m pip install flask
python3 app.py