# analyzer.py
import ast
import time

MAX_CODE_BYTES = 250_000

SAMPLE_VULNERABLE_CODE = '''import hashlib
import os
import pickle
import sqlite3
from flask import Flask

app = Flask(__name__)
SECRET_KEY = "hardcoded-dev-secret-key"

def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()

def login(username, password):
    conn = sqlite3.connect("users.db")
    query = f"SELECT id FROM users WHERE username='{username}' AND password='{hash_password(password)}'"
    return conn.execute(query).fetchone()

def ping_host(host):
    return os.system("ping -c 1 " + host)

def load_session(raw_blob):
    return pickle.loads(raw_blob)

if __name__ == "__main__":
    app.run(debug=True)
'''

SAMPLE_SECURE_CODE = '''import os
import sqlite3
import subprocess
from flask import Flask
from werkzeug.security import check_password_hash

app = Flask(__name__)
SECRET_KEY = os.environ.get("APP_SECRET_KEY", "")

def login(username, password):
    conn = sqlite3.connect("users.db")
    row = conn.execute(
        "SELECT id, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    if row and check_password_hash(row[1], password):
        return row[0]
    return None

def ping_host(host):
    return subprocess.run(["ping", "-c", "1", host], shell=False, check=False, text=True)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
'''

SECRET_NAMES = ("SECRET", "PASSWORD", "PASSWD", "API_KEY", "TOKEN", "PRIVATE_KEY")


class SecurityAuditVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.findings: list[dict] = []

    def add(self, line: int, severity: str, cwe: str, category: str, detail: str, fix: str) -> None:
        self.findings.append({
            "line": line,
            "severity": severity,
            "cwe": cwe,
            "category": category,
            "detail": detail,
            "fix": fix,
        })

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name) and any(k in target.id.upper() for k in SECRET_NAMES):
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and node.value.value.strip():
                    self.add(
                        node.lineno,
                        "High",
                        "CWE-798",
                        "Hardcoded Credential / Secret",
                        f"Hardcoded secret literal assigned to '{target.id}'.",
                        "Load secrets from environment variables (os.environ.get) or a dedicated secret manager.",
                    )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # 1. SQL Injection in .execute()
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany"):
            if node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp, ast.Mod)):
                self.add(
                    node.lineno,
                    "Critical",
                    "CWE-89",
                    "SQL Injection",
                    "Dynamic string formatting or concatenation used inside database execute().",
                    "Use parameterized queries with placeholders ('?' or '%s') and pass values as a tuple.",
                )

        # 2. Command Injection via os.system / os.popen
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("system", "popen"):
            self.add(
                node.lineno,
                "High",
                "CWE-78",
                "OS Command Injection",
                f"Call to {node.func.attr}() invokes a system shell.",
                "Use subprocess.run([...], shell=False) with an explicit argument list and input validation.",
            )

        # 3. subprocess(..., shell=True)
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self.add(
                    node.lineno,
                    "High",
                    "CWE-78",
                    "Subprocess Shell Enabled",
                    "subprocess invoked with shell=True.",
                    "Set shell=False and pass command arguments as a list of strings.",
                )
            if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self.add(
                    node.lineno,
                    "Medium",
                    "CWE-489",
                    "Debug Mode Enabled",
                    "Application run() called with debug=True, exposing interactive debugger/stack traces.",
                    "Set debug=False in production and control debug settings via environment configuration.",
                )

        # 4. Dynamic code execution: eval() / exec()
        if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
            self.add(
                node.lineno,
                "Critical",
                "CWE-95",
                "Arbitrary Code Execution",
                f"Dynamic execution via {node.func.id}() detected.",
                "Replace eval()/exec() with ast.literal_eval() for literals or strict allowlisted handlers.",
            )

        # 5. Weak cryptographic hashes: hashlib.md5 / hashlib.sha1
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "hashlib"
            and node.func.attr in ("md5", "sha1")
        ):
            self.add(
                node.lineno,
                "Medium",
                "CWE-328",
                "Weak Cryptographic Hash",
                f"hashlib.{node.func.attr}() is collision-prone and unsuitable for passwords or integrity checks.",
                "Use werkzeug.security.generate_password_hash / bcrypt / Argon2 for passwords, or SHA-256+ for digests.",
            )

        # 6. Insecure deserialization: pickle.loads / yaml.load without SafeLoader
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "pickle"
            and node.func.attr in ("loads", "load")
        ):
            self.add(
                node.lineno,
                "Critical",
                "CWE-502",
                "Insecure Deserialization",
                f"pickle.{node.func.attr}() can execute arbitrary code on untrusted input.",
                "Use JSON or another data-only serialization format for untrusted payloads.",
            )

        self.generic_visit(node)


def analyze_python_code(source_code: str) -> dict:
    start = time.perf_counter()
    if not isinstance(source_code, str) or not source_code.strip():
        return {"ok": False, "error": "Please provide Python source code to scan.", "findings": []}

    if len(source_code.encode("utf-8")) > MAX_CODE_BYTES:
        return {"ok": False, "error": "Input exceeds 250 KB limit for instant browser scan.", "findings": []}

    try:
        tree = ast.parse(source_code)
    except SyntaxError as exc:
        return {
            "ok": False,
            "error": f"SyntaxError on line {exc.lineno}: {exc.msg}",
            "findings": [],
        }

    visitor = SecurityAuditVisitor()
    visitor.visit(tree)
    findings = sorted(visitor.findings, key=lambda item: item["line"])
    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for item in findings:
        severity_counts[item["severity"]] = severity_counts.get(item["severity"], 0) + 1

    return {
        "ok": True,
        "elapsed_ms": elapsed_ms,
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "findings": findings,
    }