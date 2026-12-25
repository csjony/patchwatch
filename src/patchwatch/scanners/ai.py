"""Checks for mistakes that AI coding assistants make more than people do.

- Imports of packages the project never declares. An assistant can invent a plausible
  package name; if someone later publishes a package under that name ("slopsquatting"),
  `pip install` runs their code.
- Routes that change data with no authentication dependency, the most common gap in
  generated CRUD endpoints.
- Unfinished security work the assistant flagged and nobody finished: "TODO: add auth",
  "in production you should...", "for demo purposes".
- Errors swallowed by `except: pass`, and debug mode left on.
"""

from __future__ import annotations

import ast
import re
import sys
import tomllib
from pathlib import Path

from ..models import Finding, Severity
from . import rel, walk

WRITE_METHODS = {"post", "put", "patch", "delete"}
# Routes that are public by design: signing up, signing in, resetting a password, webhooks.
PUBLIC_ROUTE = re.compile(r"(?i)(register|sign_?up|log_?in|sign_?in|token|reset|forgot|verify_email|webhook|health)")
AUTH_HINT = re.compile(r"(?i)(auth|user|current|token|session|permission|require|login|principal|api_key)")
UNFINISHED = re.compile(
    r"(?ix)(\#|//|/\*|\"\"\"|''')\s*.*?("
    r"(todo|fixme|xxx)\b.*\b(auth|authori[sz]|validat|saniti[sz]|escape|secur|verif|permission|rate.?limit|csrf)"
    r"|in\s+(a\s+)?(real|production)\s+(app|system|environment|code|setting).*\b(should|would|must)"
    r"|for\s+(demo|testing|simplicity)\s+purposes"
    r"|(not|isn't)\s+secure\s+for\s+production)"
)
# Import names that differ from the name you install.
PIP_NAMES = {
    "yaml": "pyyaml", "jwt": "pyjwt", "PIL": "pillow", "sklearn": "scikit-learn", "cv2": "opencv-python",
    "bs4": "beautifulsoup4", "dateutil": "python-dateutil", "dotenv": "python-dotenv", "jose": "python-jose",
    "multipart": "python-multipart", "psycopg2": "psycopg2-binary", "google": "google-api-python-client",
    "argon2": "argon2-cffi", "magic": "python-magic", "slugify": "python-slugify", "Crypto": "pycryptodome",
}


def declared_packages(root: Path) -> set[str]:
    names: set[str] = set()
    for req in root.rglob("requirements*.txt"):
        for line in req.read_text(errors="ignore").splitlines():
            line = line.split("#")[0].strip()
            if line and not line.startswith("-"):
                names.add(_norm(re.split(r"[\s<>=!~\[;]", line)[0]))
    for pp in root.rglob("pyproject.toml"):
        try:
            data = tomllib.loads(pp.read_text())
        except (tomllib.TOMLDecodeError, OSError):
            continue
        deps = list(data.get("project", {}).get("dependencies", []))
        for extra in data.get("project", {}).get("optional-dependencies", {}).values():
            deps += extra
        names |= {_norm(re.split(r"[\s<>=!~\[;]", d)[0]) for d in deps}
    return names


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def local_modules(root: Path) -> set[str]:
    mods = {p.stem for p in root.rglob("*.py")}
    mods |= {p.name for p in root.rglob("*") if p.is_dir() and (p / "__init__.py").exists()}
    return mods


def scan(root: Path) -> list[Finding]:
    out: list[Finding] = []
    declared = declared_packages(root)
    local = local_modules(root)
    stdlib = set(sys.stdlib_module_names)
    reported: set[str] = set()
    for path in walk(root):
        text = path.read_text(errors="ignore")
        out += _unfinished(root, path, text)
        if path.suffix != ".py":
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        lines = text.splitlines()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import | ast.ImportFrom):
                out += _imports(root, path, node, lines, declared, local, stdlib, reported)
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                out += _write_route(root, path, node, lines)
            elif isinstance(node, ast.ExceptHandler) and _swallows(node):
                out.append(Finding(
                    "ai.swallowed-exception", "ai", Severity.LOW, "Errors are caught and ignored",
                    rel(root, path), node.lineno, _line(lines, node.lineno),
                    "`except ... pass` hides failures, including failed security checks.",
                    "Catch the specific exception you expect and log or re-raise everything else.",
                    "CWE-390", ["reliability"]))
            elif isinstance(node, ast.Call) and _debug_on(node):
                out.append(Finding(
                    "ai.debug-enabled", "ai", Severity.MEDIUM, "Debug mode is on",
                    rel(root, path), node.lineno, _line(lines, node.lineno),
                    "Debug mode shows stack traces and, in Flask and Werkzeug, an interactive console.",
                    "Read the setting from configuration and keep it off outside local development.",
                    "CWE-489", ["config"]))
    return out


def _line(lines: list[str], n: int) -> str:
    return lines[n - 1].strip()[:200] if 0 < n <= len(lines) else ""


def _imports(root: Path, path: Path, node: ast.Import | ast.ImportFrom, lines: list[str],
             declared: set[str], local: set[str], stdlib: set[str], reported: set[str]) -> list[Finding]:
    if isinstance(node, ast.ImportFrom):
        if node.level or not node.module:
            return []
        names = [node.module]
    else:
        names = [a.name for a in node.names]
    out = []
    for full in names:
        top = full.split(".")[0]
        pip = _norm(PIP_NAMES.get(top, top))
        if top in stdlib or top in local or pip in declared or _norm(top) in declared or top in reported:
            continue
        reported.add(top)
        out.append(Finding(
            "ai.undeclared-import", "ai", Severity.HIGH, f"`{top}` is imported but never declared",
            rel(root, path), node.lineno, _line(lines, node.lineno),
            f"No requirements file or pyproject lists `{pip}`. Assistants sometimes invent package names; "
            "if one is later registered by someone else, installing it runs their code.",
            f"Check that `{pip}` is the package you mean on PyPI, then pin it in your dependencies.",
            "CWE-1357", ["supply-chain", "ai"]))
    return out


def _decorator_method(dec: ast.expr) -> str | None:
    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
        name = dec.func.attr.lower()
        if name in WRITE_METHODS:
            return name
        if name == "route":
            for kw in dec.keywords:
                if kw.arg == "methods" and isinstance(kw.value, ast.List | ast.Tuple):
                    methods = {e.value.lower() for e in kw.value.elts
                               if isinstance(e, ast.Constant) and isinstance(e.value, str)}
                    if methods & WRITE_METHODS:
                        return sorted(methods & WRITE_METHODS)[0]
    return None


def _write_route(root: Path, path: Path, fn: ast.FunctionDef | ast.AsyncFunctionDef,
                 lines: list[str]) -> list[Finding]:
    method = next((m for d in fn.decorator_list if (m := _decorator_method(d))), None)
    if not method:
        return []
    deco_src = " ".join(ast.unparse(d) for d in fn.decorator_list)
    args_src = ast.unparse(fn.args)
    if PUBLIC_ROUTE.search(fn.name) or PUBLIC_ROUTE.search(deco_src):
        return []
    if AUTH_HINT.search(args_src) or re.search(r"(?i)(dependencies|login_required|auth|permission)", deco_src):
        return []
    return [Finding(
        "ai.unauthenticated-write", "ai", Severity.HIGH,
        f"`{method.upper()}` route `{fn.name}` has no authentication",
        rel(root, path), fn.lineno, _line(lines, fn.decorator_list[0].lineno),
        "This route changes data but takes no user, token or auth dependency, so anyone who can "
        "reach the server can call it.",
        "Add the project's auth dependency (for example `user = Depends(current_user)`) and check "
        "the user may change this record.",
        "CWE-306", ["auth", "ai"])]


def _swallows(h: ast.ExceptHandler) -> bool:
    broad = h.type is None or (isinstance(h.type, ast.Name) and h.type.id in {"Exception", "BaseException"})
    return broad and len(h.body) == 1 and isinstance(h.body[0], ast.Pass)


def _debug_on(call: ast.Call) -> bool:
    return any(kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True
               for kw in call.keywords)


def _unfinished(root: Path, path: Path, text: str) -> list[Finding]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if UNFINISHED.search(line):
            out.append(Finding(
                "ai.unfinished-security", "ai", Severity.MEDIUM, "Security work marked as unfinished",
                rel(root, path), n, line.strip()[:200],
                "A comment says a security step was left out. Assistants often write these notes "
                "and the code ships without the step.",
                "Do the step the comment describes, or open a ticket and link it here.",
                "CWE-1068", ["ai"]))
    return out
