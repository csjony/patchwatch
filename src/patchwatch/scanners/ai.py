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
from . import rel, tree, walk
from .secrets import redact

WRITE_METHODS = {"post", "put", "patch", "delete"}
# Routes that are public by design: signing up, signing in, resetting a password, webhooks.
PUBLIC_ROUTE = re.compile(
    r"(?i)(register|sign_?up|log_?in|log_?out|sign_?in|sign_?out|token|reset|forgot|verify_email|webhook|health)")
# What makes a route authenticated: a dependency with one of these names, a credential read from
# the request, or a check in the body. A parameter that is merely called `user` is usually the
# body of a create call, and a `session` is usually the database's, so neither is enough.
AUTH_DEPENDENCY = re.compile(
    r"(?i)\b(Depends|Security)\([^)]*(auth|user|current|token|permission|require|login|principal|role|api_?key)")
AUTH_TYPE = re.compile(r"(?i)(current_?user|auth|principal|logged_?in|permission)")
AUTH_PARAM = re.compile(r"(?i)^(token|api_?key|authorization|credentials|current_user|x_.*(signature|token|key))$")
AUTH_IN_BODY = re.compile(
    r"(?i)(current_user|request\.user|\bg\.user|session\[|session\.get|"
    r"\b(authenticate|authori[sz]e)\w*\(|\b(require|verify|check|ensure)_\w*(auth|user|token|perm|role|login|admin|signature|access)\w*\()")
AUTH_DECORATOR = re.compile(r"(?i)(dependencies\s*=|login_required|auth|permission|protected|require)")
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
    files = [*tree(root), *_manifests_above(root)]
    for req in (p for p in files if p.match("requirements*.txt")):
        for line in req.read_text(errors="ignore").splitlines():
            line = line.split("#")[0].strip()
            if line and not line.startswith("-"):
                names.add(_norm(re.split(r"[\s<>=!~\[;]", line)[0]))
    for pp in (p for p in files if p.name == "pyproject.toml"):
        try:
            data = tomllib.loads(pp.read_text())
        except (tomllib.TOMLDecodeError, OSError):
            continue
        deps = list(data.get("project", {}).get("dependencies", []))
        for extra in data.get("project", {}).get("optional-dependencies", {}).values():
            deps += extra
        for group in data.get("dependency-groups", {}).values():
            deps += [d for d in group if isinstance(d, str)]
        names |= {_norm(n) for n in data.get("tool", {}).get("poetry", {}).get("dependencies", {})}
        names |= {_norm(re.split(r"[\s<>=!~\[;]", d)[0]) for d in deps}
    return names


def _manifests_above(root: Path) -> list[Path]:
    """Manifests between the scanned folder and the top of its repository: `scan src` needs the one beside src."""
    here = root.resolve()
    top = next((d for d in [here, *here.parents] if (d / ".git").exists()), here)
    above = [d for d in here.parents if d == top or top in d.parents]
    return [p for d in above for p in [d / "pyproject.toml", *d.glob("requirements*.txt")] if p.is_file()]


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def local_modules(root: Path) -> set[str]:
    # Through tree(), so a virtualenv in the folder doesn't make every installed package look local.
    files = [p for p in tree(root) if p.suffix == ".py"]
    return {p.stem for p in files} | {d.name for p in files for d in p.relative_to(root).parents if d.name}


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
            parsed = ast.parse(text)
        except SyntaxError:
            continue
        lines = text.splitlines()
        guarded = _guarded_routers(parsed)
        for node in ast.walk(parsed):
            if isinstance(node, ast.Import | ast.ImportFrom):
                out += _imports(root, path, node, lines, declared, local, stdlib, reported)
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                out += _write_route(root, path, node, lines, guarded)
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
    return redact(lines[n - 1]).strip()[:200] if 0 < n <= len(lines) else ""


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


def _guarded_routers(module: ast.Module) -> set[str]:
    """Names of routers and apps that check sign-in for every route on them."""
    names: set[str] = set()
    for node in ast.walk(module):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            deps = next((kw.value for kw in node.value.keywords if kw.arg == "dependencies"), None)
            if deps is not None and AUTH_DEPENDENCY.search(ast.unparse(deps)):
                names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for dec in node.decorator_list:  # Flask: @bp.before_request
                if (isinstance(dec, ast.Attribute) and dec.attr == "before_request" and isinstance(dec.value, ast.Name)
                        and AUTH_TYPE.search(node.name + ast.unparse(node))):
                    names.add(dec.value.id)
    return names


def _authenticated(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
    return bool(
        AUTH_DEPENDENCY.search(ast.unparse(fn.args))
        or any(AUTH_PARAM.match(a.arg) for a in args)
        or any(a.annotation is not None and AUTH_TYPE.search(ast.unparse(a.annotation)) for a in args)
        or any(AUTH_IN_BODY.search(ast.unparse(stmt)) for stmt in fn.body)
    )


def _write_route(root: Path, path: Path, fn: ast.FunctionDef | ast.AsyncFunctionDef,
                 lines: list[str], guarded: set[str]) -> list[Finding]:
    route = next((d for d in fn.decorator_list if _decorator_method(d)), None)
    if route is None:
        return []
    method = _decorator_method(route) or ""
    deco_src = " ".join(ast.unparse(d) for d in fn.decorator_list)
    if PUBLIC_ROUTE.search(fn.name) or PUBLIC_ROUTE.search(deco_src):
        return []
    on = route.func.value if isinstance(route, ast.Call) and isinstance(route.func, ast.Attribute) else None
    if isinstance(on, ast.Name) and on.id in guarded:
        return []
    others = " ".join(ast.unparse(d) for d in fn.decorator_list if d is not route)
    if AUTH_DECORATOR.search(others) or AUTH_DEPENDENCY.search(ast.unparse(route)) or _authenticated(fn):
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
                rel(root, path), n, redact(line).strip()[:200],
                "A comment says a security step was left out. Assistants often write these notes "
                "and the code ships without the step.",
                "Do the step the comment describes, or open a ticket and link it here.",
                "CWE-1068", ["ai"]))
    return out
