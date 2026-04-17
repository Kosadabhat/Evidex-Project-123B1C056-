"""Static API/UI permissions-matrix checks for backend dependencies and frontend ProtectedRoute roles."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT_DIR / "backend" / "contracts" / "local_permissions_matrix.json"

ALL_PROTECTED_ROUTE_ROLES = {
    "admin",
    "investigator",
    "auditor",
    "compliance_officer",
}

DEPENDENCY_ROLE_MAP = {
    "require_admin": {"admin"},
    "require_investigator": {"admin", "investigator"},
    "require_auditor": {"admin", "auditor", "compliance_officer"},
    "get_current_user": {"admin", "investigator", "auditor", "compliance_officer", "user"},
}

BACKEND_DECORATOR_PATTERN = re.compile(r"@router\.(get|post|put|patch|delete)\(\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
CURRENT_USER_DEP_PATTERN = re.compile(r"current_user\s*:[^=]*=\s*Depends\((\w+)\)")
REQUIRE_ROLE_ALIAS_PATTERN = re.compile(r"(\w+)\s*=\s*require_role\(\s*\[([^\]]+)\]\s*\)")


def _normalize_path(raw_path: str) -> str:
    path = raw_path.strip()
    if not path.startswith("/"):
        path = f"/{path}"

    path = path.split("?", 1)[0]
    path = re.sub(r"\{[^}]+\}", "{}", path)
    path = re.sub(r"//+", "/", path)

    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]

    return path


def _route_join(prefix: str, route_path: str) -> str:
    if route_path == "":
        full = prefix
    elif route_path.startswith("/"):
        full = f"{prefix}{route_path}"
    else:
        full = f"{prefix}/{route_path}"
    return _normalize_path(full)


def _parse_roles(raw: str) -> set[str]:
    return {match for match in re.findall(r"[\"']([^\"']+)[\"']", raw)}


def _extract_require_role_aliases(text: str) -> dict[str, set[str]]:
    aliases: dict[str, set[str]] = {}
    for alias, roles_raw in REQUIRE_ROLE_ALIAS_PATTERN.findall(text):
        aliases[alias] = _parse_roles(roles_raw)
    return aliases


def _parse_backend_endpoints(backend_file: Path, prefix: str) -> dict[tuple[str, str], str | None]:
    lines = backend_file.read_text(encoding="utf-8").splitlines()
    endpoints: dict[tuple[str, str], str | None] = {}

    index = 0
    while index < len(lines):
        line = lines[index].strip()
        decorator_match = BACKEND_DECORATOR_PATTERN.match(line)
        if not decorator_match:
            index += 1
            continue

        method, route_path = decorator_match.groups()

        probe = index + 1
        while probe < len(lines) and "def " not in lines[probe] and "async def " not in lines[probe]:
            probe += 1

        if probe >= len(lines):
            index += 1
            continue

        signature_lines = [lines[probe].strip()]
        while probe < len(lines) and not lines[probe].strip().endswith("):"):
            probe += 1
            if probe < len(lines):
                signature_lines.append(lines[probe].strip())

        signature = " ".join(signature_lines)
        dep_match = CURRENT_USER_DEP_PATTERN.search(signature)
        dependency = dep_match.group(1) if dep_match else None

        endpoint = (method.upper(), _route_join(prefix, route_path))
        endpoints[endpoint] = dependency
        index = probe + 1

    return endpoints


def _parse_frontend_protected_routes(frontend_file: Path) -> dict[str, set[str]]:
    lines = frontend_file.read_text(encoding="utf-8").splitlines()
    routes: dict[str, set[str]] = {}

    index = 0
    while index < len(lines):
        line = lines[index]
        if "<Route" not in line:
            index += 1
            continue

        block_lines = [line]
        end = index
        while end < len(lines) and "/>" not in lines[end]:
            end += 1
            if end < len(lines):
                block_lines.append(lines[end])

        block = "\n".join(block_lines)
        path_match = re.search(r"path=\"([^\"]+)\"", block)
        if path_match and "<ProtectedRoute" in block:
            path = _normalize_path(path_match.group(1))
            roles_match = re.search(r"allowedRoles=\{\[([^\]]+)\]\}", block, re.DOTALL)
            if roles_match:
                roles = _parse_roles(roles_match.group(1))
            else:
                roles = set(ALL_PROTECTED_ROUTE_ROLES)
            routes[path] = roles

        index = end + 1

    return routes


def _load_manifest(manifest_path: Path) -> dict:
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Permissions manifest must be a JSON object")
    return raw


def validate_permissions_manifest(manifest_path: Path | None = None) -> list[str]:
    manifest = _load_manifest(manifest_path or MANIFEST_PATH)
    backend_contracts = manifest.get("backend_permissions", [])
    frontend_contracts = manifest.get("frontend_permissions", [])

    errors: list[str] = []

    backend_cache: dict[tuple[Path, str], dict[tuple[str, str], str | None]] = {}
    backend_alias_cache: dict[Path, dict[str, set[str]]] = {}
    frontend_cache: dict[Path, dict[str, set[str]]] = {}

    for contract in backend_contracts:
        backend_file = ROOT_DIR / str(contract["backend_file"])
        prefix = str(contract["prefix"])
        if not backend_file.exists():
            errors.append(f"[{contract['name']}] missing backend file: {backend_file}")
            continue

        cache_key = (backend_file, prefix)
        if cache_key not in backend_cache:
            backend_cache[cache_key] = _parse_backend_endpoints(backend_file, prefix)
        if backend_file not in backend_alias_cache:
            backend_alias_cache[backend_file] = _extract_require_role_aliases(
                backend_file.read_text(encoding="utf-8")
            )

        endpoint_key = (
            str(contract["method"]).upper(),
            _route_join(prefix, str(contract["path"])),
        )
        found_dependency = backend_cache[cache_key].get(endpoint_key)

        if found_dependency is None:
            errors.append(
                f"[{contract['name']}] endpoint not found or current_user dependency missing: "
                f"{endpoint_key[0]} {endpoint_key[1]}"
            )
            continue

        expected_dependency = str(contract["expected_dependency"])
        if found_dependency != expected_dependency:
            errors.append(
                f"[{contract['name']}] dependency mismatch: expected {expected_dependency}, found {found_dependency}"
            )
            continue

        role_map = dict(DEPENDENCY_ROLE_MAP)
        role_map.update(backend_alias_cache[backend_file])

        resolved_roles = role_map.get(found_dependency)
        if resolved_roles is None:
            errors.append(
                f"[{contract['name']}] no role mapping found for dependency '{found_dependency}'"
            )
            continue

        expected_roles = set(contract.get("expected_roles", []))
        if resolved_roles != expected_roles:
            errors.append(
                f"[{contract['name']}] role mismatch: expected {sorted(expected_roles)}, "
                f"resolved {sorted(resolved_roles)}"
            )

    for contract in frontend_contracts:
        frontend_file = ROOT_DIR / str(contract["frontend_file"])
        if not frontend_file.exists():
            errors.append(f"[{contract['name']}] missing frontend file: {frontend_file}")
            continue

        if frontend_file not in frontend_cache:
            frontend_cache[frontend_file] = _parse_frontend_protected_routes(frontend_file)

        path = _normalize_path(str(contract["path"]))
        found_roles = frontend_cache[frontend_file].get(path)
        if found_roles is None:
            errors.append(f"[{contract['name']}] protected route not found: {path}")
            continue

        expected_roles = set(contract.get("expected_roles", []))
        if found_roles != expected_roles:
            errors.append(
                f"[{contract['name']}] frontend role mismatch: expected {sorted(expected_roles)}, "
                f"found {sorted(found_roles)}"
            )

    return errors


def main() -> int:
    errors = validate_permissions_manifest()
    if errors:
        print("Permissions matrix check failed:")
        for error in errors:
            print(f"- {error}")
        return 1

    print("Permissions matrix check passed for local manifest.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
