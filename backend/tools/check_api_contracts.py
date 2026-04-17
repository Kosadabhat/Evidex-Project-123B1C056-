"""Static local API contract checks between frontend API client calls and backend route decorators."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable

ROOT_DIR = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT_DIR / "backend" / "contracts" / "local_api_contracts.json"

FRONTEND_CALL_PATTERN = re.compile(
    r"axiosInstance\.(get|post|put|patch|delete)\s*(?:<[^>]+>)?\(\s*([\"'`])([^\"'`]+)\2",
    re.IGNORECASE,
)

BACKEND_ROUTE_PATTERN = re.compile(
    r"@router\.(get|post|put|patch|delete)\(\s*[\"']([^\"']*)[\"']",
    re.IGNORECASE,
)


def _normalize_path(raw_path: str) -> str:
    path = raw_path.strip()
    if not path.startswith("/"):
        path = f"/{path}"

    # Ignore query strings in contract path matching.
    path = path.split("?", 1)[0]
    path = re.sub(r"\$\{[^}]+\}", "{}", path)
    path = re.sub(r"\{[^}]+\}", "{}", path)
    path = re.sub(r"\{\}$", "", path)
    path = re.sub(r"/\{\}$", "", path)
    path = re.sub(r"//+", "/", path)

    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]

    return path


def _parse_frontend_calls(frontend_file: Path) -> set[tuple[str, str]]:
    text = frontend_file.read_text(encoding="utf-8")
    calls: set[tuple[str, str]] = set()

    for method, _quote, path in FRONTEND_CALL_PATTERN.findall(text):
        normalized_path = _normalize_path(path)
        calls.add((method.upper(), normalized_path))

    return calls


def _route_join(prefix: str, route_path: str) -> str:
    if route_path == "":
        full = prefix
    elif route_path.startswith("/"):
        full = f"{prefix}{route_path}"
    else:
        full = f"{prefix}/{route_path}"
    return _normalize_path(full)


def _parse_backend_routes(backend_file: Path, prefix: str) -> set[tuple[str, str]]:
    text = backend_file.read_text(encoding="utf-8")
    routes: set[tuple[str, str]] = set()

    for method, route_path in BACKEND_ROUTE_PATTERN.findall(text):
        routes.add((method.upper(), _route_join(prefix, route_path)))

    return routes


def _validate_contract_entry(
    contract: dict,
    frontend_calls: set[tuple[str, str]],
    backend_routes: set[tuple[str, str]],
) -> list[str]:
    errors: list[str] = []

    method = str(contract["method"]).upper()
    expected_path = _normalize_path(str(contract["path"]))
    endpoint = (method, expected_path)

    if endpoint not in frontend_calls:
        errors.append(
            f"[{contract['name']}] frontend missing {method} {expected_path}"
        )

    if endpoint not in backend_routes:
        errors.append(
            f"[{contract['name']}] backend missing {method} {expected_path}"
        )

    return errors


def _load_manifest(manifest_path: Path) -> list[dict]:
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    contracts = raw.get("contracts")
    if not isinstance(contracts, list):
        raise ValueError("Contract manifest must contain a 'contracts' list.")
    return contracts


def _get_file_pairs(contracts: Iterable[dict]) -> set[tuple[Path, Path]]:
    pairs: set[tuple[Path, Path]] = set()
    for contract in contracts:
        frontend_file = ROOT_DIR / str(contract["frontend_file"])
        backend_file = ROOT_DIR / str(contract["backend_file"])
        pairs.add((frontend_file, backend_file))
    return pairs


def validate_contract_manifest(manifest_path: Path | None = None) -> list[str]:
    manifest = manifest_path or MANIFEST_PATH
    contracts = _load_manifest(manifest)

    errors: list[str] = []

    frontend_calls_by_file: dict[Path, set[tuple[str, str]]] = {}
    backend_routes_by_file: dict[Path, set[tuple[str, str]]] = {}

    for frontend_file, backend_file in _get_file_pairs(contracts):
        if not frontend_file.exists():
            errors.append(f"Missing frontend file: {frontend_file}")
            continue
        if not backend_file.exists():
            errors.append(f"Missing backend file: {backend_file}")
            continue

        frontend_calls_by_file[frontend_file] = _parse_frontend_calls(frontend_file)

        if "zero_trust.py" in backend_file.name:
            prefix = "/zero-trust"
        elif "alerts.py" in backend_file.name:
            prefix = "/alerts"
        elif "cases.py" in backend_file.name:
            prefix = "/cases"
        else:
            raise ValueError(f"Unsupported backend API file for contracts: {backend_file}")

        backend_routes_by_file[backend_file] = _parse_backend_routes(backend_file, prefix)

    for contract in contracts:
        frontend_file = ROOT_DIR / str(contract["frontend_file"])
        backend_file = ROOT_DIR / str(contract["backend_file"])
        if frontend_file not in frontend_calls_by_file or backend_file not in backend_routes_by_file:
            continue

        errors.extend(
            _validate_contract_entry(
                contract,
                frontend_calls_by_file[frontend_file],
                backend_routes_by_file[backend_file],
            )
        )

    return errors


def main() -> int:
    errors = validate_contract_manifest()
    if errors:
        print("API contract check failed:")
        for error in errors:
            print(f"- {error}")
        return 1

    print("API contract check passed for local manifest.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
