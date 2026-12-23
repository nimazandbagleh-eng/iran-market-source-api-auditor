from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

CONFIG_PATH = Path("sources.json")
OUT_DIR = Path("audit_output")
STATE_PATH = OUT_DIR / "state.json"

CHECKERS: dict[str, Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]] = {}


def register_checker(name: str):
    def decorator(fn: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]):
        CHECKERS[name] = fn
        return fn
    return decorator


@dataclass
class AuditRecord:
    id: str
    name: str
    layer: str
    checker: str
    status_code: int = 0
    reachable: bool = False
    latency_ms: int = 0
    fingerprint: str = ""
    changed_since_last: bool = False
    meta: dict[str, Any] = field(default_factory=dict)
    error: str = ""


def _request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: int = 20,
    retries: int = 2,
) -> tuple[int, dict[str, str], bytes, int, str]:
    req_headers = {
        "User-Agent": "Mozilla/5.0 (compatible; IranFinanceSourceAudit/2.0)",
        "Accept": "*/*",
    }
    if headers:
        req_headers.update(headers)

    last_err = ""
    for attempt in range(retries + 1):
        t0 = time.perf_counter()
        req = urllib.request.Request(url, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                latency = int((time.perf_counter() - t0) * 1000)
                body = b"" if method == "HEAD" else resp.read(262144)
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, hdrs, body, latency, ""
        except urllib.error.HTTPError as e:
            latency = int((time.perf_counter() - t0) * 1000)
            hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
            return e.code, hdrs, b"", latency, f"HTTP {e.code}: {e.reason}"
        except Exception as e:
            latency = int((time.perf_counter() - t0) * 1000)
            last_err = f"{type(e).__name__}: {e}"
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    return 0, {}, b"", 0, last_err


@register_checker("http_probe")
def check_http_probe(src: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    method = src.get("method", "GET")
    code, hdrs, body, latency, err = _request(
        src["url"],
        method=method,
        timeout=cfg.get("timeout_sec", 20),
        retries=cfg.get("retries", 2),
    )
    expected = set(src.get("expected_statuses", [200]))
    content_type = hdrs.get("content-type", "")
    fp_src = f"{code}|{content_type}|{hdrs.get('etag','')}|{hdrs.get('last-modified','')}|{len(body)}"
    fp = hashlib.sha256(fp_src.encode()).hexdigest()[:16]
    return {
        "status_code": code,
        "reachable": code in expected,
        "latency_ms": latency,
        "fingerprint": fp,
        "meta": {
            "url": src["url"],
            "content_type": content_type,
            "etag": hdrs.get("etag"),
            "last_modified": hdrs.get("last-modified"),
        },
        "error": err if code not in expected else "",
    }


@register_checker("file_headers")
def check_file_headers(src: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    return check_http_probe({**src, "method": "HEAD"}, cfg)


@register_checker("github_repo")
def check_github_repo(src: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    repo = src["repo"]
    url = f"https://api.github.com/repos/{repo}"
    headers = {"Accept": "application/vnd.github+json"}
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    code, _, body, latency, err = _request(
        url,
        method="GET",
        headers=headers,
        timeout=cfg.get("timeout_sec", 20),
        retries=cfg.get("retries", 2),
    )
    if code != 200 or not body:
        return {"status_code": code, "reachable": False, "latency_ms": latency, "fingerprint": "", "meta": {"repo": repo}, "error": err}

    payload = json.loads(body.decode("utf-8", errors="replace"))
    pushed_at = payload.get("pushed_at", "")
    license_id = (payload.get("license") or {}).get("spdx_id")
    fp = hashlib.sha256(f"{pushed_at}|{payload.get('archived')}|{license_id}".encode()).hexdigest()[:16]
    return {
        "status_code": code,
        "reachable": True,
        "latency_ms": latency,
        "fingerprint": fp,
        "meta": {
            "repo": repo,
            "pushed_at": pushed_at,
            "archived": payload.get("archived"),
            "license": license_id,
            "stars": payload.get("stargazers_count"),
        },
        "error": "",
    }


@register_checker("hf_dataset")
def check_hf_dataset(src: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    ds = src["dataset"]
    url = f"https://huggingface.co/api/datasets/{ds}"
    code, _, body, latency, err = _request(
        url,
        method="GET",
        timeout=cfg.get("timeout_sec", 20),
        retries=cfg.get("retries", 2),
    )
    if code != 200 or not body:
        return {"status_code": code, "reachable": False, "latency_ms": latency, "fingerprint": "", "meta": {"dataset": ds}, "error": err}

    payload = json.loads(body.decode("utf-8", errors="replace"))
    last_mod = payload.get("lastModified", "")
    lic = (payload.get("cardData") or {}).get("license")
    fp = hashlib.sha256(f"{last_mod}|{lic}|{payload.get('downloads')}".encode()).hexdigest()[:16]
    return {
        "status_code": code,
        "reachable": True,
        "latency_ms": latency,
        "fingerprint": fp,
        "meta": {
            "dataset": ds,
            "last_modified": last_mod,
            "license": lic,
            "downloads": payload.get("downloads"),
        },
        "error": "",
    }


def run_audit(config_path: Path = CONFIG_PATH) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    prev_state: dict[str, Any] = json.loads(STATE_PATH.read_text(encoding="utf-8")) if STATE_PATH.exists() else {}

    records: list[AuditRecord] = []
    next_state: dict[str, Any] = {}

    for src in cfg.get("sources", []):
        checker_name = src["checker"]
        checker_fn = CHECKERS.get(checker_name)
        if not checker_fn:
            records.append(AuditRecord(src["id"], src["name"], src["layer"], checker_name, error="Unknown checker"))
            continue

        raw = checker_fn(src, cfg)
        old = prev_state.get(src["id"], {})
        changed = bool(old.get("fingerprint")) and raw.get("fingerprint") not in ("", old.get("fingerprint"))

        rec = AuditRecord(
            id=src["id"],
            name=src["name"],
            layer=src["layer"],
            checker=checker_name,
            status_code=raw.get("status_code", 0),
            reachable=raw.get("reachable", False),
            latency_ms=raw.get("latency_ms", 0),
            fingerprint=raw.get("fingerprint", ""),
            changed_since_last=changed,
            meta=raw.get("meta", {}),
            error=raw.get("error", ""),
        )
        records.append(rec)
        next_state[src["id"]] = {
            "fingerprint": rec.fingerprint,
            "status_code": rec.status_code,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    STATE_PATH.write_text(json.dumps(next_state, ensure_ascii=False, indent=2), encoding="utf-8")

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    json_report = {
        "generated_at": stamp,
        "results": [r.__dict__ for r in records],
    }
    (OUT_DIR / "latest.json").write_text(json.dumps(json_report, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        f"# گزارش بررسی API و خروجی منابع ({stamp})",
        "",
        "| منبع | لایه | Checker | HTTP | دسترس | تاخیر (ms) | تغییر از قبل | وضعیت/خطا |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |",
    ]
    for r in records:
        lines.append(
            f"| {r.name} | `{r.layer}` | `{r.checker}` | {r.status_code} | "
            f"{'بله' if r.reachable else 'خیر'} | {r.latency_ms} | "
            f"{'بله' if r.changed_since_last else 'خیر'} | {r.error or 'OK'} |"
        )
    (OUT_DIR / "latest.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    run_audit()
