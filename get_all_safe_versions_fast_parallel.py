#!/usr/bin/env python3
"""
get_all_safe_versions_fast_parallel.py
─────────────────────────────────────
Loops through every application profile and creates an SBOM, a safe-versions JSON,
and a CSV file. All files are created, and everything is packed in a timestamped .zip file.
"""

import json, os, re, shutil, sys, time, threading, logging, csv
from datetime import datetime
from zipfile import ZipFile, ZIP_DEFLATED
from urllib.parse import quote
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import lru_cache

import requests
from packaging import version
from veracode_api_signing.plugin_requests import RequestsAuthPluginVeracodeHMAC

BASE_URL        = "https://api.veracode.com"
PAGE_SIZE       = 200
MAX_WORKERS     = 8
MAX_SBOM_FETCH  = 3
TIMEOUT         = (5, 45)
MAX_RETRIES     = 4
BACKOFF_FACTOR  = 2

session = requests.Session()
session.auth = RequestsAuthPluginVeracodeHMAC()
session.headers["Connection"] = "keep-alive"
sbom_gate = threading.BoundedSemaphore(MAX_SBOM_FETCH)

csv_rows = []
rows_lock = threading.Lock()


def sanitize(txt: str) -> str:
    return re.sub(r'[^a-zA-Z0-9._-]', '_', txt)

def validate_output_path(constructed_path: str, allowed_base: str) -> str:
    abs_path = os.path.abspath(constructed_path)
    abs_base = os.path.abspath(allowed_base)
    if not abs_base.endswith(os.sep):
        abs_base = abs_base + os.sep
    if not abs_path.startswith(abs_base):
        raise ValueError(f"Path traversal detected: {repr(constructed_path)} escapes {repr(allowed_base)}")
    return abs_path

def api_get(url: str):
    delay = 1
    r = None
    for _ in range(MAX_RETRIES):
        try:
            r = session.get(url, timeout=TIMEOUT)
        except requests.RequestException as exc:
            logging.debug(f"Request error {repr(exc)} for {repr(url)}")
            time.sleep(delay); delay *= BACKOFF_FACTOR; continue
        if r.status_code in (429, 502, 503, 504, 524):
            retry_after = int(r.headers.get("Retry-After", "1"))
            logging.debug(f"{repr(r.status_code)} for {repr(url)} – retrying")
            time.sleep(max(retry_after, delay)); delay *= BACKOFF_FACTOR; continue
        if "application/json" not in r.headers.get("Content-Type", ""):
            r.raise_for_status()
            raise RuntimeError(f"Non-JSON response from {url}")
        r.raise_for_status()
        return r
    if r is not None:
        r.raise_for_status()
    raise RuntimeError(f"All retries failed for {url}")

def list_guids() -> list[str]:
    guids = []; page = 0
    while True:
        url = f"{BASE_URL}/appsec/v1/applications?page={page}&size={PAGE_SIZE}&include_deleted=false"
        apps = api_get(url).json().get("_embedded", {}).get("applications", [])
        if not apps: break
        guids += [a["guid"] for a in apps]
        if len(apps) < PAGE_SIZE: break
        page += 1
    return guids

def details(guid: str) -> dict:
    return api_get(f"{BASE_URL}/appsec/v1/applications/{guid}").json()

def app_name(app: dict) -> str:
    return sanitize(app.get("profile", {}).get("name") or app.get("name") or app.get("guid"))[:120]

def fetch_sbom(guid: str):
    try:
        with sbom_gate:
            r = api_get(f"{BASE_URL}/srcclr/sbom/v1/targets/{guid}/cyclonedx?type=application")
    except requests.HTTPError as e:
        if e.response is not None and e.response.status_code == 404:
            logging.debug(f"SBOM 404 for {repr(guid)}")
            return None
        logging.debug(f"SBOM error for {repr(guid)}: {repr(e)}")
        raise
    return r.json()

@lru_cache(maxsize=50_000)
def safe_versions(ref: str):
    try:
        norm = ref.rstrip(":")
        r = api_get(f"{BASE_URL}/srcclr/v3/component-activity/{quote(norm, safe='')}")
        return r.json().get("safe_versions", [])
    except requests.HTTPError as e:
        if e.response is not None and e.response.status_code in (400, 404):
            logging.debug(f"Safe-version 404/400 for {repr(ref)}")
            return []
        logging.debug(f"Safe-version error for {repr(ref)}: {repr(e)}")
        raise

def vuln_refs(sbom: dict):
    return {a["ref"] for v in sbom.get("vulnerabilities", []) for a in v.get("affects", [])}

def current_ver(ref: str) -> str:
    if "::" in ref: return ref.split("::")[1].strip(":")
    if ref.startswith(("maven:", "npm:", "pypi:")):
        parts = [p for p in ref.split(":") if p];  return parts[-1] if parts else ""
    if "@@" in ref: return ref.split("@")[1]
    if "@" in ref:  return ref.split("@")[-1]
    return ""

def normalize_version(v: str) -> str:
    return re.sub(r'(\.RELEASE|\.FINAL|\.GA)$', '', v.strip(), flags=re.IGNORECASE)

def next_safe(cur: str, safe: list[str]) -> str:
    try:
        cur_v = version.parse(normalize_version(cur))
    except Exception:
        return ""
    higher = []
    for v in safe:
        try:
            sv = version.parse(normalize_version(v))
            if sv > cur_v:
                higher.append((sv, v))
        except Exception:
            continue
    return min(higher)[1] if higher else ""

def highest_severity(ratings: list[dict]) -> str:
    scores = [r.get("score") for r in ratings if isinstance(r.get("score"), (int, float))]
    if not scores: return ""
    score = max(scores)
    if score >= 9.0: return "Critical"
    if score >= 7.0: return "High"
    if score >= 4.0: return "Medium"
    if score > 0.0:  return "Low"
    return "Info"

def process_app(args):
    guid, date_str, sbom_root, safe_root = args
    try:
        app = details(guid)
        name = app_name(app)
        sbom = fetch_sbom(guid)
        if sbom is None:
            logging.info(f"{repr(name)} ({repr(guid)}) – no SBOM")
            return f"{name} ({guid}) – no SBOM"
        sbom_path = os.path.join(sbom_root, f"sbom_{name}_{date_str}.json")
        safe_path = os.path.join(safe_root, f"safe_versions_{name}_{date_str}.json")
        safe_sbom_path = validate_output_path(sbom_path, sbom_root)
        with open(safe_sbom_path, "w") as f:
            json.dump(sbom, f, indent=2)

        vrefs = vuln_refs(sbom)
        vuln_map = {}
        for vul in sbom.get("vulnerabilities", []):
            sev = highest_severity(vul.get("ratings", []))
            cve = vul.get("id") or ""
            for aff in vul.get("affects", []):
                r = aff.get("ref")
                if not r: continue
                vuln_map.setdefault(r, []).append(sev)

        results = []
        for comp in sbom.get("components", []):
            ref = comp.get("bom-ref", "")
            if ref not in vrefs: continue
            cur = current_ver(ref)
            try:
                svers = safe_versions(ref)
                nver = next_safe(cur, svers)
            except Exception as ex:
                logging.debug(f"Version handling error for {repr(ref)}: {repr(ex)}")
                svers, nver = [], ""

            all_sev = vuln_map.get(ref, [])
            hi_sev = max(all_sev, key=lambda s: ["Info", "Low", "Medium", "High", "Critical"].index(s)) if all_sev else ""

            results.append({
                "component": comp.get("name", ""), "ref": ref,
                "current_version": cur, "safe_versions": svers,
                "next_safe_version": nver
            })

            with rows_lock:
                csv_rows.append([
                    name,
                    comp.get("name", ""),
                    cur,
                    "; ".join(svers),
                    nver,
                    hi_sev
                ])

        safe_safe_path = validate_output_path(safe_path, safe_root)
        with open(safe_safe_path, "w") as f:
            json.dump(results, f, indent=2)
        logging.info(f"{repr(name)} ({repr(guid)}) – done")
        return f"{name} ({guid}) – done"
    except Exception as exc:
        logging.exception(f"Unhandled error processing {repr(guid)}: {repr(exc)}")
        return f"{guid} – error (see log)"

def main():
    ts_full = datetime.now().strftime("%Y%m%d_%H%M%S")
    date_str = datetime.now().strftime("%Y%m%d")
    base = f"veracode_reports_{ts_full}"
    sbom_root = os.path.join(base, "sboms")
    safe_root = os.path.join(base, "safe_versions")
    validate_output_path(sbom_root, base)
    validate_output_path(safe_root, base)
    os.makedirs(sbom_root, exist_ok=True)
    os.makedirs(safe_root, exist_ok=True)
    os.makedirs("logs", exist_ok=True)

    log_file = os.path.join("logs", f"run_{ts_full}.log")
    logging.basicConfig(filename=log_file, level=logging.DEBUG,
                        format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("urllib3").setLevel(logging.WARNING)

    guids = list_guids()
    if not guids:
        print("No active application profiles found."); return

    tasks = [(g, date_str, sbom_root, safe_root) for g in guids]
    print(f"Processing {len(tasks)} apps with {MAX_WORKERS} workers …")
    logging.info(f"Processing {repr(len(tasks))} apps with {repr(MAX_WORKERS)} workers")

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        for fut in as_completed(pool.submit(process_app, t) for t in tasks):
            msg = fut.result()
            print(" •", msg)
            logging.info(msg)

    csv_path = os.path.join(base, f"veracode_components_{date_str}.csv")
    safe_csv_path = validate_output_path(csv_path, base)
    with open(safe_csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "App Profile Name",
            "Component Name",
            "Component Version (In Use)",
            "Safe Versions",
            "Next Safe Version",
            "Highest Severity in the Component"
        ])
        writer.writerows(sorted(csv_rows, key=lambda r: r[0].lower()))

    zip_path = f"{base}.zip"
    validate_output_path(base, ".")
    with ZipFile(zip_path, "w", ZIP_DEFLATED) as z:
        for root, _, files in os.walk(base):
            for f in files:
                z.write(os.path.join(root, f), os.path.relpath(os.path.join(root, f), base))

    print(f"✔ zip archive created → {base}.zip")
    logging.info(f"zip archive created → {repr(base)}.zip")

if __name__ == "__main__":
    try: main()
    except KeyboardInterrupt:
        print("\n⨯ Interrupted – cleaning up …")
        shutil.rmtree(next((d for d in os.listdir() if d.startswith("veracode_reports_")), ""), ignore_errors=True)
        sys.exit(1)
