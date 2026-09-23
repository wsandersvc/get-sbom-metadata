#!/usr/bin/env python3
"""
get_all_library_risk_fast_parallel.py
─────────────────────────────────────
Loops through every application profile and creates an SBOM and license risk JSON.
All files are created, and everything is packed in a timestamped .zip file.
"""

import argparse
import json, os, re, shutil, sys, time, threading, logging, csv
from datetime import datetime
from typing import Optional
from zipfile import ZipFile, ZIP_DEFLATED
from urllib.parse import quote
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import lru_cache

import requests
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

def get_app_guid(app_name):
    url = f"https://api.veracode.com/appsec/v1/applications?name={quote(app_name)}"
    apps = api_get(url).json().get("_embedded", {}).get("applications", [])
    if not apps:
        raise ValueError(f"Application with name '{app_name}' not found.")
    return [apps[0]["guid"]]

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
def libraries(ref: str):
    try:
        norm = ref
        r = api_get(f"{BASE_URL}/srcclr/v3/libraries/{quote(norm, safe='')}")
        return r.json().get("licenses", [])
    except requests.HTTPError as e:
        if e.response is not None and e.response.status_code in (400, 404):
            logging.debug(f"Licenses 404/400 for {repr(ref)}")
            return []
        logging.debug(f"Licenses error for {repr(ref)}: {repr(e)}")
        raise

def current_ver(ref: str) -> str:
    if "::" in ref: return ref.split("::")[1].strip(":")
    if ref.startswith(("maven:", "npm:", "pypi:")):
        parts = [p for p in ref.split(":") if p];  return parts[-1] if parts else ""
    if "@@" in ref: return ref.split("@")[1]
    if "@" in ref:  return ref.split("@")[-1]
    return ""


def process_app(args):
    guid, date_str, sbom_root, license_risk_root = args
    try:
        app = details(guid)
        name = app_name(app)
        sbom = fetch_sbom(guid)
        if sbom is None:
            logging.info(f"{repr(name)} ({repr(guid)}) – no SBOM")
            return f"{name} ({guid}) – no SBOM"
        sbom_path = os.path.join(sbom_root, f"sbom_{name}_{date_str}.json")
        license_path = os.path.join(license_risk_root, f"license_risk_{name}_{date_str}.json")
        safe_sbom_path = validate_output_path(sbom_path, sbom_root)
        with open(safe_sbom_path, "w") as f:
            json.dump(sbom, f, indent=2)

        results = []
        for comp in sbom.get("components", []):
            ref = comp.get("bom-ref", "")
            cur = current_ver(ref)
            try:
                lic = libraries(ref)
            except Exception as ex:
                logging.debug(f"License fetch error for {repr(ref)}: {repr(ex)}")
                lic = []

            results.append({
                "component": comp.get("name", ""), "ref": ref,
                "current_version": cur,
                "licenses": lic
            })

            with rows_lock:
                if lic:
                    for license_data in lic:
                        csv_rows.append([
                            name,
                            comp.get("name", ""),
                            cur,
                            license_data.get("id", ""),
                            license_data.get("name", ""),
                            license_data.get("risk", "")
                        ])
                else:
                    csv_rows.append([
                        name,
                        comp.get("name", ""),
                        cur,
                        "",
                        "",
                        ""
                    ])

        safe_license_path = validate_output_path(license_path, license_risk_root)
        with open(safe_license_path, "w") as f:
            json.dump(results, f, indent=2)
        logging.info(f"{repr(name)} ({repr(guid)}) – done")
        return f"{name} ({guid}) – done"
    except Exception as exc:
        logging.exception(f"Unhandled error processing {repr(guid)}: {repr(exc)}")
        return f"{guid} – error (see log)"

def main(appname: Optional[str]):
    ts_full = datetime.now().strftime("%Y%m%d_%H%M%S")
    date_str = datetime.now().strftime("%Y%m%d")
    base = f"veracode_reports_{ts_full}"
    sbom_root = os.path.join(base, "sboms")
    license_risk_root = os.path.join(base, "license_risk")
    validate_output_path(sbom_root, base)
    validate_output_path(license_risk_root, base)
    os.makedirs(sbom_root, exist_ok=True)
    os.makedirs(license_risk_root, exist_ok=True)
    os.makedirs("logs", exist_ok=True)

    log_file = os.path.join("logs", f"run_{ts_full}.log")
    logging.basicConfig(filename=log_file, level=logging.DEBUG,
                        format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("urllib3").setLevel(logging.WARNING)

    guids = list_guids()
    if appname:
        guids = get_app_guid(appname)
        
    if not guids:
        print("No active application profiles found."); return

    tasks = [(g, date_str, sbom_root, license_risk_root) for g in guids]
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
            "Component Version",
            "License ID",
            "License Name",
            "License Risk"
        ])
        writer.writerows(sorted(csv_rows, key=lambda r: r[0].lower()))

    summary_path = os.path.join(base, f"veracode_components_summary_{date_str}.csv")
    safe_summary_path = validate_output_path(summary_path, base)
    summary_data = {}
    for row in csv_rows:
        license_risk = row[5]
        if license_risk and license_risk.strip():
            app_name = row[0]
            summary_data[app_name] = summary_data.get(app_name, 0) + 1

    with open(safe_summary_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["App Profile Name", "Count"])
        writer.writerows(sorted(summary_data.items(), key=lambda x: x[0].lower()))

    zip_path = f"{base}.zip"
    validate_output_path(base, ".")
    with ZipFile(zip_path, "w", ZIP_DEFLATED) as z:
        for root, _, files in os.walk(base):
            for f in files:
                z.write(os.path.join(root, f), os.path.relpath(os.path.join(root, f), base))

    print(f"✔ zip archive created → {base}.zip")
    logging.info(f"zip archive created → {repr(base)}.zip")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("appname", type=str, help='Application Profile Name', nargs='?')
    args = parser.parse_args()

    appname: str = args.appname

    try:
      if not args.appname:
        main(None)
      else:
        main(appname)
    except KeyboardInterrupt:
        print("\n⨯ Interrupted – cleaning up …")
        shutil.rmtree(next((d for d in os.listdir() if d.startswith("veracode_reports_")), ""), ignore_errors=True)
        sys.exit(1)

