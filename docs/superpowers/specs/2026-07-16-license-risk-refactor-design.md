# License Risk Report Refactor Design

**Date:** 2026-07-16  
**Project:** get_library_risk  
**Task:** Refactor `get_all_library_risk_fast_parallel.py` to focus on license risk analysis

## Overview

Refactor the existing vulnerability-focused library risk scanner to focus exclusively on license risk. Remove all safe-versions, next-safe-version, and vulnerability severity logic. Output a consolidated JSON file per application with license information, plus a CSV with one-line-per-license format for easy analysis.

## Requirements

### Functional Requirements

1. **SBOM Retrieval**: Continue fetching CycloneDX SBOMs from Veracode API for each application
2. **License Extraction**: For each component in the SBOM, fetch associated licenses via the Veracode libraries API
3. **JSON Output**: Create a JSON file per application in a `license_risk` folder containing:
   - Component name
   - BOM reference (bom-ref)
   - Current version
   - Array of licenses with id, name, and risk level
4. **CSV Output**: Generate a consolidated CSV with one row per component-license pair for cross-app analysis
5. **Parallel Processing**: Maintain concurrent fetching using ThreadPoolExecutor (8 workers)
6. **Logging**: Continue robust error handling and logging

### Data Structure

**JSON Format** (`license_risk/{app_name}_{date}.json`):
```json
{
  "components": [
    {
      "component": "lodash",
      "ref": "pkg:npm/lodash@4.17.21",
      "current_version": "4.17.21",
      "licenses": [
        {
          "id": "MIT",
          "name": "MIT License",
          "risk": "LOW"
        }
      ]
    }
  ]
}
```

**CSV Format** (`veracode_components_{date}.csv`):
- App Profile Name
- Component Name
- Component Version
- License ID
- License Name
- License Risk

Each component-license combination becomes one CSV row. A component with three licenses appears on three rows.

### Non-Functional Requirements

1. **Performance**: Process all applications in parallel, respecting API rate limits
2. **Reliability**: Graceful handling of missing SBOMs or license data
3. **Output**: All files packaged in timestamped ZIP archive

## Removals

The following code/functionality will be removed:

- `safe_versions()` function (API call to component-activity endpoint)
- `next_safe()` function (version comparison logic)
- `highest_severity()` function (severity ranking logic)
- `vuln_refs()` function (vulnerability extraction)
- Vulnerability processing in `process_app()` (vuln_map building, severity calculation)
- CSV fields: "Safe Versions", "Next Safe Version", "Highest Severity in the Component"
- `safe_root` directory and safe_versions JSON output

## Implementation Changes

### Modified Functions

#### `process_app(guid, date_str, sbom_root, license_risk_root)`

**Input changes:**
- Replace `safe_root` parameter with `license_risk_root`

**Processing flow:**
1. Fetch app details and SBOM
2. Save SBOM to `sbom_root` (unchanged)
3. For each component in SBOM:
   - Extract component name, bom-ref, current version
   - Fetch licenses via `libraries(ref)` API
   - Build component object with license array
4. Write JSON to `license_risk_root/{app_name}_{date}.json`
5. For each license in each component, append one CSV row to global `csv_rows`

**Error handling:**
- If license fetch fails, log and continue with empty licenses array
- If SBOM fetch fails, skip app (unchanged behavior)

#### `main()`

**Directory changes:**
- Replace `safe_root = os.path.join(base, "safe_versions")` with `license_risk_root = os.path.join(base, "license_risk")`
- Create `license_risk_root` directory

**CSV generation changes:**
- Update header row to: ["App Profile Name", "Component Name", "Component Version", "License ID", "License Name", "License Risk"]
- When building CSV rows: iterate through each license in each component
- Each license → one CSV row with component info replicated

**Task parameter changes:**
- Change tuple from `(guid, date_str, sbom_root, safe_root)` to `(guid, date_str, sbom_root, license_risk_root)`

### Removed Code

- Delete `safe_versions()` function entirely
- Delete `next_safe()` function entirely
- Delete `highest_severity()` function entirely
- Delete `vuln_refs()` function entirely
- Remove vuln_map logic from `process_app()`
- Remove vulnerability-based filtering from component iteration

### Maintained Functions

- `sanitize()` — unchanged
- `api_get()` — unchanged
- `list_guids()` — unchanged
- `details()` — unchanged
- `app_name()` — unchanged
- `fetch_sbom()` — unchanged
- `libraries()` — unchanged (already fetches licenses)
- `current_ver()` — unchanged

## Data Flow

```
list_guids()
    ↓
for each guid:
  details(guid) → app metadata
  fetch_sbom(guid) → CycloneDX SBOM
  for each component in SBOM:
    libraries(ref) → licenses array
    build component object
  write JSON to license_risk/{app_name}.json
  append CSV rows (one per license)
  ↓
write consolidated CSV
write ZIP archive
```

## Testing Strategy

Manual verification:
1. Run script against test/sample applications
2. Verify JSON files in `license_risk` folder contain expected structure
3. Verify CSV has one row per component-license pair
4. Spot-check license data accuracy
5. Verify no safe_versions or vulnerability data in outputs

## Error Handling

- Missing SBOM: log and skip app
- Missing license data: log warning, proceed with empty licenses array
- API failures: retry with exponential backoff (unchanged)
- Network timeouts: caught by existing retry logic

## Deliverables

1. Modified `get_all_library_risk_fast_parallel.py`
2. Design documentation (this file)
