# Dendrobium

An automated web security and compliance scanner that translates technical vulnerabilities into compliance gaps and calculates an overall compliance readiness score for a target web application.

## Architecture

Dendrobium separates vulnerability testing from regulatory mapping using a three-layer pipeline:

1. **Testing Engine (OWASP WSTG + Nmap + OWASP ZAP):**
   - **Baseline Scan (`-b`):** Passive, lightweight checks mapped to `WSTG-INFO`, `WSTG-CONF`, and passive `WSTG-CRYP` (security headers, TLS configuration, cookie flags, exposed server banners), plus auto-detected Nmap NSE checks (`ssl-enum-ciphers`, `ssl-cert`, `ssl-dh-params`, `http-methods`, port 80 exposure).
   - **Full Scan (`-f`):** Active testing via OWASP ZAP integration mapped to `WSTG-INPV`, `WSTG-ATHN`, and `WSTG-SESS`, combined with baseline checks.
2. **Normalized Findings (MITRE CWE Core):**
   - Every finding from native checks, Nmap, or ZAP alerts is normalized to a Common Weakness Enumeration (CWE) ID using the compiled MITRE CWE v5.0 graph (weaknesses, groupings, and OWASP Top 10 / CWE Top 25 views) and a unified Finding JSON schema (`wstg_id`, `cwe_id`, `status`, `severity`, `evidence`, `remediation`).
3. **Compliance Mapper (On-Demand via CWE + OpenCRE):**
   - Compliance scoring is optional and only executed when requested (`-c` / `--compliance`).
   - Resolves findings across normalized CWE hierarchies and OWASP OpenCRE WSTG/CWE crosswalks (`mappings.json`) against:
     - **OWASP ASVS 4.0.3** (Level 1 / Level 2 / Level 3)
     - **PCI-DSS v4.0.1** (Requirements 2, 3, 4, 6, 7, 8, and 10)
     - **ISO/IEC 27001:2022** (Annex A controls)

## Project Structure

| Directory | Purpose |
| :--- | :--- |
| [`scans/`](https://github.com/newto-cyber/Dendrobium/tree/main/scans) | Saved scan JSON artifacts for historical compliance evaluation. |
| [`findings-reports/`](https://github.com/newto-cyber/Dendrobium/tree/main/findings-reports) | Exported Markdown and JSON findings reports. |
| [`src/dendrobium/`](https://github.com/newto-cyber/Dendrobium/tree/main/src/dendrobium) | Core Python package and CLI entrypoint (`cli.py`). |
| [`src/dendrobium/config/`](https://github.com/newto-cyber/Dendrobium/tree/main/src/dendrobium/config) | Layered settings loader (`default_settings.json`, `dendrobium.json`, env, CLI). |
| [`src/dendrobium/models/`](https://github.com/newto-cyber/Dendrobium/tree/main/src/dendrobium/models) | Normalized schemas (`Finding`, `ScanMetadata`, `ScanArtifact`). |
| [`src/dendrobium/scanner/`](https://github.com/newto-cyber/Dendrobium/tree/main/src/dendrobium/scanner) | Scan orchestration engine (`runner.py`). |
| [`src/dendrobium/scanner/baseline/`](https://github.com/newto-cyber/Dendrobium/tree/main/src/dendrobium/scanner/baseline) | Passive WSTG checks (`headers.py`, `tls.py`, `cookies.py`). |
| [`src/dendrobium/scanner/nmap/`](https://github.com/newto-cyber/Dendrobium/tree/main/src/dendrobium/scanner/nmap) | Optional Layer 4, deep TLS cipher/DH/cert, and HTTP methods scanner (`client.py`, `normalizer.py`). |
| [`src/dendrobium/scanner/zap/`](https://github.com/newto-cyber/Dendrobium/tree/main/src/dendrobium/scanner/zap) | OWASP ZAP active client and CWE alert normalizer. |
| [`src/dendrobium/compliance/`](https://github.com/newto-cyber/Dendrobium/tree/main/src/dendrobium/compliance) | On-demand compliance readiness evaluator. |
| [`src/dendrobium/compliance/data/`](https://github.com/newto-cyber/Dendrobium/tree/main/src/dendrobium/compliance/data) | Static CWE-to-framework mapping dictionary (`mappings.json`). |
| [`src/dendrobium/storage/`](https://github.com/newto-cyber/Dendrobium/tree/main/src/dendrobium/storage) | Scan artifact persistence, `--latest` lookup, and `--history` listing. |
| [`src/dendrobium/reporting/`](https://github.com/newto-cyber/Dendrobium/tree/main/src/dendrobium/reporting) | Console (`-v`) output and JSON/Markdown file exporters (`-o`). |
| [`tests/`](https://github.com/newto-cyber/Dendrobium/tree/main/tests) | Unit test suite across CLI, scanner, normalizer, compliance, and storage layers. |

## CLI Usage

Flags can be combined for single-command workflows or used independently to review saved scans.

### Flags

| Flag | Long Option | Description |
| :--- | :--- | :--- |
| `-b` | `--baseline` | Run passive baseline WSTG scan and save scan artifact. |
| `-f` | `--full` | Run full active scan (OWASP ZAP + baseline) and save scan artifact. |
| `-c` | `--compliance` | Calculate compliance readiness score. Combines with `-b`/`-f` or targets a saved scan. |
| `-v` | `--verbose` | Print detailed evidence, headers, and remediation steps. |
| `-o` | `--output <path>` | Export report to a file (JSON or Markdown). |
| `-V` | `--version` | Show Dendrobium version. |
| | `--config <path>` | Path to a settings JSON file (auto-loads `./dendrobium.json` when present). |
| | `--framework <name>` | Scope compliance scoring (`all`, `asvs`, `pci-dss`, `iso27001`). Default: `all`. |
| | `--latest` | Target the most recent saved scan when running `-c`. |
| | `--history` | List previously saved scans (`scan_id`, timestamp, target, mode). |
| | `--check-env` | Detect/refresh host OS & Linux distro profile and check Nmap / OWASP ZAP installation. |
| | `--zap-url <url>` | Optional external/Docker OWASP ZAP daemon URL for `-f` mode (default: managed headless ZAP). |
| | `--zap-api-key <key>` | Optional OWASP ZAP API key for external `--zap-url` daemons. |
| | `--zap-bin <path>` | Override path to the local OWASP ZAP launcher (`zap.bat` / `zap.sh`) for `-f` mode. |
| | `--nmap` | Require Nmap for deep TLS, HTTP methods, and exposed port checks during `-b`/`-f`. |
| | `--no-nmap` | Disable Nmap and run native Python passive checks only. |
| | `--nmap-bin <path>` | Override path to the Nmap executable. |
| | `--nmap-timeout <seconds>` | Override Nmap scan timeout in seconds. |
| | `--nmap-scripts <scripts>` | Comma-separated Nmap NSE scripts to run. |
| | `--no-nmap-port-check` | Skip probing TCP port 80 when scanning HTTPS port 443. |

### Configuration (`dendrobium.json`)

All timeouts, redirect caps, HSTS thresholds, Nmap mode/scripts, ZAP daemon options, and storage paths are configurable via `dendrobium.json` (or `--config <path>`) and `DENDROBIUM_*` environment variables (in precedence order: packaged defaults < `dendrobium.json` < `DENDROBIUM_*` env vars < CLI flags). On first run, Dendrobium detects the host OS (and Linux `/etc/os-release` distro/package manager), checks whether Nmap and OWASP ZAP are installed with OS-specific install commands if missing, and saves the profile to a user-local state file (`%LOCALAPPDATA%\Dendrobium\environment.json` on Windows, `$XDG_STATE_HOME/dendrobium/environment.json` or `~/.local/state/dendrobium/environment.json` on Linux, or `DENDROBIUM_STATE_DIR`). Run `dendrobium --check-env` anytime to re-check tool availability. When `nmap.mode` is `"auto"` (default) and Nmap is installed, `-b` and `-f` runs also execute `ssl-enum-ciphers`, `ssl-cert`, `ssl-dh-params`, `http-methods`, and TCP port 80 exposure checks, automatically falling back to native Python checks when Nmap is absent. By default (`zap.base_url: ""`), `-f` mode launches a temporary headless OWASP ZAP `-daemon` (`zap.bat` / `zap.sh`) on `127.0.0.1` with a one-time API key and shuts it down cleanly after scanning.

### OWASP ZAP Daemon Setup (for `-f` Full Scan)

By default, `dendrobium -f` manages a headless local OWASP ZAP daemon automatically—no manual GUI setup or API key configuration is required. To scan against a remote or Docker ZAP daemon instead, pass `--zap-url` (and `--zap-api-key` if enabled):

```bash
docker run -d -u zap -p 8080:8080 ghcr.io/zaproxy/zaproxy:stable zap.sh -daemon -host 0.0.0.0 -port 8080 -config api.disablekey=true -config api.addrs.addr.name=.* -config api.addrs.addr.regex=true
```

### Examples

Run a scan without compliance scoring:

```bash
dendrobium -b https://example.com
dendrobium -f https://example.com
dendrobium -bv https://example.com
```

Run a new scan and immediately generate a compliance score:

```bash
dendrobium -bc https://example.com
dendrobium -fc https://example.com
dendrobium -fcv https://example.com --framework pci-dss
```

Review compliance against older saved scans:

```bash
dendrobium --history
dendrobium -c 20261204-005800-a1b2c3
dendrobium -c --latest
dendrobium -cv 20261204-005800-a1b2c3 --framework asvs
```

## Scan Persistence Format

Every `-b` or `-f` run persists a self-contained JSON scan artifact (e.g., `scans/<timestamp>_<scan_id>.json`) so historical scans can be re-evaluated at any time without re-scanning the target.

```json
{
  "schema_version": "1.0",
  "scan_metadata": {
    "scan_id": "20261204-005800-a1b2c3",
    "target": "https://example.com",
    "scan_mode": "baseline",
    "timestamp_utc": "2026-12-04T00:58:00Z",
    "checks_executed": ["WSTG-CONF-07", "WSTG-CRYP-01", "WSTG-SESS-02"]
  },
  "findings": [
    {
      "wstg_id": "WSTG-CONF-07",
      "cwe_id": "CWE-319",
      "title": "Missing Strict-Transport-Security Header",
      "status": "fail",
      "severity": "medium",
      "source": "native",
      "evidence": "HSTS header absent on HTTPS response",
      "remediation": "Add Strict-Transport-Security header with max-age >= 31536000"
    }
  ]
}
```

Storing `checks_executed` alongside CWE-normalized `findings` ensures the compliance mapper distinguishes between passed, failed, and untested controls (such as active checks omitted during a baseline scan) and allows older scans to be scored against updated framework mappings.

## Releases & Verification

Tagged releases (`v*`) publish prebuilt binaries and Python packages on the [GitHub Releases](https://github.com/newto-cyber/Dendrobium/releases) page:

- `dendrobium-windows-x64.exe` — Standalone Windows x64 executable
- `dendrobium-linux-x64.tar.gz` — Standalone Linux x64 archive
- Python `.whl` / `.tar.gz` distributions and `SHA256SUMS.txt`

Before any release is published, CI/CD runs Ruff security linting (`S` rules), `pip-audit` dependency auditing, Trivy vulnerability/secret/misconfiguration scans, isolated binary smoke tests (verifying bundled JSON data and Markdown export), ClamAV malware scanning plus Trivy scanning on all built executables and archives, and GitHub artifact build provenance attestation.

Verify downloaded release assets before running them:

```bash
# Linux: verify checksum and GitHub build provenance attestation
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify dendrobium-linux-x64.tar.gz --owner newto-cyber
```

```powershell
# Windows PowerShell: inspect file hash against SHA256SUMS.txt and verify provenance
Get-FileHash .\dendrobium-windows-x64.exe -Algorithm SHA256
gh attestation verify .\dendrobium-windows-x64.exe --owner newto-cyber
```

## MVP Scope (v1.0)

- 10-15 high-signal, automatable WSTG checks across `WSTG-CONF`, `WSTG-CRYP`, `WSTG-SESS`, and `WSTG-INPV`.
- Unified Finding JSON schema and local scan history storage.
- Static `mappings.json` dictionary for weighted pass/fail readiness scoring across OWASP ASVS, PCI-DSS v4.0, and ISO/IEC 27001.

## Tools & Standards

- **Language & Runtime:** [Python](https://www.python.org/) CLI with JSON-based scan storage and compliance mapping (`mappings.json`).
- **Network & TLS Inspection:** [Nmap (Network Mapper)](https://nmap.org/) ([GitHub](https://github.com/nmap/nmap)) — used via NSE scripts for deep TLS cipher/certificate/DH auditing, HTTP method checks, and port exposure detection.
- **Active Scanning Engine:** [OWASP ZAP (Zed Attack Proxy)](https://www.zaproxy.org/) ([GitHub](https://github.com/zaproxy/zaproxy)) — used in Full Scan (`-f`) mode for automated vulnerability discovery and metadata/CWE ingestion.
- **Testing Methodology:** [OWASP Web Security Testing Guide (WSTG)](https://owasp.org/www-project-web-security-testing-guide/) — provides the structured testing checklist for both passive baseline and active full scans.
- **Weakness Normalization & Crosswalk:** [MITRE CWE](https://cwe.mitre.org/) and [OWASP OpenCRE](https://www.opencre.org/) — offline-compiled CWE v5.0 weakness/grouping hierarchies, Views, and CRE crosswalks normalize findings and bridge WSTG/CWE checks to compliance controls.
- **Compliance Frameworks:** [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/), PCI-DSS v4.0.1, and ISO/IEC 27001:2022.
