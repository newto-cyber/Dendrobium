# Changelog

## [0.2.0] - 2026-12-11

### Nmap Integration for Deeper Scanning
- Added auto-detected Nmap NSE integration (`ssl-enum-ciphers`, `ssl-cert`, `ssl-dh-params`, `http-methods`, and TCP port 80 exposure checks alongside HTTPS port 443).
- Upgraded baseline TLS checks (`CRYP-WEAK-TLS-PROTOCOL`, `CRYP-WEAK-CIPHER`, `CRYP-CERT-VALIDATION`) with exhaustive cipher enumeration, weak signature (`MD5`/`SHA-1`), and key-size (< 2048-bit RSA / < 256-bit EC) detection, while falling back to native Python checks when Nmap is absent.
- Added automatic `+script` prefixing on non-standard HTTP/HTTPS ports so Nmap runs reliably against custom/local ports.
- Added 3 curated Nmap checks (`CRYP-WEAK-DH-PARAMS`, `CONF-HTTP-METHODS`, `CRYP-EXPOSED-HTTP-PORT`) compiled offline into `technical_cwe_db.json` and `mappings.json` with OWASP ASVS 4.0.3, PCI-DSS 4.0.1, and ISO/IEC 27001:2022 coverage.

### OWASP ZAP Headless Daemon Improvements
- Added automatic headless OWASP ZAP daemon management (`ManagedZapDaemon`) for `-f` full scans: when no ZAP daemon is reachable, Dendrobium locates `zap.bat`/`zap.sh`, binds a free `127.0.0.1` port, generates a one-time API key, boots ZAP headlessly, runs the scan, and shuts the temporary daemon down cleanly afterward.
- Preserved manual/remote ZAP support with local `config.xml` auto-discovery, fallback port probing (`8080`, `8081`, `8090`), Windows DPAPI / `0600` credential storage (`--save-zap-key`, `--clear-zap-key`), and interactive auth retry.

### CLI & Configuration
- Added `--nmap`, `--no-nmap`, `--nmap-bin`, `--nmap-timeout`, `--nmap-scripts`, `--no-nmap-port-check`, `--zap-bin`, and `--no-zap-autostart` flags.
- Added matching `nmap` and `zap` settings in `dendrobium.json` and `DENDROBIUM_*` environment variables.

### Documentation, Reports & Tests
- Credited Nmap in `README.md` and organized exported Markdown findings reports under `findings-reports/`.
- Expanded automated unit test suite to 67 tests.

## [0.1.0] - 2026-12-05
- Initial release with 15 passive OWASP WSTG v4.2 baseline checks, OWASP ZAP full active scan integration, MITRE CWE v5.0 normalization, on-demand compliance scoring (OWASP ASVS 4.0.3, PCI-DSS 4.0.1, ISO/IEC 27001:2022), JSON/Markdown exports, and standalone Windows/Linux release builds.
