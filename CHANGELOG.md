# Changelog

## 0.2.0 - 2026-12-25

### Fixed

- Logs from OpenSSH 9.8 and later were skipped without any notice, because authentication lines there come from `sshd-session` instead of `sshd`. A brute-force attack in such a log raised no alert and the exit status was 0. The earlier tests used only synthetic `sshd` lines and did not show the gap.
- `message repeated N times: [ ... ]` lines were skipped, so collapsed failures were not counted.

### Added

- `keyboard-interactive` and `keyboard-interactive/pam` attempts, including successful-login correlation. `correlation.auth_method` in the JSON output can now be `keyboard-interactive`; the schema version stays 2.
- A warning on stderr when no line in a non-empty file is recognized.
- Results from real OpenSSH logs, and documented limits for slow attacks and IPv6 address rotation.

## 0.1.5 - 2026-10-08

- Successful-login correlation, JSON Lines schema 2, and the offline HTML report.
