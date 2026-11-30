# LogSentinel — University Login & Proxy Security Monitoring System

A menu-driven cybersecurity monitoring and log analysis system developed in **pure standard C (C11)** using only standard C libraries (`stdio.h`, `stdlib.h`, `string.h`, `ctype.h`).

## Project Structure
- `include/logsentinel.h` — Core data structures (`LoginRecord`, `ProxyRecord`, `SecurityAlert`, `MonitoringStats`) and APIs
- `src/main.c` — Menu-driven CLI + `--demo` instant full-report mode
- `src/parser.c` — CSV log file ingestion (`fopen` / `fgets`) and time-window parsing
- `src/detector.c` — Brute-force (`5 failures / 10 min`), password-spray IP, multi-IP, off-hours, and library/campus proxy detectors
- `src/report.c` — Terminal dashboard tables, alert cards, and `security_report.txt` exporter
- `data/login_logs.txt` & `data/proxy_logs.txt` — Simulated UPES campus authentication and proxy records
- `tests/test_suite.c` — Automated unit & integration tests
- `.vscode/` — Preconfigured VS Code build tasks and debugger launch configs

## Quick Start in VS Code / Terminal
```bash
make all      # Build ./logsentinel
make demo     # Run full non-interactive demo & export security_report.txt
make run      # Launch interactive menu-driven mode
make test     # Run unit & integration tests
```
