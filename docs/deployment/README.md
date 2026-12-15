# Deployment Guide

## Container / Web Deployment (`Dockerfile`, `gunicorn.conf.py`, `render.yaml`)

- Multi-stage Docker build:
  1. `frontend-builder` (`node:24.22.1-bookworm-slim`): runs `npm ci && npm run build` inside `src/frontend/`.
  2. `backend-builder` (`python:3.14-slim-bookworm`): installs the `fwmigrate` Python package (`pyproject.toml` restricts discovery under `src/` to `fwmigrate` / `fwmigrate.*` and bundles `analysis/maintenance/lifecycle_data/*.json`), builds native extensions with `scripts/build/build_native_exts.py`, and verifies native exports via `scripts/build/verify_native_runtime.py`.
  3. `runtime`: runs non-root user `10001`, verifies native extensions at container startup, and serves `fwmigrate.web:create_app()` via single-worker Gunicorn with `FWMIGRATE_WEB_MODE=public`.

## Windows Desktop Installer

- Automated CI build & release in `.github/workflows/release-desktop.yml`.
- Local desktop build: `Build Desktop App.bat [fast|release]` for the hybrid Nuitka + PyInstaller backend and Inno Setup 6 installer (`scripts/installer/FirewallMigrationTool.iss`).
