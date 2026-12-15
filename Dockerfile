FROM --platform=linux/amd64 node:24.22.1-bookworm-slim AS frontend-builder
WORKDIR /frontend
COPY src/frontend/package.json src/frontend/package-lock.json ./
RUN npm ci
COPY src/frontend/ ./
RUN npm run build

FROM --platform=linux/amd64 python:3.14-slim-bookworm AS backend-builder
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
ENV PYTHONPATH=/opt/fwmigrate/lib/python3.14/site-packages
WORKDIR /build
RUN apt-get update \
    && apt-get install -y --no-install-recommends g++ \
    && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md ./
RUN python -c "import subprocess, sys, tomllib; deps = tomllib.loads(open('pyproject.toml', 'rb').read())['project']['dependencies']; subprocess.check_call([sys.executable, '-m', 'pip', 'install', '--no-cache-dir', '--prefix=/opt/fwmigrate', *deps])"
COPY gunicorn.conf.py ./gunicorn.conf.py
COPY src/fwmigrate/ ./src/fwmigrate/
COPY scripts/build/ ./scripts/build/
RUN python -m pip install --no-cache-dir --no-deps --prefix=/opt/fwmigrate . \
    && SITE_PACKAGES="$(python -c "import sysconfig; print(sysconfig.get_path('purelib', vars={'base': '/opt/fwmigrate', 'platbase': '/opt/fwmigrate'}))")" \
    && python scripts/build/build_native_exts.py --output-root "$SITE_PACKAGES/fwmigrate" \
    && python scripts/build/verify_native_runtime.py --install-root "$SITE_PACKAGES"

FROM --platform=linux/amd64 python:3.14-slim-bookworm AS runtime
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/opt/fwmigrate/lib/python3.14/site-packages \
    PATH=/opt/fwmigrate/bin:$PATH \
    FWMIGRATE_NATIVE_MODE=required \
    FWMIGRATE_WEB_MODE=public \
    FWMIGRATE_FRONTEND_DIST_DIR=/opt/fwmigrate/frontend/dist
RUN apt-get update \
    && apt-get install -y --no-install-recommends libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home fwmigrate
COPY --from=backend-builder /opt/fwmigrate/lib/python3.14/site-packages/ /opt/fwmigrate/lib/python3.14/site-packages/
COPY --from=backend-builder /build/scripts/ /opt/fwmigrate/scripts/
COPY --from=backend-builder /build/gunicorn.conf.py /opt/fwmigrate/gunicorn.conf.py
COPY --from=frontend-builder /frontend/dist/ /opt/fwmigrate/frontend/dist/
WORKDIR /opt/fwmigrate
USER 10001:10001
EXPOSE 10000
CMD ["sh", "-c", "python /opt/fwmigrate/scripts/build/verify_native_runtime.py --install-root /opt/fwmigrate/lib/python3.14/site-packages && exec python -m gunicorn -c /opt/fwmigrate/gunicorn.conf.py --bind 0.0.0.0:${PORT:-10000} --timeout 120 'fwmigrate.web:create_app()'"]
