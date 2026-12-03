# Build the React VX.3 console first.
FROM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM mcr.microsoft.com/playwright/python:v1.49.0-jammy

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Force-install Chromium that matches the pip-installed Playwright version.
RUN playwright install chromium

# Copy application code
COPY . .

# Ship the freshly built React console at /v3/.
COPY --from=web /web/dist /app/the_big_brother/gui/static/v3

# Run as a non-root user and give the case database a writable home.
RUN useradd -m -u 10001 bb \
    && mkdir -p /app/data \
    && chown -R bb:bb /app/data /app

USER bb

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v2/health', timeout=4)"

CMD ["python", "-m", "uvicorn", "the_big_brother.gui.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
