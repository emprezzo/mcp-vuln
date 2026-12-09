FROM python:3.12-slim

# Run as a non-root user.
RUN useradd --create-home --uid 10001 app
WORKDIR /app

COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir . && mkdir /data && chown app /data

USER app
ENV VULN_MCP_DB=/data/vuln_cache.db
EXPOSE 8000

HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["vuln-mcp", "--host", "0.0.0.0", "--port", "8000"]
