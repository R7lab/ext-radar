FROM python:3.12-slim

LABEL io.modelcontextprotocol.server.name="io.github.R7lab/ext-radar" \
      org.opencontainers.image.title="EXT-Radar MCP Server" \
      org.opencontainers.image.description="Chrome Extension MV3 CRX manifest.json security auditor, 311M-install census & enterprise policy CI gate MCP server" \
      org.opencontainers.image.url="https://r7ai.xyz/ext" \
      org.opencontainers.image.source="https://github.com/R7lab/ext-radar" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

COPY LICENSE app_extension_store.py ext_radar.py /app/
COPY data/ /app/data/

RUN useradd --system --no-create-home --uid 10001 appuser && \
    chown -R 10001:10001 /app

USER 10001:10001

ENTRYPOINT ["python3", "ext_radar.py", "--stdio"]
CMD []
