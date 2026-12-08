# SOC L1 triage agent + AI SOC engineer + Wazuh MCP server, one image.
#
#   docker build -t soc-analyst-l1 .
#   docker run --env-file .env -e DASHBOARD_HOST=0.0.0.0 -e SOC_MCP_HOST=0.0.0.0 \
#       -p 127.0.0.1:5001:5001 -p 127.0.0.1:8765:8765 soc-analyst-l1          # everything (soc.py)
#   docker run -i --rm --env-file .env soc-analyst-l1 python scripts/mcp_server.py   # MCP over stdio
#
# Binding 0.0.0.0 inside the container requires DASHBOARD_TOKEN and SOC_MCP_TOKEN.
#
# Next to the bundled Wazuh stack: wazuh/docker-compose.soc.yml.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MPLBACKEND=Agg

WORKDIR /app

COPY requirements.txt requirements-mcp.txt ./
RUN pip install -r requirements.txt -r requirements-mcp.txt

COPY . .

RUN useradd --system --uid 10001 --home-dir /app soc \
    && mkdir -p /app/data \
    && chown -R soc /app/data
USER soc

# data/ holds approvals, audit + triage logs and the RAG store: mount a volume
# so the dashboard and the MCP server share one Approval Center.
VOLUME ["/app/data"]
EXPOSE 5001 8765

CMD ["python", "soc.py"]
