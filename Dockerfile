FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
# each tool gets its own environment because their dependencies conflict
RUN pip install --no-cache-dir pipx && export PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin \
 && pipx install semgrep==1.190.0 && pipx install checkov && pipx install detect-secrets==1.5.0
COPY . /src
RUN pip install --no-cache-dir '/src[app]' && rm -rf /src
RUN useradd --create-home gate && mkdir -p /var/cache/scgate && chown gate /var/cache/scgate
USER gate
EXPOSE 8080
CMD ["uvicorn", "scgate.app.server:from_env", "--factory", "--host", "0.0.0.0", "--port", "8080"]
