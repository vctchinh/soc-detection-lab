FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/soc-console
WORKDIR /app
COPY soc-console/requirements.txt /app/requirements.txt
RUN --mount=type=bind,source=soc-console,target=/build/console \
    if [ -d /build/console/.wheelhouse ]; then \
        pip install --no-cache-dir --no-index --find-links=/build/console/.wheelhouse -r /app/requirements.txt; \
    else \
        pip install --no-cache-dir -r /app/requirements.txt; \
    fi \
    && groupadd --gid 1000 console \
    && useradd --uid 1000 --gid 1000 --no-create-home console \
    && install -d -o console -g console -m 0700 /data
COPY soc-console/app /app/soc-console/app
COPY ml/deploy/deploy_assets.py /app/ml/deploy/deploy_assets.py
COPY ml/deploy/lab/holdout_eval.py /app/ml/deploy/lab/holdout_eval.py
COPY ml/src/siem_ml_v2/__init__.py ml/src/siem_ml_v2/ait_behavior_metrics.py /app/ml/src/siem_ml_v2/
COPY wazuh/rules/local_rules.xml /app/wazuh/rules/local_rules.xml

USER console
EXPOSE 8080
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080", "--ssl-keyfile", "/run/soc/tls/server.key", "--ssl-certfile", "/run/soc/tls/server.crt", "--no-access-log", "--no-proxy-headers", "--workers", "1"]
