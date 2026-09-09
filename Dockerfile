FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    PODS_CONFIG=/data/pods.yaml \
    POD_REGISTRY_DIR=/data/pod_registry \
    SYSTEM_SETTINGS_DIR=/data/system_settings \
    APSTRA_BACKUP_DIR=/data/backups \
    APSTRA_BACKUP_SCHEDULE_FILE=/data/apstra_backup_schedules.json \
    AUDIT_LOG_FILE=/data/audit.log

WORKDIR /app

RUN addgroup --system --gid 10001 app && adduser --system --uid 10001 --ingroup app app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=app:app . ./
RUN mkdir -p /data && chown app:app /data

USER app
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/', timeout=3).read()"

CMD ["python", "app.py"]
