FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    CYMBAL_DISABLE_INTERNAL_SCHEDULER=1 \
    CYMBAL_STATE_DIR=/tmp/cymbal_state \
    CYMBAL_REGISTRY_PATH=/app/config/cymbal_registry_v1.json

WORKDIR /app

COPY deploy/cloud_run/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY config/cymbal_registry_v1.json /app/config/cymbal_registry_v1.json
COPY services/control_center/ /app/services/control_center/
COPY services/noise_engine/ /app/services/noise_engine/
COPY services/case_lifecycle/ /app/services/case_lifecycle/

RUN useradd --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /tmp/cymbal_state \
    && chown -R appuser:appuser /app /tmp/cymbal_state

USER appuser
EXPOSE 8080

CMD ["python3", "/app/services/control_center/cymbal_demoverse_control_center.py"]
