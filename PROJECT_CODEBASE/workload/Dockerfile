FROM python:3.12-slim

ARG SERVICE_DIR=gateway
ARG SERVICE_PORT=8001

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    SERVICE_DIR=${SERVICE_DIR} \
    SERVICE_PORT=${SERVICE_PORT}

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY common /app/common
COPY ${SERVICE_DIR} /app/service

RUN useradd --create-home --uid 10001 appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE ${SERVICE_PORT}

CMD ["sh", "-c", "uvicorn service.app.main:app --host 0.0.0.0 --port ${SERVICE_PORT} --workers 1 --no-access-log"]
