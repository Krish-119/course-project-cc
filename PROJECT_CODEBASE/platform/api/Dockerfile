FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/platform

COPY platform/shared/requirements-platform.txt /tmp/requirements-platform.txt
RUN pip install --no-cache-dir -r /tmp/requirements-platform.txt

COPY contracts /app/contracts
COPY knowledge /app/knowledge
COPY platform/shared /app/platform/shared
COPY platform/api /app/platform/api
COPY platform/context /app/platform/context
COPY platform/worker /app/platform/worker
COPY platform/ranking /app/platform/ranking
COPY platform/policy /app/platform/policy
COPY platform/verifier /app/platform/verifier
COPY experiments/results /app/experiments/results
COPY reports/final_deliverables/phase_b_ml_benchmark.json /app/reports/final_deliverables/phase_b_ml_benchmark.json
COPY artifacts/external_imports/aiops_offline_training_results_v1/IMPORT_MANIFEST.json /app/artifacts/external_imports/aiops_offline_training_results_v1/IMPORT_MANIFEST.json

RUN useradd --create-home --uid 10001 aiops && mkdir -p /app/data/bundles && chown -R aiops:aiops /app
USER aiops

EXPOSE 8000
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
