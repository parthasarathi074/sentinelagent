FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY pyproject.toml README.md requirements-kafka.txt ./
COPY src ./src
COPY scripts ./scripts
COPY config ./config
COPY configs ./configs
COPY policies ./policies

RUN pip install --no-cache-dir -e ".[kafka,graph]"

EXPOSE 8765

CMD ["python", "scripts/run_audited_runtime.py", "--host", "0.0.0.0", "--port", "8765"]
