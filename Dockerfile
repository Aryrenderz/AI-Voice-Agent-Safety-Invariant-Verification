FROM python:3.12.7-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
COPY tests ./tests
COPY data ./data
COPY Makefile pytest.ini policy.example.json ./
# Default: generate 100k synthetic calls, audit, evaluate, write reports to /app/out
CMD ["python", "-m", "voiceaudit", "run", "--calls", "100000", "--out", "/app/out"]
