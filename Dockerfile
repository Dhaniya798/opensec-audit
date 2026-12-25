FROM python:3.12-slim
WORKDIR /app
COPY audit.py live_audit.py policy.py ./
RUN useradd --create-home auditor
USER auditor
ENTRYPOINT ["python", "audit.py"]
