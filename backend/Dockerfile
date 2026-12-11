FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    STORAGE_BACKEND=local \
    LOCAL_STORAGE_ROOT=/var/lib/trustvault/private_storage

WORKDIR /app

# Create non-root user and private storage directory
RUN addgroup --system trustvault && \
    adduser --system --ingroup trustvault trustvault && \
    mkdir -p /var/lib/trustvault/private_storage && \
    chown -R trustvault:trustvault /var/lib/trustvault

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=trustvault:trustvault . .

USER trustvault

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
