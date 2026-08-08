# ─────────────────────────────────────────────────────
# CyberRakshak Backend - GCP Cloud Run Dockerfile
# ─────────────────────────────────────────────────────
# This builds a production-ready container for Google Cloud Run.
# Brain 1 (Static Analysis) works fully in cloud.
# Brain 2 (Dynamic Analysis) is disabled (requires Android emulator).
# Brain 3 (LLM) requires Ollama or cloud LLM API configuration.
# ─────────────────────────────────────────────────────

FROM python:3.11-slim

# Install system dependencies
# - openjdk-17: Required by apktool for APK decompilation (Brain 3)
# - curl: For health checks
RUN apt-get update && apt-get install -y --no-install-recommends \
    openjdk-17-jre-headless \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy requirements first (for Docker layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY app.py .
COPY static_engine.py .
COPY dynamic_engine.py .
COPY llm_engine.py .
COPY apktool.jar .

# Copy ML models
COPY models/ models/

# Create uploads directory
RUN mkdir -p uploads

# Copy jadx if present (optional, for Java/Kotlin decompilation)
COPY jadx/ jadx/

# Set environment variables for cloud mode
ENV FLASK_ENV=production
ENV PORT=8080
ENV PYTHONUNBUFFERED=1

# GCP Cloud Run expects the service to listen on PORT env var
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD curl -f http://localhost:8080/api/health || exit 1

# Run with gunicorn for production (better than Flask dev server)
# - workers: 2 (Cloud Run typically allocates 1-2 vCPUs)
# - timeout: 600s (APK analysis can take several minutes)
# - keep-alive: 5s (for SSE streaming connections)
CMD exec gunicorn \
    --bind :$PORT \
    --workers 2 \
    --timeout 600 \
    --keep-alive 5 \
    --worker-class gthread \
    --threads 4 \
    app:app
