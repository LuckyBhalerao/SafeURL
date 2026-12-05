# SafeURL - Production Multi-Architecture Dockerfile
FROM python:3.11-slim

# Set working directory & environment variables
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8001 \
    MPLCONFIGDIR=/tmp/matplotlib

# Install system dependencies (libgomp1 is required for LightGBM OpenMP support)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libgomp1 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency definition and install Python packages
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy application code, pre-trained ML model, and static dashboard assets
COPY backend/ ./backend/
COPY dashboard/ ./dashboard/
COPY extension/ ./extension/
COPY SafeURL-Chrome-Extension.zip .

# Ensure non-root user execution for security
RUN useradd -m -u 1000 safeurl && \
    chown -R safeurl:safeurl /app
USER safeurl

# Expose service port
EXPOSE 8001

# Health check to ensure API is responding
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:${PORT}/health || exit 1

# Launch FastAPI with Uvicorn
CMD ["sh", "-c", "uvicorn backend.api:app --host 0.0.0.0 --port ${PORT}"]
