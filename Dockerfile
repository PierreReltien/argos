# Dockerfile for Argos Python Scanner
FROM python:3.11-slim

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV ARGOS_ENVIRONMENT=production

# Install system dependencies
RUN apt-get update && apt-get install -y \
    nmap \
    dnsutils \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy requirements first for better caching
COPY requirements.txt requirements-dev.txt ./

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy source code
COPY src/ ./src/
COPY config/ ./config/

# Create config directory if it doesn't exist
RUN mkdir -p config

# Create default config file
RUN echo '{"debug": false, "environment": "production"}' > config/argos.json

# Create non-root user
RUN useradd --create-home --shell /bin/bash argos
RUN chown -R argos:argos /app
USER argos

# Expose port (if needed for API)
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import sys; sys.path.append('/app/src'); from argos.main import ArgosScannerAPI; import asyncio; asyncio.run(ArgosScannerAPI().get_scanner_status())" || exit 1

# Default command
CMD ["python", "-m", "src.argos.main", "status"]
