FROM python:3.11-slim

WORKDIR /app

# Install system deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy and install Python package
COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
RUN pip install --no-cache-dir -e ".[dev]" || pip install --no-cache-dir -e .

# Copy dashboard and skills
COPY dashboard/ ./dashboard/
COPY skills/ ./skills/

# Create non-root user for security
RUN useradd -m -u 1000 nexus && chown -R nexus:nexus /app
USER nexus

EXPOSE 8000

ENV ORBIT_NEXUS_WEBHOOK_HOST=0.0.0.0
ENV ORBIT_NEXUS_WEBHOOK_PORT=8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:8000/health || exit 1

CMD ["orbit-nexus", "serve", "--host", "0.0.0.0", "--port", "8000"]
