FROM python:3.11-slim

LABEL maintainer="SecEng3N-info"
LABEL description="Passive OSINT Security Intelligence Engine"
LABEL version="1.0.0"

WORKDIR /app

# Install dependencies first (layer cache optimisation)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Create logs directory
RUN mkdir -p logs

# Non-root user for security
RUN useradd -m -u 1000 seceng && chown -R seceng:seceng /app
USER seceng

ENTRYPOINT ["python", "run.py"]
