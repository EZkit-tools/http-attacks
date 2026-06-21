FROM python:3.12-slim

LABEL maintainer="EZ"
LABEL org.opencontainers.image.source="https://github.com/EZkit-tools/http-attacks"
LABEL org.opencontainers.image.description="http-attacks — An EZkit security tool"

# Install common security tool dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap curl wget dnsutils whois openssl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt 2>/dev/null || true

COPY src/ ./src/
COPY run.sh .
RUN chmod +x run.sh



ENTRYPOINT ["python3", "src/http_bypass.py"]
