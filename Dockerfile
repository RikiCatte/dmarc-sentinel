FROM python:3.12-slim

# maxminddb reads the offline GeoLite2 country database used in alert messages
RUN pip install --no-cache-dir "maxminddb>=2.6"

ENV PYTHONPATH=/app
WORKDIR /app
COPY src/dmarc_sentinel/ dmarc_sentinel/

ENTRYPOINT ["python", "-m", "dmarc_sentinel"]