# Wrapper image: the upstream parse-dmarc image is distroless (no shell, no
# Python), so the IMAP startup gate runs on python:3.12-slim next to the
# static Go binary copied out of the upstream image.
FROM dmarcguard/parse-dmarc:v1.7.3 AS upstream

FROM python:3.12-slim

COPY --from=upstream /app/parse-dmarc /app/parse-dmarc
COPY scripts/parse-dmarc-gate.py /app/parse-dmarc-gate.py

# Defaults as in the upstream image
ENV PARSE_DMARC_CONFIG=/app/config.json \
    DATABASE_PATH=/data/parse-dmarc.db \
    SERVER_HOST=0.0.0.0

# Same unprivileged uid as the upstream image (bind-mounted /data stays writable)
USER 65532

ENTRYPOINT ["python", "/app/parse-dmarc-gate.py"]
