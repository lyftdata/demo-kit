FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
LABEL org.opencontainers.image.description="Demo record store: a demo system-of-record, not a LyftData component"
WORKDIR /app
COPY --chmod=0644 record_store.py .
RUN mkdir -p /data && chown 65532:65532 /data
USER 65532:65532
ENTRYPOINT ["python", "-I", "/app/record_store.py"]
