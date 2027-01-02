# syntax=docker/dockerfile:1.6
FROM python:3.15-slim-bookworm
WORKDIR /app
COPY examples/content-gen/tools/main.py /app/main.py
LABEL org.opencontainers.image.title="content-gen-tools (mock)"
LABEL org.opencontainers.image.description="Mock generative-AI tools for the content-gen demo bundle"
USER 65532:65532
EXPOSE 18091
ENTRYPOINT ["python3", "/app/main.py"]
CMD ["-listen=:18091"]
