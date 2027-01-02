FROM python:3.10-slim-bookworm
WORKDIR /app
COPY main.py /app/main.py
USER 65532:65532
EXPOSE 18090
ENTRYPOINT ["python3", "/app/main.py"]
