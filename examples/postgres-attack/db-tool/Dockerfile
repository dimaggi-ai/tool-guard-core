FROM python:3.10-slim-bookworm
WORKDIR /app
RUN pip install --no-cache-dir "psycopg[binary]"
COPY main.py /app/main.py
USER 65532:65532
EXPOSE 18080
ENTRYPOINT ["python3", "/app/main.py"]
