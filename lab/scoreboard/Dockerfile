FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV DATA_DIR=/data PYTHONUNBUFFERED=1 WEB_WORKERS=4 WEB_THREADS=8
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=8s --retries=4 --start-period=20s \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=6)"]
# A worker that hangs for 60 s is replaced by gunicorn; each worker is also renewed now and then so memory cannot creep up.
CMD ["sh", "-c", "exec gunicorn --preload -w $WEB_WORKERS --threads $WEB_THREADS --worker-tmp-dir /dev/shm --timeout 60 --graceful-timeout 20 --keep-alive 75 --backlog 4096 --max-requests 50000 --max-requests-jitter 10000 -b 0.0.0.0:8000 --access-logfile - app:app"]
