FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 EW_DATA_DIR=/data
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY static ./static
COPY brokers.yaml deletions.json ca-brokers.json ./

RUN useradd -r -u 10001 ew && mkdir -p /data && chown ew /data
USER ew
VOLUME ["/data"]
EXPOSE 8088

HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import urllib.request,os;r=urllib.request.Request('http://127.0.0.1:8088/');import base64;p=os.environ.get('APP_PASSWORD');p and r.add_header('Authorization','Basic '+base64.b64encode(f\"{os.environ.get('APP_USER','admin')}:{p}\".encode()).decode());urllib.request.urlopen(r,timeout=4)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8088", "--proxy-headers"]
