FROM python:3.12-slim
ENV HOME=/data PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 STUDIO_CONFIG=/run/secrets/workspaces STUDIO_DATA=/data
WORKDIR /app
COPY requirements-hosted.txt .
RUN pip install --no-cache-dir -r requirements-hosted.txt && mkdir -p /data/.apisentry-studio && chown -R 10001:10001 /data
COPY remote_collector.py restore_fixture.py recovery.py bridge.py studio_capture.py hosted.py review_gateway.py monitor.py operations.py index.html ./
USER 10001:10001
CMD ["uvicorn","hosted:create_app","--factory","--host","0.0.0.0","--port","8080","--workers","1","--no-access-log"]
