FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=Asia/Shanghai

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 只拷贝运行所需内容：指纹库、前端、配置都打进镜像，服务器端无需额外准备文件
COPY assetlens/ ./assetlens/
COPY web/ ./web/
COPY fingerprints/ ./fingerprints/
COPY config.yaml ./config.yaml

RUN mkdir -p /app/data \
    && addgroup --system --gid 10001 app \
    && adduser --system --uid 10001 --gid 10001 --no-create-home app \
    && chown -R app:app /app

# 扫描只用 TCP connect / HTTP GET，不需要 raw socket 或 root 权限
USER app

VOLUME ["/app/data"]
EXPOSE 8766

# 健康检查同时探 https / http：开了 HTTPS 也不会一直 unhealthy
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["python", "-m", "assetlens.health"]

CMD ["python", "-m", "assetlens", "serve", "--host", "0.0.0.0", "--port", "8766"]
