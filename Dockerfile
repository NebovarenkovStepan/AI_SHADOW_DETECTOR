FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --system --gid 10001 ai-icap \
    && useradd --system --uid 10001 --gid 10001 \
       --home-dir /nonexistent --shell /usr/sbin/nologin ai-icap

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN python -m pip install --requirement /app/requirements.txt

# Vendored Linux wheel keeps Brotli request decoding reproducible and avoids
# disabling TLS verification inside the build environment.
COPY vendor/brotli-1.2.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl /tmp/
RUN python -m pip install --no-index \
    /tmp/brotli-1.2.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl \
    && rm /tmp/brotli-1.2.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl

COPY src /app/src
COPY scripts/export_domain_regex.py /app/scripts/export_domain_regex.py
COPY scripts/icap_healthcheck.py /app/scripts/icap_healthcheck.py
COPY scripts/icap_smoke_test.py /app/scripts/icap_smoke_test.py

RUN mkdir -p /etc/AI_Proxy/logs /etc/AI_Proxy/acl /etc/AI_Proxy/files \
    && chown -R 10001:10001 /etc/AI_Proxy

USER 10001:10001

EXPOSE 1344 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "/app/scripts/icap_healthcheck.py", "--host", "127.0.0.1", "--port", "1344"]

ENTRYPOINT ["python", "/app/src/main.py"]
CMD ["--config", "/etc/AI_Proxy/config.yaml"]
