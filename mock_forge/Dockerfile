FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ELF_FORGE_TOKEN=elf-mock-token-demo-only

WORKDIR /app

RUN groupadd --system forge && useradd --system --gid forge forge

COPY mock_forge/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY mock_forge /app/mock_forge
RUN chown -R forge:forge /app

USER forge

EXPOSE 8080

HEALTHCHECK --interval=5s --timeout=3s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"

CMD ["uvicorn", "mock_forge.app:app", "--host", "0.0.0.0", "--port", "8080"]
