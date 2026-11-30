FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cripto.py mensageiro.py ataques.py ./
COPY testes/ ./testes/
RUN printf '#!/bin/sh\nexec python /app/mensageiro.py "$@"\n' > /usr/local/bin/mensageiro \
    && chmod +x /usr/local/bin/mensageiro \
    && mkdir -p /usuarios /pedidos /servidor-invadido \
    && chown 10001 /servidor-invadido

CMD ["sleep", "infinity"]
