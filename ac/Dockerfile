FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*

COPY openssl/ /ac/openssl/
COPY scripts/ /ac/scripts/
RUN sed -i 's/\r$//' /ac/openssl/* /ac/scripts/* \
    && chmod +x /ac/scripts/* \
    && mkdir -p /ac/dados /ac/publico /ac/pedidos /ac/proxy

ENV PATH="/ac/scripts:${PATH}"
WORKDIR /ac
CMD ["sleep", "infinity"]
