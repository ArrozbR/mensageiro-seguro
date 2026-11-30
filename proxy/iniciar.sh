#!/bin/sh
set -eu

arquivos="/proxy/servidor.pem /proxy/servidor.key /publico/cadeia.pem /publico/lcr.pem"

for f in $arquivos; do
    while [ ! -s "$f" ]; do
        echo "[proxy] aguardando $f (rode 'docker compose exec ac inicializar')"
        sleep 3
    done
done

mkdir -p /run/segredos
printf '%s\n' "${SENHA_CHAVE_SERVIDOR:?defina SENHA_CHAVE_SERVIDOR no .env}" > /run/segredos/senha_servidor
printf 'proxy_set_header X-Proxy-Token "%s";\n' "${TOKEN_PROXY:?defina TOKEN_PROXY no .env}" > /run/segredos/token_proxy.conf
chmod 600 /run/segredos/senha_servidor /run/segredos/token_proxy.conf

assinatura() {
    cat $arquivos | cksum
}

nginx -t
nginx -g 'daemon off;' &
pid=$!
atual="$(assinatura)"

while kill -0 "$pid" 2>/dev/null; do
    sleep 2
    nova="$(assinatura)"
    if [ "$nova" != "$atual" ]; then
        atual="$nova"
        if nginx -t 2>/dev/null; then
            nginx -s reload
            echo "[proxy] certificados ou LCR alterados: configuração recarregada"
        fi
    fi
done
