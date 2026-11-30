# Roteiro do vídeo — Mensageiro Seguro (10 a 15 min)

Antes de gravar: Docker Desktop aberto, terminal com fonte grande (zoom 150%+), pasta do projeto
aberta. Rode uma vez `docker compose down -v` para começar do zero. Os comandos funcionam no
PowerShell; o `testar.sh` roda no Git Bash.

Atalho para digitar menos no PowerShell:

```powershell
function m { docker compose exec cliente mensageiro @args }
```

---

## 1. Apresentação (até 1 min)

Fala: nome, matrícula, "mensageiro com cifragem de ponta a ponta para a Rede Cerrado Saúde, servidor
não confiável".

```powershell
code docker-compose.yml   # ou cat docker-compose.yml
```

Mostrar: 4 serviços; `servidor` só com `expose` (sem `ports`); `proxy` com `8443:8443` e alias
`mensageiro.lab`; volumes nomeados.

## 2. Subida do ambiente

```powershell
docker compose up -d --build
docker compose ps
```

Fala: só o proxy publica porta; o proxy fica aguardando o certificado da AC.

## 3. AC

```powershell
docker compose exec ac criar_raiz
docker compose exec ac criar_intermediaria
docker compose exec ac emitir_servidor
```

Fala: raiz P-384 usada só agora, intermediária P-256 com `pathlen:0`, servidor com SAN
`mensageiro.lab` e 90 dias. Chaves das ACs cifradas com senha do `.env`.

(Os certificados de usuário só existem depois do passo 5 — mostre o `openssl x509 -text` lá.)

## 4. HTTPS e mTLS

```powershell
m curl --sem-certificado /chaves
docker compose exec cliente sh -c "openssl s_client -connect mensageiro.lab:8443 -servername mensageiro.lab -CAfile /publico/raiz.pem </dev/null 2>&1 | grep -E 'depth|New,|Verify return'"
```

Fala: sem certificado → HTTP 400; TLS 1.3; cadeia com três níveis (depth 2 = raiz, 1 = intermediária,
0 = servidor). O acesso **com** certificado aparece no passo 5.

## 5. Registro dos usuários

```powershell
m registrar alice
docker compose exec ac emitir alice
m -u alice publicar
m registrar bruno
docker compose exec ac emitir bruno
m -u bruno publicar
m registrar eva
docker compose exec ac emitir eva
m -u eva publicar
```

Mostrar o certificado de usuário e o acesso com certificado:

```powershell
docker compose exec ac openssl x509 -in /ac/pedidos/alice.pem -noout -text
m -u alice curl /eu
```

Fala: `CA:FALSE`, `clientAuth`, e-mail no SAN; curl com o certificado de Alice → HTTP 200.

Mostrar o cofre cifrado (nada legível):

```powershell
docker compose exec cliente sh -c "head -c 128 /usuarios/alice/cofre.bin | od -An -c"
docker compose exec -e SENHA_ALICE=errada cliente mensageiro -u alice diretorio
m -u alice diretorio
```

Fala: scrypt n=2^15 + AES-256-GCM com o nome do usuário como AAD; senha errada dá erro genérico;
diretório com as impressões digitais.

## 6. Troca de mensagens

```powershell
m -u alice enviar bruno "Laudo 1001 - Maria S.: hemoglobina 13,5 g/dL"
docker compose exec servidor sh -c "cat /dados/caixas/bruno/*.json"
m -u bruno receber
m -u bruno enviar alice "Recebido, obrigado."
m -u alice receber
```

Fala no envelope: cabeçalho legível (o servidor precisa rotear), mas autenticado como AAD; chave
efêmera e sal; texto não aparece; assinatura Ed25519.

## 7. Ataques

```powershell
m -u eva atacar todos
```

Comentar cada linha `BLOQUEADO`:

- `sem-certificado` / `ac-falsa`: o proxy só aceita certificados da nossa AC.
- `publicar-como-bruno`: o servidor compara o id do pacote com o CN do mTLS.
- `ler-servidor`: servidor invadido só vê envelopes cifrados.
- `adulterar`: assinatura cobre cabeçalho, nonce e cifrado; o GCM é a segunda barreira.
- `redirecionar`: verificação 1 (destinatário) e assinatura do cabeçalho.
- `repetir`: registro local de ids.
- `falsificar`: API barra pelo certificado; injetado direto, a assinatura não confere com a chave de Alice.
- `trocar-chave`: fixação no primeiro uso → alerta.

## 8. Revogação

```powershell
docker compose exec ac listar
docker compose exec ac revogar <SERIAL_DA_EVA>
docker compose logs proxy --tail 3
m -u eva atacar revogado
```

Fala: nova LCR publicada, proxy recarrega sozinho, Eva cai no handshake (HTTP 400) e o cliente de
Alice também recusa o pacote dela.

## 9. Testes automatizados (Git Bash)

```bash
./testar.sh
```

Fala: recria tudo do zero e termina com "Resultado: 53 de 53 testes aprovados".

## 10. Código

Abrir `cliente/cripto.py`:

- `montar_envelope`: X25519 efêmera → `exchange` → HKDF com `mensageiro-v1|de|para` → cabeçalho
  canônico como AAD → AES-256-GCM → zera a chave → assina com Ed25519.
- `abrir_envelope`: as 6 verificações na ordem (destinatário, pacote do remetente, assinatura, janela
  de tempo, repetição, decifragem) e por que a assinatura vem antes da decifragem (sem oráculo).
- Se sobrar tempo: `validar_pacote` (cadeia, LCR, vínculo) e `Cliente.pacote_de` em `mensageiro.py`
  (fixação no primeiro uso).
