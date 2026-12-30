# Colaí Backend

Backend do [Colaí](https://github.com/Yoseph-code/colai): servidor de
**autenticação** (cadastro, login, sessão) e, em breve, **ponto de
encontro** para aparelhos se acharem pela internet.

Mensagens e arquivos **não passam por aqui** — vão direto entre
aparelhos, criptografados. Este servidor só cuida da conta.

## Rodar local

```sh
go run .            # ouve em :8080, dados em colai-auth.json
```

## Docker (produção)

```sh
docker build -t colai-backend .
docker run -d --restart unless-stopped -p 8080:8080 \
  -v colai-data:/data colai-backend
```

Em produção, coloque atrás de HTTPS (Caddy/Nginx/Cloudflare) e aponte
o app com `COLAI_AUTH_URL=https://auth.seudominio.com.br`.

## Endpoints

- `POST /auth/register` `{name, email, password}` → `{token, name, email}`
- `POST /auth/login` `{email, password}` → `{token, name, email}`
- `GET /auth/me` com `Authorization: Bearer <token>`
- `GET /health`

Senhas guardadas só como PBKDF2-HMAC-SHA256 (210 mil iterações, salt
por usuário). Tokens de sessão guardados só como hash SHA-256.

## Licença

Todos os direitos reservados — código visível apenas para leitura.
Detalhes em [LICENSE](LICENSE).
