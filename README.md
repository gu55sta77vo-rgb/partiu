# PARTIU — plataforma de ingressos

Aplicação Node.js com área pública de eventos, login de compradores, painel ADM, painel de organizador, pedidos, ingressos com QR Code, check-in, cupons e relatórios.

## Acesso local de desenvolvimento

- Usuário ADM padrão: `Gustavo`
- Senha ADM padrão: `2005`

Essas credenciais são somente para desenvolvimento local. Defina uma senha forte em `ADMIN_PASSWORD` antes de publicar.

## Executar localmente

```bash
npm install
npm start
```

Abra `http://localhost:3000`. Os dados ficam em `./data`.

## Variáveis para produção

Configure no serviço de hospedagem:

- `NODE_ENV=production`
- `ADMIN_USERNAME`
- `ADMIN_PASSWORD` (senha forte, obrigatória para o ADM)
- `SESSION_SECRET` (segredo longo e aleatório)
- `DATA_DIR=/var/data` (diretório persistente)
- `MP_ACCESS_TOKEN` (token do Mercado Pago para PIX)
- `MP_WEBHOOK_SECRET` (segredo de assinatura do webhook)
- `PUBLIC_URL` (URL HTTPS pública do serviço)
- `PIX_KEY` (chave PIX configurada para a plataforma)

Sem `MP_ACCESS_TOKEN`, compras com valor maior que zero ficam bloqueadas; ingressos gratuitos ainda podem ser testados. Para confirmação automática, configure também `MP_WEBHOOK_SECRET` e `PUBLIC_URL`.

## Acesso de demonstração (somente prévia)

Em um serviço separado de prévia/homologação, defina `DEMO_MODE=true`. Na primeira inicialização, o sistema cria dados fictícios para testar o fluxo.

- Organizador: `portaria_teste` / `partiu123`
- Comprador: `cliente@partiu.test` / `partiu123`
- Evento: `Evento de demonstração PARTIU`
- Cupom: `PARTIUTESTE100` (100% de desconto no ingresso pago de teste)

O administrador usa `ADMIN_USERNAME` e `ADMIN_PASSWORD` configurados no serviço. O ingresso gratuito e o cupom permitem testar o pedido e o QR Code sem pagamento real. Para testar o PIX pago, configure credenciais de teste do Mercado Pago.

**Não habilite `DEMO_MODE` no serviço oficial.** Esses acessos são públicos e servem apenas para homologação.

## Render

O arquivo `render.yaml` configura o serviço Node, o health check e um disco persistente. No painel do Render, preencha `ADMIN_PASSWORD`, `MP_ACCESS_TOKEN`, `MP_WEBHOOK_SECRET` e `PUBLIC_URL`. Para a prévia, use um segundo serviço e habilite `DEMO_MODE=true`.

## Docker

O `Dockerfile` instala dependências com `npm install`, pois este pacote não inclui `package-lock.json`.

## Limitação do armazenamento

O sistema usa arquivo JSON em disco persistente. Para operação com várias instâncias ou volume alto de vendas, é recomendável migrar para PostgreSQL.
