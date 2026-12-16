# PARTIU — checklist de produção

## Funções incluídas
- Login ADM, organizador e comprador com cookie HTTP-only.
- Senhas com hash e limite de tentativas de login.
- Eventos, fotos, tipos de ingresso e estoque.
- Cadastro de organizadores vinculados a eventos.
- Cadastro de compradores e área de meus ingressos.
- Pedidos, cupons e reserva/baixa de estoque.
- PIX via API do Mercado Pago e confirmação por webhook assinado.
- Ingressos individuais com QR Code e validação de check-in.
- Cancelamento/reembolso e exportação CSV.
- Armazenamento JSON em diretório persistente.

## Acesso local de desenvolvimento
E-mail/usuário ADM: `gu55sta77vo@gmail.com`
Senha ADM: `Gustavo2005`

Altere a senha e configure os segredos antes de publicar em produção.

## Variáveis obrigatórias/recomendadas
Configure `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `SESSION_SECRET`, `DATA_DIR`, `MP_ACCESS_TOKEN`, `MP_WEBHOOK_SECRET`, `PUBLIC_URL` e `PIX_KEY` no ambiente de hospedagem.

Sem `MP_ACCESS_TOKEN`, compras pagas não funcionam. Sem `MP_WEBHOOK_SECRET` e `PUBLIC_URL` HTTPS, a confirmação automática não está pronta. É possível testar o fluxo de ingressos gratuitos sem o Mercado Pago.

## Prévia com dados de teste
Em um serviço separado, defina `DEMO_MODE=true`. Isso cria um evento fictício, um organizador (`portaria_teste` / `partiu123`), um comprador (`cliente@partiu.test` / `partiu123`) e o cupom `PARTIUTESTE100`. Use o ingresso gratuito ou o cupom para testar QR Code e check-in sem cobrança. Não habilite essa opção no serviço oficial.

## Render
O `render.yaml` configura o serviço, health check e disco persistente. Preencha os campos marcados como `sync: false` no painel antes de testar pagamentos. Para prévia, crie um segundo serviço e habilite `DEMO_MODE=true`.

## Execução local
```bash
npm install
npm start
```

## Importante
O projeto foi revisado estaticamente. Antes de receber pagamentos reais, faça testes integrados no ambiente de homologação com credenciais de teste do Mercado Pago e confirme o webhook.
