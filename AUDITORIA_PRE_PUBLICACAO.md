# PARTIU — auditoria antes da publicação

## Correções aplicadas nesta revisão

1. Parser de cookies movido para antes das rotas de sessão. Isso corrige a leitura de `/api/me`, que impedia a restauração do login e o redirecionamento correto após entrar/cadastrar.
2. Consulta direta de evento inativo passa a responder 404.
3. A reserva de estoque/cupom acontece antes da chamada externa do Mercado Pago, reduzindo o risco de cobrar um pedido sem reservar o ingresso. Em falha na criação da cobrança, a reserva é liberada.
4. Pagamento aprovado depois de expirar não força venda acima do estoque; se não houver estoque, o sistema tenta reembolsar e registra o resultado.
5. Falhas transitórias no processamento do webhook retornam HTTP 500 para permitir nova tentativa do provedor.
6. Pedidos legados sem vínculo de comprador deixam de ficar acessíveis sem autenticação.
7. O painel ADM passa a contar unidades de ingressos confirmadas, não apenas pedidos confirmados.
8. Endpoint de saúde deixa de expor a chave PIX.
9. A instalação Docker foi ajustada para `npm install`, pois o ZIP original não continha `package-lock.json`.
10. Documentação e credenciais locais foram alinhadas.
11. Adicionado `DEMO_MODE` para criar evento e acessos fictícios somente em ambiente de prévia.

## Verificações executadas

- `node --check server.js`: aprovado.
- Extração do JavaScript embutido em `public/index.html` e `node --check`: aprovado.
- Verificação estática dos nomes usados em `onclick`: não foram encontrados handlers ausentes.
- Rotas da API e chamadas do frontend comparadas estaticamente.

## O que ainda não foi possível validar nesta execução

A instalação das dependências npm não foi concluída porque o ambiente de revisão não conseguiu resolver o endereço do registro npm (`EAI_AGAIN`). Por isso, o servidor Express não foi iniciado aqui e não foi possível executar testes reais de navegador/API, câmera, upload, persistência em disco ou integração com Mercado Pago. A aprovação de sintaxe não equivale a teste funcional completo.

## Roteiro obrigatório na prévia

1. Entrar como ADM e atualizar a página para confirmar que a sessão permanece.
2. Criar um evento, editar nome/data/local, adicionar dois tipos de ingresso e enviar uma foto.
3. Criar um cupom, aplicar no evento, desativar e excluir o cupom.
4. Criar organizador vinculado ao evento; sair e entrar como organizador.
5. Entrar como comprador de teste, comprar o ingresso gratuito e confirmar que aparece em “Meus ingressos”.
6. Abrir o ingresso e conferir QR Code/código individual.
7. Como organizador, validar o QR/código uma vez e tentar validar novamente (a segunda tentativa deve ser negada).
8. Baixar os relatórios CSV como ADM e organizador.
9. Testar cancelamento de pedido e retorno de estoque.
10. Testar busca, filtros de data, detalhes do evento e responsividade em celular/computador.
11. Com credenciais de teste do Mercado Pago, testar PIX, webhook aprovado, webhook pendente, expiração, cancelamento e reembolso.
12. Reiniciar/reimplantar a prévia e confirmar que eventos, pedidos e imagens continuam no disco persistente.

## Condição para publicar

Não liberar venda real até concluir os testes acima no serviço de prévia, configurar `ADMIN_PASSWORD` forte, `SESSION_SECRET`, disco persistente, `MP_ACCESS_TOKEN`, `MP_WEBHOOK_SECRET` e `PUBLIC_URL` HTTPS. `DEMO_MODE` deve ficar desativado no serviço oficial.
