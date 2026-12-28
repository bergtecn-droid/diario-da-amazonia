<?php
//_CONFIGURAÇÃO DO PORTAL DIÁRIO DA AMAZONIA_
// Copie este arquivo para config.php e preencha os valores abaixo.
// IMPORTANTE: Gere uma install_key única e segura (mínimo 32 caracteres).
// Exemplo: bin2hex(random_bytes(16)) no terminal PHP ou use um gerador online.

return [
    // URL completa do portal (com HTTPS em produção)
    'origin' => 'https://SEU-DOMINIO.COM',

    // Dados do banco MySQL fornecidos pela hospedagem
    'db_host' => 'localhost',
    'db_name' => 'NOME_DO_BANCO',
    'db_user' => 'USUARIO_DO_BANCO',
    'db_password' => 'SENHA_FORTE_DO_BANCO',

    // Chave de instalação ÚNICA (mínimo 32 caracteres, gere uma nova!)
    // NÃO use o valor de exemplo. Gere com: php -r "echo bin2hex(random_bytes(16));"
    'install_key' => 'CRIE_SUA_CHAVE_UNICA_AQUI_32CARACTERES_OU MAIS',
];
