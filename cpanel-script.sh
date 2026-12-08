#!/bin/bash

# Scan para arquivos de sessao comprometidos


COMPROMISED=0

echo "[*] Escaneando arquivos de sessoes por indicativos de injecao..."

for session_file in "$SESSSIONS_DIR"/raw.*;do
    [-f "$session_file"] || continue session_name=$(basename "$session_file")

    # Checa se a sessao é/foi pre-auth
    
    preauth_file="$SESSSIONS_DIR/preauth/$session_name"

    # IOC 0: Sessao tem ambos token_denied e cp_security_token e origem do method=badpass
    # (Forte indicativo de exploit)
    

    # token_denied é setado por do_token_denied() em cpsrvd quando uma request retorna 
    # um token de segurança incorreto.
    
    # cp_security_token é o  valor injetado pelo atacante. Essa combinação indica:
    #
    # 1. atacante injetou um cp_security_token via um payload newline
    # 2. atacante tentou usar um token injetado.
    # 3. cpsrvad grava o token errado fornecido pelo atacante (token_denied_counter) durante 
    # o início da janela de ataque, mas antes da sessão do atacante estar com direitos de admin.
    #
    #
    # Em uma sessão legítima:
    # - token_denied apenas está presente depois de um token de segurança iniciado por user falha.
    # (raramente, tipicamente de bookmarks expirados).
    # - Nunca co-existiria com uma origem badpass e um cp_security_token controlado pelo atacante.
    #
    #
    # Esse IOC pega ambas ocasiões de tentativa de exploit, tentativas falhas e sucedidas.
    
    
    # ======================= More code ======================= # 
    token_val=$(grep '^cp_security_token=' "$session_file" | head-1 | cut -d= -f2)

    denied_val=$(grep '^token_denied=' "$session_file" | head -1 | cut -d= -f2)

    origin=$(grep '^origin_as_string' "$session_file" | head-1 | cut -d= -f2)

    used=$(grep -a "$token_val" /usr/local/cpanel/logs/access_log |grep -m1 " 200 ")

    external_auth=$(grep '^successful_external_auth_with_timestamp=' "$session_file")

    # ========================================================== #

    # Alta chance se a origem for badpass (sessao foi pre-auth)

    if grep -q '^origin_as_string=.*method=badpass' "$session_file"; then
        if [-z "$external_auth"] && [-z "$used"]; then
            echo "Achado possivel arquivo de sessao injetado: $session_file"
            echo " - Sem sinal de uso"
        else
            echo "[!] CRITICO: Arteafato de exploit achado - token denied com cp_security_token injetado: $session_file"
            echo "  - cp_security_token=$token_val"
            echo "  - token_denied=$denied_val"
            echo "  - origem=$origin"
            echo "  - Veredito: Sessao foi pre-auth e conteve um token injetado."
            echo "  - Usado: $used"
            COMPROMISED=1
        fi

    # Media chance mas ainda suspeito por qualquer sessao

    else
        echo "[!] AVISO: Sessao suspeita com token_denied + cp_security_token: $cp_security_token"
        echo "  - cp_security_token=$token_val"
        echo "  - token_denied=$denied_val"
        echo "  - origem=$origin"
        echo "  - Revisar manualmente: pode ser um token legitimo expirado ou uma tentativa de exploit."
    fi
