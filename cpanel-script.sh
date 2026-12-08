#!/bin/bash
# Verifica arquivos de sessão potencialmente comprometidos

SESSIONS_DIR="/var/cpanel/sessions"
COMPROMISED=0

echo "[*] Verificando arquivos de sessão em busca de indicadores de injeção..."

for session_file in "$SESSIONS_DIR"/raw/*; do
    [ -f "$session_file" ] || continue
    session_name=$(basename "$session_file")

    # Verifica se esta sessão é ou foi pré-autenticada
    preauth_file="$SESSIONS_DIR/preauth/$session_name"

    # IOC 0: A sessão possui token_denied e cp_security_token,
    # além de origem method=badpass (forte indicador de exploração)
    #
    # token_denied é definido por do_token_denied() no cpsrvd
    # quando uma requisição fornece um token de segurança incorreto.
    # cp_security_token é o valor do token de segurança presente
    # na sessão.
    #
    # Essa combinação pode indicar:
    #
    #   1. O atacante injetou um cp_security_token por meio de
    #      um payload contendo quebras de linha.
    #   2. O atacante tentou utilizar o token injetado.
    #   3. O cpsrvd registrou a incompatibilidade do token
    #      (contador token_denied) durante a janela de exploração,
    #      antes que a sessão fosse completamente promovida.
    #
    # Em uma sessão legítima:
    #   - token_denied normalmente aparece após uma falha de
    #     validação do token iniciada pelo usuário (situação rara,
    #     geralmente relacionada a favoritos expirados).
    #   - Não deveria coexistir com uma origem badpass e um
    #     cp_security_token controlado por um atacante.
    #
    # Este IOC procura identificar tentativas de exploração,
    # independentemente de terem sido bem-sucedidas ou não.

    if grep -q '^token_denied=' "$session_file" && \
       grep -q '^cp_security_token=' "$session_file"; then

        # Extrai os valores para auxiliar na análise do incidente
        token_val=$(grep '^cp_security_token=' "$session_file" | head -1 | cut -d= -f2)
        denied_val=$(grep '^token_denied=' "$session_file" | head -1 | cut -d= -f2)
        origin=$(grep '^origin_as_string=' "$session_file" | head -1 | cut -d= -f2-)
        used=$(grep -a "$token_val" /usr/local/cpanel/logs/access_log | grep -m1 " 200 ")
        external_auth=$(grep '^successful_external_auth_with_timestamp=' "$session_file")

        # Alta confiança quando a origem é badpass
        # (a sessão estava em estado de pré-autenticação)
        if grep -q '^origin_as_string=.*method=badpass' "$session_file"; then
                if [ -z "$external_auth" ] && [ -z "$used" ]; then
                        echo "Possível arquivo de sessão injetado encontrado: $session_file"
                        echo "  - Nenhum indício de utilização encontrado"
                else
                    echo "[!] CRÍTICO: Artefato de possível exploração - token_denied com cp_security_token: $session_file"
                    echo "    - cp_security_token=$token_val"
                    echo "    - token_denied=$denied_val"
                    echo "    - origin=$origin"
                    echo "    - Veredito: Sessão pré-autenticada (origem badpass) com token potencialmente injetado"
                    echo "    - UTILIZADO: $used"
                    COMPROMISED=1
                fi
        # Confiança média, mas ainda suspeita, para qualquer sessão
        else
            echo "[!] AVISO: Sessão suspeita com token_denied + cp_security_token: $session_file"
            echo "    - cp_security_token=$token_val"
            echo "    - token_denied=$denied_val"
            echo "    - origin=$origin"
            echo "    - Revisão manual necessária: pode ser expiração legítima do token ou tentativa de exploração"
        fi
    fi

    # IOC 1: Sessão pré-autenticada contendo atributos de autenticação
    if [ -f "$preauth_file" ]; then
        if grep -qE '^successful_external_auth_with_timestamp=' "$session_file"; then
            echo "[!] CRÍTICO: Possível sessão injetada detectada: $session_file"
            echo "    - Contém 'successful_external_auth_with_timestamp' em uma sessão pré-autenticada"
            COMPROMISED=1
        fi
    fi

    # IOC 2: Qualquer sessão com tfa_verified, mas sem uma origem válida
    if grep -q '^tfa_verified=1' "$session_file" && \
       ! grep -q '^origin_as_string=.*method=handle_form_login' "$session_file" && \
       ! grep -q '^origin_as_string=.*method=create_user_session' "$session_file" && \
       ! grep -q '^origin_as_string=.*method=handle_auth_transfer' "$session_file"; then
        echo "[!] AVISO: Sessão com tfa_verified e origem suspeita: $session_file"
        COMPROMISED=1
    fi

    # IOC 3: Campo de senha contendo quebras de linha
    # (possível arquivo de sessão corrompido ou manipulado)
    if grep -qzP '(?m)^pass=.*\n.' "$session_file" 2>/dev/null; then
        echo "[!] CRÍTICO: Valor do campo pass contendo múltiplas linhas: $session_file"
        COMPROMISED=1
    fi
done

# Exibe o resultado final da verificação
if [ "$COMPROMISED" -eq 0 ]; then
    echo ""
    echo "[+] Nenhum indicador de comprometimento encontrado."
else
    echo ""
    echo "[!] INDICADORES DE COMPROMETIMENTO DETECTADOS - AÇÃO IMEDIATA NECESSÁRIA"
    echo "    1. Invalide todas as sessões afetadas"
    echo "    2. Force a redefinição de senha do root e de todos os usuários WHM"
    echo "    3. Audite /var/log/wtmp e os logs de acesso do WHM em busca de acessos não autorizados"
    echo "    4. Verifique mecanismos de persistência (cron, chaves SSH e backdoors)"
fi
