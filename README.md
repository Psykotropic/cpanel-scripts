# cPanel Session IOC Scanner

Ferramenta em Bash para identificar possíveis indicadores de comprometimento (IOC — Indicators of Compromise) em arquivos de sessão do cPanel/WHM.

O scanner analisa atributos de autenticação, tokens de segurança e possíveis inconsistências nos arquivos de sessão, buscando evidências que possam estar relacionadas à manipulação ou injeção de dados em sessões.

## Informações do projeto
- Nome: cPanel Session IOC Scanner
- Versão: [PREENCHER]
- Linguagem: Bash
- Plataforma: Linux
- Ambiente: cPanel/WHM
- Diretório analisado: /var/cpanel/sessions/

## Objetivo

Identificar possíveis sessões comprometidas ou manipuladas por meio da análise de indicadores específicos nos arquivos armazenados pelo cPanel.

A ferramenta foi desenvolvida para auxiliar administradores de sistemas e profissionais de segurança durante atividades de investigação e resposta a incidentes.

## Indicadores analisados

O scanner verifica quatro categorias de indicadores:

### IOC 0 — Combinação de tokens suspeitos

Identifica sessões que apresentam simultaneamente:

- token_denied
- cp_security_token

Também verifica a origem da sessão e procura referências ao token nos logs de acesso do cPanel.

Sessões com origem method=badpass recebem atenção especial por sua possível relação com tentativas de manipulação durante a pré-autenticação.

### IOC 1 — Atributos de autenticação em sessões pré-autenticadas

Verifica se existe um arquivo correspondente no diretório preauth e se a sessão contém o atributo:

- successful_external_auth_with_timestamp

Essa combinação pode indicar uma inconsistência entre o estado da sessão e seus atributos de autenticação.

### IOC 2 — Verificação de 2FA com origem suspeita

Procura sessões que apresentam:

- tfa_verified=1

E que não possuem nenhuma das seguintes origens reconhecidas pelo scanner:

- handle_form_login
- create_user_session
- handle_auth_transfer

### IOC 3 — Campo de senha com quebra de linha

Procura possíveis anomalias estruturais no campo pass, especialmente valores que contenham quebras de linha inesperadas.

Esse comportamento pode estar relacionado à corrupção ou manipulação do arquivo de sessão.

### Requisitos
- Sistema operacional Linux.
- Bash.
- Acesso de leitura aos arquivos de sessão do cPanel.
- Acesso de leitura aos logs de acesso do cPanel.
- Utilitários grep, cut, head e basename.
- Suporte a expressões regulares Perl (grep -P) para o IOC 3.

### Caminhos analisados

Mensagem	Significado
INFO	Informações sobre a execução do scanner.
WARNING	Situação suspeita que exige análise manual.
CRITICAL	Indicador considerado de alta prioridade.
No indicators of compromise found	Nenhum indicador registrado pela lógica de classificação final.

### Como utilizar

Clone o repositório:


```bash
git clone https://github.com/Psykotropic/cpanel-scripts
```

Entre no diretório:

```bash
cd cpanel-scripts
```

Conceda permissão de execução:

```bash
chmod +x cpanel-script.sh
```

Execute o scanner com as permissões necessárias para acessar os arquivos:

```bash
sudo ./cpanel-script.sh
```

### Interpretação dos resultados

O scanner apresenta mensagens de acordo com os indicadores encontrados:

| Mensagem | Significado |
|----------|-------------|
| `INFO` | Informações sobre a execução do scanner. |
| `WARNING` | Situação suspeita que exige análise manual. |
| `CRITICAL` | Indicador considerado de alta prioridade. |
| `No indicators of compromise found` | Nenhum indicador registrado pela lógica de classificação final. |

Importante: a ausência de indicadores não garante que o servidor esteja livre de comprometimento. Da mesma forma, um alerta não comprova isoladamente uma invasão.

### Recomendações em caso de suspeita

Caso sejam identificados indicadores relevantes:

1. Preserve os arquivos de sessão e os logs para investigação.
2. Identifique os usuários e as sessões potencialmente afetados.
3. Analise os logs de acesso e autenticação do cPanel/WHM.
4. Verifique possíveis acessos não autorizados.
5. Revise chaves SSH, tarefas cron e outros mecanismos de persistência.
6. Avalie a necessidade de invalidar sessões e redefinir credenciais.
7. Investigue a causa original antes de considerar o incidente resolvido.


### Limitações
- A detecção é baseada em heurísticas e indicadores conhecidos.
- Os resultados podem conter falsos positivos.
- A ferramenta não realiza análise forense completa.
- A ferramenta não corrige automaticamente arquivos comprometidos.
- A interpretação dos indicadores pode variar conforme a versão do cPanel.
- A correlação com logs não garante que uma requisição pertença à sessão examinada.

### Segurança

Recomenda-se executar a ferramenta em ambiente controlado e preservar evidências antes de realizar qualquer ação corretiva.

O scanner foi desenvolvido para fins de auditoria, monitoramento e investigação de segurança.

Licença

[DEFINIR LICENÇA DO PROJETO]

Autor
Psykotropic
