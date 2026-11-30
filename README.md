# manage-fw

nftables + Fail2Ban firewall setup with IP whitelist access control.

- **SSH** is always open to everyone — no lockout risk
- **App ports** restricted to whitelisted IPs only
- **Docker-safe** — preserves Docker's network tables (no global flush)
- **Fail2Ban** integration (optional)
- Supports CIDR ranges (`10.0.0.0/24`)
- IPv4 only

---

## Two commands, two jobs

| Command | When to use |
|---|---|
| `firewall.sh` | Run **once** on the server to install and configure the firewall |
| `manage-fw` | Run **anytime** to add, remove, or list allowed IPs |

---

## Requirements

- Debian/Ubuntu (uses `apt-get`)
- `nftables` (installed automatically)
- `fail2ban` (installed automatically if `--fail2ban` is passed)
- Must run as root

---

## firewall.sh — Setup

Installs nftables, configures the ruleset, optionally sets up Fail2Ban, and installs `manage-fw`.

```bash
sudo bash firewall.sh [OPTIONS]
```

### Network flags

These define which ports exist on the server and who can reach them.

| Flag | Description |
|---|---|
| `--ssh PORT` | Your SSH port (default: `22`). Always open to everyone — changing this just tells the firewall which port to keep open. |
| `--extra-ssh PORT` | A second SSH port to also keep always open (e.g. `21122`). |
| `--tcp PORTS` | TCP app port(s). Accepts comma-separated or repeated flags. **Whitelist IPs only.** |
| `--tcp-public PORTS` | TCP port(s) open to everyone, no whitelist. **Defaults to `80, 443`** — always added; extra ports append to the default. |
| `--udp PORTS` | UDP app port(s). Same format. **Whitelist IPs only.** |
| `--tcp-range N-M` | TCP port range (e.g. `8000-9000`). **Whitelist IPs only.** |
| `--udp-range N-M` | UDP port range (e.g. `10000-20000`). **Whitelist IPs only.** |
| `--local-tcp PORT` | TCP port accessible from `127.0.0.1` only (e.g. internal APIs). Repeatable. |

### Fail2Ban flags

| Flag | Description |
|---|---|
| `--fail2ban` | Enable Fail2Ban installation and configuration |
| `--jail-name NAME` | Jail name (default: `app`) |
| `--jail-ports PORTS` | Ports Fail2Ban watches (default: derived from `--tcp`/`--udp`) |
| `--jail-logpath PATH` | Log file to monitor for failed attempts — **required** with `--fail2ban` |
| `--jail-filter FILE` | Path to a pre-existing Fail2Ban filter `.conf`. Writes a generic one if omitted. |
| `--jail-maxretry N` | Failed attempts before ban (default: `3`) |
| `--jail-findtime N` | Detection window in seconds (default: `300`) |
| `--jail-bantime N` | Ban duration in seconds (default: `86400` = 24h) |

### Other flags

| Flag | Description |
|---|---|
| `--log FILE` | Where to write the setup log (default: `/var/log/manage-fw.log`) |
| `--update` | Reapply using the config saved from the last run, plus any extra flags given (merge — no prompt). Preserves the whitelist, Fail2Ban bans and existing options — no need to retype the original command. New flags are additive (e.g. `firewall.sh --update --udp-range 30000-31000` adds a range without dropping anything already configured). |
| `--replace` | Discard the saved config and use only the flags given now (overwrite — no prompt). |
| `--reload` | Reloads the current nftables ruleset only. Does not install packages, rewrite configuration, or change ports. Restarts Docker when active to restore NAT rules. |
| `--help` | Show help |

### Examples

```bash
# Asterisk: PJSIP + RTP + AMI + Fail2Ban
sudo bash firewall.sh \
  --tcp 5060 --udp 5060 \
  --udp-range 10000-20000 \
  --local-tcp 5038 \
  --extra-ssh 21122 \
  --fail2ban \
  --jail-name asterisk \
  --jail-ports 5060 \
  --jail-logpath /var/log/asterisk/messages \
  --jail-filter /etc/fail2ban/filter.d/asterisk.conf

# Simple web server
sudo bash firewall.sh --tcp 80,443
```

---

## Adding more ports later

Every time `firewall.sh` runs it recreates the nftables ruleset from scratch. If a config from a previous run exists, running it again **asks you** whether to merge (add) or overwrite (replace) — unless you already passed `--update` or `--replace`.

**The IP whitelist is safe regardless:** IPs added via `manage-fw` are stored in `/etc/fail2ban/ip.whitelist` and automatically reloaded on every run.

**Fail2Ban's `ignoreip` always mirrors what nftables actually trusts:** every IP in the whitelist (added via `manage-fw add`) is synced into `ignoreip` on **all** active jails (`/etc/fail2ban/jail.d/*.conf`). The private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are added too, but only when `--private-tcp`/`--private-udp` actually opened a port to them — if those flags aren't in use, nftables doesn't trust those ranges either, so Fail2Ban shouldn't. This runs whenever `firewall.sh` runs and whenever `manage-fw add/remove` runs, followed by `fail2ban-client reload` (no Docker restart).

### Interactive (default when a saved config exists)

```bash
# Run 1: opens 5060
sudo bash firewall.sh --tcp 5060 --udp 5060

# Run 2: prompts —
#   [1] Add     -> keeps 5060 and adds 80,443
#   [2] Replace -> discards 5060, only 80,443 remain
sudo bash firewall.sh --tcp 80,443
```

### Non-interactive (scripts/CI) — be explicit

```bash
# Merge: keeps everything from the last run, adds 80,443
sudo bash firewall.sh --update --tcp 80,443

# Overwrite: discards the last run entirely, only 80,443 remain
sudo bash firewall.sh --replace --tcp 80,443
```

Without a TTY and without `--update`/`--replace`, the script defaults to **replace** and logs a warning — it never blocks waiting for input.

---

## manage-fw — Whitelist management

Installed automatically at `/usr/local/sbin/manage-fw`. Use it after setup to control which IPs can reach the app ports.

```bash
manage-fw add <IP>          # Grant access to app ports
manage-fw add 10.0.0.0/24  # Grant access to a CIDR block
manage-fw remove <IP>       # Revoke access
manage-fw list              # Show whitelist, nftables set, and banned IPs

manage-fw port add tcp 5061            # Open a port (whitelist IPs only, default)
manage-fw port add tcp 8443 --public   # Open to everyone
manage-fw port add tcp 5038 --private  # RFC1918 networks only (LAN/Docker)
manage-fw port add tcp 9000 --local    # 127.0.0.1 only (tcp)
manage-fw port add udp 10000-20000     # Range, whitelist IPs only
manage-fw port remove tcp 5061         # Close it
manage-fw port list                    # Show configured ports
```

> App ports remain blocked for everyone until at least one IP is added.

`manage-fw port add/remove` saves the change in `/etc/manage-fw/config.args` (so a later `firewall.sh --update` keeps it), regenerates `/etc/nftables.conf` and applies it **without restarting Docker** (`firewall.sh --update --no-docker-restart`). `manage-fw add/remove` now updates Fail2Ban's `ignoreip` live (`addignoreip`/`delignoreip`), so existing bans are kept.

---

## Access policy

| Chain | Policy |
|---|---|
| INPUT | DROP by default |
| SSH | Open to everyone (prevents lockout) |
| App ports | Whitelist IPs only |
| FORWARD | ACCEPT (required for Docker) |
| OUTPUT | ACCEPT |

**Files managed:**

| Path | Purpose |
|---|---|
| `/etc/nftables.conf` | nftables ruleset |
| `/etc/fail2ban/ip.whitelist` | Persistent IP whitelist |
| `/etc/fail2ban/jail.d/<name>.conf` | Fail2Ban jail config |
| `/etc/fail2ban/filter.d/<name>.conf` | Fail2Ban filter |
| `/usr/local/sbin/manage-fw` | IP whitelist management tool |

---

---

## PT-BR — Documentação em Português

### O que é

Script de configuração de firewall baseado em **nftables + Fail2Ban** com controle de acesso por IP via whitelist.

- **SSH** sempre aberto para todos — sem risco de lockout
- **Portas do app** restritas apenas a IPs na whitelist
- **Compatível com Docker** — preserva as tabelas de rede do Docker
- **Fail2Ban** integrado (opcional)
- Suporta blocos CIDR (`10.0.0.0/24`)
- Apenas IPv4

---

### Dois comandos, duas funções

| Comando | Quando usar |
|---|---|
| `firewall.sh` | Roda **uma vez** no servidor para instalar e configurar o firewall |
| `manage-fw` | Roda **a qualquer momento** para adicionar, remover ou listar IPs liberados |

---

### Requisitos

- Debian/Ubuntu (usa `apt-get`)
- `nftables` (instalado automaticamente)
- `fail2ban` (instalado automaticamente se `--fail2ban` for passado)
- Deve ser executado como root

---

### firewall.sh — Instalação

Instala o nftables, configura as regras, opcionalmente configura o Fail2Ban e instala o `manage-fw`.

```bash
sudo bash firewall.sh [OPÇÕES]
```

#### Flags de rede

Definem quais portas existem no servidor e quem pode acessá-las.

| Flag | Descrição |
|---|---|
| `--ssh PORT` | Sua porta SSH (padrão: `22`). Sempre aberta para todos — mudar isso apenas informa ao firewall qual porta manter aberta. |
| `--extra-ssh PORT` | Segunda porta SSH que também ficará sempre aberta (ex: `21122`). |
| `--tcp PORTS` | Porta(s) TCP do app. Aceita separação por vírgula ou flag repetida. **Apenas whitelist.** |
| `--tcp-public PORTS` | Porta(s) TCP aberta(s) para todos, sem whitelist. **Padrão: `80, 443`** — sempre incluídas; portas extras somam ao padrão. |
| `--udp PORTS` | Porta(s) UDP do app. Mesmo formato. **Apenas whitelist.** |
| `--tcp-range N-M` | Range de portas TCP (ex: `8000-9000`). **Apenas whitelist.** |
| `--udp-range N-M` | Range de portas UDP (ex: `10000-20000`). **Apenas whitelist.** |
| `--local-tcp PORT` | Porta TCP acessível apenas de `127.0.0.1` (ex: APIs internas). Pode repetir. |

#### Flags do Fail2Ban

| Flag | Descrição |
|---|---|
| `--fail2ban` | Ativa instalação e configuração do Fail2Ban |
| `--jail-name NAME` | Nome do jail (padrão: `app`) |
| `--jail-ports PORTS` | Portas monitoradas pelo Fail2Ban (padrão: deriva das `--tcp`/`--udp`) |
| `--jail-logpath PATH` | Arquivo de log a monitorar por tentativas falhas — **obrigatório** com `--fail2ban` |
| `--jail-filter FILE` | Caminho para um filter `.conf` pré-existente. Grava um genérico se omitido. |
| `--jail-maxretry N` | Tentativas antes do ban (padrão: `3`) |
| `--jail-findtime N` | Janela de detecção em segundos (padrão: `300`) |
| `--jail-bantime N` | Duração do ban em segundos (padrão: `86400` = 24h) |

#### Outras flags

| Flag | Descrição |
|---|---|
| `--log FILE` | Onde gravar o log da instalação (padrão: `/var/log/manage-fw.log`) |
| `--update` | Reaplica usando a config salva na última execução, mais qualquer flag extra passada (mescla — sem perguntar). Preserva whitelist, bans do Fail2Ban e opções já configuradas — sem precisar redigitar o comando original. Flags novas são aditivas (ex.: `firewall.sh --update --udp-range 30000-31000` adiciona um range sem perder o que já estava configurado). |
| `--replace` | Descarta a config salva e usa apenas as flags passadas agora (sobrescreve — sem perguntar). |
| `--reload` | Recarrega apenas o ruleset atual do nftables. Não instala pacotes, não regrava configuração e não altera portas. Reinicia o Docker, quando ativo, para restaurar regras NAT. |
| `--help` | Exibe o help |

#### Exemplos

```bash
# Asterisk: PJSIP + RTP + AMI + Fail2Ban
sudo bash firewall.sh \
  --tcp 5060 --udp 5060 \
  --udp-range 10000-20000 \
  --local-tcp 5038 \
  --extra-ssh 21122 \
  --fail2ban \
  --jail-name asterisk \
  --jail-ports 5060 \
  --jail-logpath /var/log/asterisk/messages \
  --jail-filter /etc/fail2ban/filter.d/asterisk.conf

# Servidor web simples
sudo bash firewall.sh --tcp 80,443
```

---

### Adicionando mais portas depois

Toda vez que o `firewall.sh` roda, ele recria o ruleset do nftables do zero. Se já existir uma config de uma execução anterior, rodar de novo **pergunta** se você quer mesclar (adicionar) ou sobrescrever (substituir) — a menos que você já tenha passado `--update` ou `--replace`.

**A whitelist de IPs é preservada de qualquer forma:** IPs adicionados via `manage-fw` ficam salvos em `/etc/fail2ban/ip.whitelist` e são recarregados automaticamente a cada execução.

**O `ignoreip` do Fail2Ban sempre espelha exatamente o que o nftables confia:** todo IP da whitelist (adicionado via `manage-fw add`) é sincronizado no `ignoreip` de **todas** as jails ativas (`/etc/fail2ban/jail.d/*.conf`). As faixas privadas (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) também entram, mas só quando `--private-tcp`/`--private-udp` de fato liberou alguma porta para elas — se essas flags não estão em uso, o nftables também não confia nessas faixas, então o Fail2Ban não deve confiar. Isso roda sempre que o `firewall.sh` roda e sempre que `manage-fw add/remove` é usado, seguido de `fail2ban-client reload` (sem reiniciar o Docker).

#### Interativo (padrão quando já existe config salva)

```bash
# Run 1: abre 5060
sudo bash firewall.sh --tcp 5060 --udp 5060

# Run 2: pergunta —
#   [1] Add     -> mantém 5060 e adiciona 80,443
#   [2] Replace -> descarta 5060, só sobra 80,443
sudo bash firewall.sh --tcp 80,443
```

#### Não-interativo (scripts/CI) — seja explícito

```bash
# Mescla: mantém tudo da última execução e adiciona 80,443
sudo bash firewall.sh --update --tcp 80,443

# Sobrescreve: descarta a última execução por completo, só sobra 80,443
sudo bash firewall.sh --replace --tcp 80,443
```

Sem TTY e sem `--update`/`--replace`, o script assume **replace** por padrão e grava um aviso no log — nunca fica travado esperando entrada do usuário.

---

### manage-fw — Gerenciamento da whitelist

Instalado automaticamente em `/usr/local/sbin/manage-fw`. Use após a instalação para controlar quais IPs acessam as portas do app.

```bash
manage-fw add <IP>          # Libera acesso às portas do app
manage-fw add 10.0.0.0/24  # Libera um bloco CIDR
manage-fw remove <IP>       # Remove acesso
manage-fw list              # Exibe whitelist, set do nftables e IPs banidos
```

> As portas do app ficam bloqueadas para todos até que pelo menos um IP seja adicionado.

---

### Política de acesso

| Chain | Política |
|---|---|
| INPUT | DROP por padrão |
| SSH | Aberto para todos (evita lockout) |
| Portas do app | Apenas IPs na whitelist |
| FORWARD | ACCEPT (necessário para o Docker) |
| OUTPUT | ACCEPT |

**Arquivos gerenciados:**

| Caminho | Finalidade |
|---|---|
| `/etc/nftables.conf` | Regras do nftables |
| `/etc/fail2ban/ip.whitelist` | Whitelist persistente de IPs |
| `/etc/fail2ban/jail.d/<name>.conf` | Configuração do jail do Fail2Ban |
| `/etc/fail2ban/filter.d/<name>.conf` | Filtro do Fail2Ban |
| `/usr/local/sbin/manage-fw` | Ferramenta de gerenciamento da whitelist |
