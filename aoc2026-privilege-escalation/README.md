# 🛡️ TryHackMe - Advent of Cyber 2026: Privilege Escalation

Write-up do desafio de **Escalação de Privilégios em Linux** da room [Advent of Cyber 2026 - Privilege Escalation](https://tryhackme.com/room/privilegeescalation-aoc2026-2owxuuuvpt) no TryHackMe.

> ⚠️ **Nota:** A flag final foi censurada nas capturas de tela para respeitar as diretrizes da plataforma e evitar *spoilers*.

---

## 🎯 Objetivo
Obter acesso administrativo (`root`) na máquina alvo a partir de um usuário comum (`bandit-hunter`), identificando vetores de escalação de privilégio no sistema.

---

## 1️⃣ Acesso Inicial (SSH)
A conexão inicial ao ambiente foi realizada via SSH utilizando as credenciais fornecidas pela room:

```bash
ssh bandit-hunter@10.145.145.203
```

![Conexão SSH](images/01-ssh-connection.png)

---

## 2️⃣ Enumeração do Sistema
Após o login, foram verificadas informações do usuário, permissões de `sudo` e binários com o bit **SUID** ativo:

- `id` → confirmou o usuário comum `uid=1001(bandit-hunter)`
- `sudo --version` → identificou a versão `Sudo 1.9.15p5`
- `sudo -l` → sem permissão para executar comandos via `sudo`
- `ls -l /usr/bin/passwd` → confirmou permissão SUID (`-rwsr-xr-x`) pertencente ao `root`

![Verificação SUID](images/02-suid-check.png)

---

## 3️⃣ Exploração e Escalação de Privilégios
No diretório pessoal (`~`), foram encontrados os arquivos do exploit (`exploit.sh` e `library.c`). Ao executar o script `./exploit.sh`, foi possível escalar privilégios e obter um shell interativo como `root`:

```bash
./exploit.sh
id
# uid=0(root) gid=0(root) groups=0(root),1001(bandit-hunter)
```

Com acesso `root`, a leitura de `/root/flag.txt` foi concluída com sucesso.

![Acesso Root](images/03-root-access.jpg)

---

## 🛡️ Mitigação
Para evitar esse tipo de escalação de privilégios em ambientes de produção:
- Manter pacotes críticos do sistema (como `sudo` e utilitários com SUID) sempre atualizados.
- Aplicar o princípio do **menor privilégio**, revisando periodicamente binários com bit SUID/SGID desnecessários.
- Restringir permissões de compilação e execução de binários/bibliotecas não confiáveis em diretórios graváveis por usuários comuns.
