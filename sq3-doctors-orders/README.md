# TryHackMe — SQ3: Doctor's Orders (Writeup)

- **Sala:** [SQ3: Doctor's Orders](https://tryhackme.com/room/sq3-doctors-orders-4dtbmvsp)
- **Categoria:** OSINT / Web / DICOM Exploitation / Privilege Escalation
- **Serviços expostos:** `22/tcp` (SSH), `8080/tcp` (HTTP - Gunicorn), `11112/tcp` (DICOM)

> **Aviso de Spoiler:** Flags e credenciais foram omitidas deste texto.

---

## Resumo

A máquina alvo expõe o portal **The CypherCreek Cyberspace** (`8080/tcp`) e um servidor **DICOM** (`11112/tcp`). A partir de OSINT no fórum **The Town Cryer** e na ferramenta **Handle Hunter**, identificamos o usuário `RidgeRunner_84`, criamos uma wordlist direcionada com base nas postagens públicas e obtivemos acesso ao **PeakBook** via força bruta controlada. Nas mensagens privadas com o Dr. Will Wellby, encontramos os *AE Titles* necessários para autenticar no servidor DICOM. Explorando uma falha de injeção de comando no campo `InstitutionName` durante uma requisição `C-STORE`, obtemos shell como `orthanc`. Por fim, escalamos privilégios para `root` abusando de um *cron job* de backup (`/etc/cron.d/orthanc-backup`) com *tar wildcard injection*.

---

## Passo a Passo

### 1. Reconhecimento (`nmap`)

Iniciamos com uma varredura completa de portas e detecção de serviços:

```bash
nmap -sC -sV -p- -T4 <TARGET_IP>
```

Portas abertas encontradas:
- `22/tcp` — OpenSSH 9.6p1
- `8080/tcp` — HTTP (Gunicorn — *The CypherCreek Cyberspace*)
- `11112/tcp` — DICOM (`Called AET check enabled`)

![Scan do Nmap mostrando portas 22, 8080 e 11112](images/01-nmap-scan.png)

---

### 2. OSINT no Fórum *The Town Cryer*

Acessando `http://<TARGET_IP>:8080/towncryer/`, encontramos o fórum da comunidade com diversos posts.

![Página inicial do fórum The Town Cryer](images/02-town-cryer-forum.png)

Investigando o perfil de **`RidgeRunner_84`**, notamos duas pistas importantes:
- Ele afirma usar **a mesma senha em todos os lugares**;
- Menciona sua sobremesa favorita (`#cherrypie`) e um padrão de senha pessoal.

![Perfil do usuário RidgeRunner_84 no Town Cryer](images/03-ridgerunner-profile.png)

---

### 3. Enumeração de perfis (*Handle Hunter*)

Usando o **Handle Hunter** (`http://<TARGET_IP>:8080/handlehunter?handle=RidgeRunner_84`), confirmamos que o mesmo identificador existe no **The Town Cryer** e no **Trekkie**, enquanto o **PeakBook** é uma rede privada.

![Resultado do Handle Hunter para RidgeRunner_84](images/04-handle-hunter-osint.png)

---

### 4. Acesso ao *PeakBook* (`hydra`)

Com uma wordlist personalizada gerada a partir das palavras-chave coletadas no perfil (ex.: variações de `cherrypie` com anos), realizamos o login no formulário do PeakBook:

```bash
hydra -l RidgeRunner_84 -P cherry.txt -t 8 -f <TARGET_IP> -s 8080 http-post-form "/peakbook/:login=^USER^&password=^PASS^:F=Incorrect email/username or password."
```

A credencial válida encontrada foi `RidgeRunner_84:<SENHA_CENSURADA>`.

![Hydra encontrando credencial válida no PeakBook](images/05-hydra-peakbook-login.png)

---

### 5. Descoberta dos parâmetros DICOM

Dentro do PeakBook, na conversa privada entre `Ben Dit` e `Dr. Will Wellby`, há uma captura de tela do console **RadiantView Modality Console**.

![Mensagens privadas no PeakBook](images/06-peakbook-messages.png)

Abrindo o anexo em tamanho completo, obtemos os parâmetros necessários para associação DICOM:
- **Local / Calling AE Title:** `HAYWRD_XR1`
- **Called AE Title:** `<CALLED_AE_TITLE_CENSURADO>`

![Console RadiantView com detalhes da configuração DICOM](images/07-dicom-console-info.png)

---

### 6. Exploração do servidor DICOM (`C-STORE` Injection)

Usando `pydicom` e `pynetdicom`, enviamos um dataset `SecondaryCaptureImageStorage` via `C-STORE` com os *AE Titles* obtidos. O campo `InstitutionName` é vulnerável a injeção de comando:

- Primeiro validamos a execução de comandos fazendo uma requisição HTTP para um servidor local (`python3 -m http.server 8000`).
- Confirmado o status `(0000,0900)` (sucesso) e o callback recebido, enviamos o payload de shell reversa para nosso listener (`nc -lvnp 4444`).

![Envio do dataset DICOM via C-STORE com sucesso](images/08-dicom-cstore-test.png)

---

### 7. Acesso inicial e Flag de Usuário

Com a shell obtida como `orthanc`, localizamos e lemos a flag de usuário em `/var/lib/orthanc/user.txt`:

```bash
find / -name "user.txt" 2>/dev/null
cat /var/lib/orthanc/user.txt
```



![Shell como orthanc e leitura da flag user.txt](images/09-reverse-shell-user-flag.png)

---

### 8. Enumeração para escalada de privilégios (`cron`)

Verificando as tarefas agendadas do sistema em `/etc/cron.d/`, encontramos o arquivo `orthanc-backup`:

```bash
cat /etc/cron.d/orthanc-backup
```

Ele executa `/opt/cypher-imaging/bin/backup-archive.sh` a cada 5 minutos como `root`, operando sobre o diretório `/var/lib/orthanc/archive` (gravável pelo usuário `orthanc`).

![Enumeração do cron job orthanc-backup](images/10-cron-backup-enum.png)

---

### 9. Escalada de privilégios para `root` (*tar wildcard injection*)

Como o script de backup utiliza `tar` com curinga (`*`) dentro de `/var/lib/orthanc/archive`, criamos um script `exploit.sh` e os arquivos de argumento `--checkpoint=1` e `--checkpoint-action=exec=sh exploit.sh` para copiar `/bin/bash` com SUID (`4755`) e tornar `/root/root.txt` legível em `/tmp/root.txt`.

Após a execução do cron, acessamos o shell com privilégios elevados (`/tmp/rootbash -p`) e lemos a flag final:



![Escalada para root e leitura da flag root.txt](images/11-root-privesc-flag.png)

---

## Ferramentas Utilizadas

- `nmap`
- `cewl` / Python 3 (geração de wordlist)
- `hydra`
- `pydicom` / `pynetdicom`
- `nc` (Netcat)

---

## Mitigação

- **Higiene de senhas / OSINT:** Evitar reutilizar senhas e não baseá-las em informações públicas; aplicar MFA e políticas de bloqueio contra força bruta.
- **DICOM:** Nunca interpolar campos de metadados DICOM (`InstitutionName`, `PatientName`, etc.) diretamente em comandos de sistema; restringir acesso de rede ao serviço `11112/tcp` e não compartilhar capturas de configuração por canais inseguros.
- **Cron / `tar`:** Evitar o uso de curingas (`*`) sem `--` ou usar caminhos/listas explícitas; executar scripts de backup com menor privilégio possível.
