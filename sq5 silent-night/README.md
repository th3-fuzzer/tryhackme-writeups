# TryHackMe — SQ5: Silent Night

- **Platform:** TryHackMe ([sq5-silent-night-h2rt6drm](https://tryhackme.com/room/sq5-silent-night-h2rt6drm))
- **Category:** Memory Forensics, Windows Reverse Engineering & Network Analysis
- **Artifacts:** `memory.mem`, `capture.pcapng`
- **Tools:** Volatility 3 (`2.28.2`), Ghidra, CyberChef, Wireshark, Python 3 (`pycryptodome`)

## 1. Análise inicial de memória (Volatility 3)

O primeiro passo foi listar os processos ativos na imagem de memória `memory.mem` usando o plugin `windows.pslist` do Volatility 3:

```powershell
py .\vol.py -f "C:\Users\Administrator\Desktop\artifacts\memory.mem" windows.pslist
```

![Listando processos com Volatility 3](images/01-pslist.png)

Na listagem, um processo chamou atenção: `DepotView.exe` (PID `8844`, PPID `2720`).

![Processo suspeito DepotView.exe](images/02-pid-suspeito.png)

Ao verificar a linha de comando, confirmamos que ele estava sendo executado a partir do diretório local do usuário:

```text
"C:\Users\clara.frost\AppData\Local\CypherCreek\DepotView\DepotView.exe"
```

![Linha de comando do DepotView.exe](images/03-cmdline-depotview.png)

## 2. Extração da DLL e busca por strings

Com o PID suspeito identificado, extraímos os arquivos mapeados em memória do processo usando `windows.dumpfiles`:

```powershell
py .\vol.py -q -o .\out -f "C:\Users\Administrator\Desktop\artifacts\memory.mem" windows.dumpfiles --pid 8844
```

Entre os arquivos extraídos apareceram `DepotView.exe` e duas cópias de `version.dll` — um forte indício de *DLL sideloading*.

![Arquivos extraídos do PID 8844](images/04-dumpfiles.png)

Buscando pela string `DEPOT_SESSION` nos arquivos `*version*.img` extraídos, encontramos uma correspondência dentro de `file.0xd9097116e970.0xd90973a8ed90.ImageSectionObject.version.dll.img`:

```powershell
Select-String -Path ".\out\*version*.img" -Pattern "DEPOT_SESSION" -Encoding Ascii
```

![String DEPOT_SESSION encontrada na version.dll](images/05-depot-session-string.png)

## 3. Engenharia reversa no Ghidra (`version.dll`)

Abrindo a `version.dll` extraída no Ghidra e pesquisando por `"DEPOT_SESSION"`, chegamos diretamente à função exportada `VerQueryValueW`.

![Busca por DEPOT_SESSION no Ghidra](images/06-ghidra-search.png)

Analisando a função, o comportamento fica claro:
1. Ela intercepta chamadas cujo parâmetro é `L"\\StringFileInfo\\040904b0\\DepotToken"`.
2. Lê a variável de ambiente `DEPOT_SESSION` com `GetEnvironmentVariableA`.
3. Entra em um loop de `0x17` (23) bytes aplicando uma operação **XOR** entre cada byte da variável de ambiente (usada ciclicamente) e o buffer em `DAT_7fff006920b0`.

![Loop XOR em VerQueryValueW](images/07-ghidra-xor-loop.webp)

Inspecionando o endereço `7fff006920b0` no *Bytes viewer*, recuperamos os 23 bytes ofuscados:

```text
17 0b 7a 3d 79 5c 76 6d 0f 1c 5e 59 30 6c 0b 03 44 19 6a 04 2b 01 1e
```

![Bytes em DAT_7fff006920b0](images/08-ghidra-xor-bytes.png)

## 4. Primeira parte da flag (CyberChef)

Para recuperar o valor da variável `DEPOT_SESSION`, usamos o plugin `windows.envars` do Volatility 3 no processo `DepotView.exe` (PID `8844`), obtendo `CC7F-4E2A-91D3`:

![Variável de ambiente DEPOT_SESSION no Volatility 3](images/08b-envars-depot-session.webp)

No CyberChef, aplicamos a operação **XOR** usando os 23 bytes encontrados (em *Hex*) e o valor da sessão `CC7F-4E2A-91D3CC7F-4E2A` como entrada, revelando a **primeira parte da flag**.


![Decodificação da primeira parte no CyberChef](images/09-cyberchef-parte1.png)

## 5. Análise de tráfego de rede (Wireshark)

Passando para o arquivo `capture.pcapng`, filtramos o campo `SNI` dos handshakes TLS:

```text
tls.handshake.extensions_server_name
```

Entre os domínios legítimos, destacou-se o pacote `14238` com destino a `192.168.1.141` e `SNI=silent-night.thm`.

![Filtro SNI no Wireshark mostrando silent-night.thm](images/10-wireshark-sni.png)

Seguindo o fluxo TCP (`tcp.stream == 84`), inspecionamos o certificado TLS do servidor (pacote `14240`), contendo o *subject* relacionado a `Cypher Creek Supply Depot` / `silent-night.thm` e sua chave pública RSA.

![Certificado TLS no Wireshark](images/11-wireshark-certificado.png)

No mesmo fluxo TCP, o pacote `14244` (`192.168.1.141` → `10.0.0.15`) traz uma resposta JSON (`application/json`) contendo os campos `depot`, `manifest`, `cipher`, `key`, `encoding` e o valor cifrado em `sealed`:

![JSON com campo sealed no Wireshark](images/11b-wireshark-sealed-json.webp)

## 6. Descriptografia RC4 e flag final

Com a primeira parte da flag obtida na `version.dll` e o bloco cifrado (`sealed = "dc1d91063867819b6ed4940a6eba2dede7b7a87c35058190"`), usamos um script Python com `ARC4` (RC4) usando a primeira parte da flag como chave para descriptografar a segunda metade e concatenar o resultado final:

```python
from Cryptodome.Cipher import ARC4
from binascii import unhexlify

sealed = unhexlify("dc1d91063867819b6ed4940a6eba2dede7b7a87c35058190")
key = b"THM{<primeira_parte>}"

cipher = ARC4.new(key)
result = cipher.decrypt(sealed)

print(key.decode() + result.decode())
```


![Descriptografia RC4 e obtenção da flag final](images/12-rc4-flag-final.png)

## 7. Lições aprendidas e mitigação

- **DLL sideloading em diretórios graváveis:** aplicações executadas a partir de `AppData\Local` podem carregar DLLs maliciosas colocadas no mesmo diretório.
- **Uso de XOR/RC4 com segredos embutidos:** ofuscação simples em binários e variáveis de ambiente não protege dados contra engenharia reversa.
- **Monitoramento de memória e rede:** correlacionar processos anômalos (`Volatility 3`), análise estática (`Ghidra`) e `SNI` no tráfego TLS (`Wireshark`) permite reconstruir toda a cadeia de ataque.

## Referências

- [Volatility 3](https://github.com/volatilityfoundation/volatility3)
- [Ghidra](https://ghidra-sre.org/)
- [CyberChef](https://gchq.github.io/CyberChef/)
- [Wireshark](https://www.wireshark.org/)
