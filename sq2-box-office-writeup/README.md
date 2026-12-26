# TryHackMe — SQ2: Box Office (Writeup)

- **Sala:** [SQ2: Box Office](https://tryhackme.com/room/sq2-box-office-4npjbgdt)
- **Categoria:** File Forensics
- **Dificuldade:** Medium
- **Arquivo do desafio:** `challenge.mp4`


---

## Resumo

O desafio fornece apenas um arquivo de vídeo (`challenge.mp4`). A análise da estrutura do MP4 revela um átomo `free` anômalo contendo um payload oculto e um cabeçalho **ELF de 64 bits** em hexadecimal. Ao substituir os primeiros 64 bytes do arquivo original por esse cabeçalho ELF, o vídeo se transforma em um executável Linux que abre um jogo estilo *Sokoban* (**RANSOMMIT**). Ao posicionar as caixas corretamente nos tiles de letras, a flag é formada.

---

## Passo a Passo

### 1. Inspeção inicial (`file` e `exiftool`)

Verificamos o tipo de arquivo e os metadados básicos do `challenge.mp4`:

```bash
file challenge.mp4
exiftool challenge.mp4
```

O arquivo é um MP4 válido (`ISO Media, MP4 Base Media v1`), de **9.9 MB** e **0:46** de duração.

![Inspeção inicial com file e exiftool](images/01-file-exiftool.png)

---

### 2. Análise de bytes finais (`binwalk` e `xxd`)

Rodamos `binwalk` e inspecionamos o final do arquivo com `xxd`:

```bash
binwalk challenge.mp4
xxd challenge.mp4 | tail -80
```

No final do arquivo há bytes suspeitos/ofuscados que não parecem parte de um stream de mídia comum.

![Análise com binwalk e xxd](images/02-binwalk-xxd.png)

---

### 3. Localização e extração do bloco suspeito (`strings` e `dd`)

Listamos as strings com seus offsets em hexadecimal para identificar o início e o fim do bloco:

```bash
strings -t x challenge.mp4 | tail -100
```

![Offsets de strings no final do MP4](images/03-strings-offset.png)

Extraindo o bloco entre os offsets `0x964f27` e `0x9659c0` (2713 bytes) para `bloco.bin`:

```bash
dd if=challenge.mp4 of=bloco.bin bs=1 skip=$((0x964f27)) count=$((0x9659c0 - 0x964f27))
```

![Extração do bloco suspeito com dd](images/04-dd-extract-block.png)

---

### 4. Descoberta da chave XOR (`0x7a`)

Ao testar força bruta de XOR de 1 byte na string inicial encontrada (`u-;)...`), a chave `0x7a` revelou texto legível:

```text
XOR 7a: WASDMOVEUZUNDORRESETQQUIT;
```

Isso confirma que o conteúdo oculto está relacionado a um jogo com controles `WASD`, `U`/`Z` (undo), `R` (reset) e `Q` (quit).

![Resultado do brute force XOR com chave 0x7a](images/05-xor-7a-hint.png)

---

### 5. Extração do átomo `free` e recuperação do cabeçalho ELF

Analisando os atoms/boxes do MP4 com Python, encontramos um átomo `free` grande no offset `9845895` com tamanho `7487` bytes. Salvando seu conteúdo em `hidden.bin`, buscamos por um cabeçalho ELF em hexadecimal (`7f454c46...` com 128 caracteres hex / 64 bytes) e o gravamos em `elf_header.hex`:

```python
import re

data = open("challenge.mp4", "rb").read()
offset = 0
while offset + 8 <= len(data):
    size = int.from_bytes(data[offset:offset+4], "big")
    box_type = data[offset+4:offset+8]
    if box_type == b"free" and size > 100:
        print(f"free atom at {offset}, size {size}")
        payload = data[offset+8:offset+size]
        open("hidden.bin", "wb").write(payload)
        break
    offset += size

hidden = open("hidden.bin", "rb").read()
match = re.search(rb"7f454c46[0-9a-f]{120}", hidden)
hex_header = match.group().decode()
print("ELF header hex:", hex_header)
open("elf_header.hex", "w").write(hex_header)
```

![Extração do átomo free e cabeçalho ELF](images/06-free-atom-elf-header.png)

---

### 6. Reconstrução e execução do binário (`yeti.elf`)

Substituímos os primeiros 64 bytes do `challenge.mp4` pelo cabeçalho ELF extraído, damos permissão de execução e rodamos o binário:

```python
hex_header = open("elf_header.hex").read().strip()
header = bytes.fromhex(hex_header)
assert len(header) == 64

video = bytearray(open("challenge.mp4", "rb").read())
video[:64] = header
open("yeti.elf", "wb").write(video)
```

```bash
chmod +x yeti.elf
file yeti.elf
./yeti.elf
```

O arquivo é reconhecido como um executável `ELF 64-bit LSB executable, x86-64, statically linked` e abre o jogo **RANSOMMIT** (um puzzle estilo *Sokoban*).

![Execução do binário yeti.elf mostrando o jogo RANSOMMIT](images/07-yeti-elf-game.png)

---

### 7. Resolução do puzzle e Flag

O objetivo do jogo é empurrar as caixas (`A`, `B`, `C`, `D`) para os tiles de letras em ordem crescente da esquerda para a direita. Ao concluir o tabuleiro, a sequência de letras revela a flag:

> **Flag:** `[CENSURADO — formato XXX-XXXXX]`

![Tela final com a flag (CENSURAR antes de publicar)](images/08-flag.png)

---

## Ferramentas Utilizadas

- `file`
- `exiftool`
- `binwalk`
- `xxd`
- `strings`
- `dd`
- Python 3
