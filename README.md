# Monitor de Tráfego

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Plataforma](https://img.shields.io/badge/Plataforma-Windows-lightgrey)
![Licença](https://img.shields.io/badge/Licença-MIT-green)

Programa simples em Python que observa o tráfego da rede no Windows e avisa quando percebe comportamento suspeito. Ele usa **Scapy** e **Npcap** para capturar os pacotes e grava os avisos na tela e em um arquivo de log.

---

## O que ele detecta

| Ataque | O que é | Quando o aviso aparece (padrão) |
| :--- | :--- | :--- |
| **Port Scan** | Alguém testa várias portas para descobrir quais estão abertas | Mais de 10 portas diferentes em 5 segundos |
| **SYN Flood** | Excesso de pedidos de conexão para sobrecarregar um serviço | Mais de 20 pedidos em 5 segundos |
| **ICMP Flood** | Excesso de pings para sobrecarregar um equipamento | Mais de 15 pings em 5 segundos |

Os limites e o tempo podem ser alterados na hora de executar. Para ver todas as opções, use `python detector_ids.py --help`.

---

## Como funciona

1. **Captura.** O programa lê os pacotes que passam pela interface de rede escolhida.
2. **Separa por origem.** Para cada endereço IP de origem, ele guarda o que foi enviado nos últimos 5 segundos.
3. **Conta.** Ele conta quantas portas diferentes, pedidos de conexão e pings esse IP fez nesse período.
4. **Avisa.** Se a contagem passar do limite, mostra um alerta na tela e grava no log.
5. **Evita repetição.** Depois de um alerta, o mesmo aviso para o mesmo IP volta a aparecer apenas depois de 10 segundos.

### Detalhes do código

- Toda conexão TCP começa com um SYN ("quero conectar"). O programa conta apenas esse, para não contar respostas de conexões normais (função `is_syn_only`).
- Cada IP tem uma fila (`deque`) com o horário de cada pacote. Os registros mais antigos que 5 segundos saem da fila, então a contagem sempre reflete apenas o período recente.
- O programa usa o horário em que o pacote foi capturado (`obter_timestamp_seguro`) e garante que o tempo nunca volte para trás, mesmo se os pacotes chegarem fora de ordem.
- De tempos em tempos, IPs que pararam de enviar pacotes são removidos da memória (`limpar_dados_inativos`).
- Os alertas vão para o arquivo e para a tela. O arquivo é trocado automaticamente ao chegar em 1 MB, mantendo até 3 cópias antigas.

---

## Bibliotecas utilizadas

| Biblioteca | Origem | Uso no projeto |
| :--- | :--- | :--- |
| **Scapy** | Externa (precisa instalar) | Captura e leitura dos pacotes de rede; envio dos pacotes no teste |
| **Npcap** | Programa do Windows (precisa instalar) | Permite ao Scapy capturar pacotes, inclusive no loopback |
| `argparse` | Padrão do Python | Opções de linha de comando |
| `logging` | Padrão do Python | Alertas e arquivo de log com rotação |
| `collections` | Padrão do Python | `deque` e `defaultdict`, usados na contagem por IP |
| `ctypes` | Padrão do Python | Verifica se o terminal está como Administrador |
| `time` e `sys` | Padrão do Python | Horário dos pacotes e verificação do sistema |

Apenas o Scapy e o Npcap precisam ser instalados. As demais já vêm com o Python.

---

## Instalação

**1. Instalar o Python 3.10 ou superior**

Baixe em [python.org](https://www.python.org/downloads/) e marque a opção **Add Python to PATH** durante a instalação. Para conferir:

```bat
python --version
```

**2. Instalar o Npcap**

Baixe em [npcap.com](https://npcap.com/). Durante a instalação, marque *Support loopback traffic* (se a opção aparecer) e *Install Npcap in WinPcap API-compatible Mode*.

**3. Abrir o terminal como Administrador**

Abra o Prompt de Comando ou o PowerShell com a opção **Executar como administrador**. A captura de pacotes não funciona sem essa permissão.

**4. Baixar o projeto**

```bat
git clone https://github.com/jose-marcelo-jmc/monitor-trafego-ids.git
cd monitor-trafego-ids
```

Também é possível baixar o ZIP pelo GitHub e extrair na pasta de sua preferência.

**5. Instalar o Scapy**

```bat
pip install scapy
```

**6. Conferir a instalação**

```bat
python detector_ids.py --listar-ifaces
```

A lista de interfaces deve incluir `\Device\NPF_Loopback`. Se ela não aparecer, revise a instalação do Npcap.

---

## Como usar

**1. Testar se a captura funciona (opcional)**

```bash
python teste_captura.py
```

Se aparecerem pacotes na tela, a captura está funcionando. Para encerrar, use `Ctrl+C`.

**2. Ver as interfaces de rede disponíveis**

```bash
python detector_ids.py --listar-ifaces
```

**3. Iniciar o monitor**

```bash
python detector_ids.py
```

Por padrão ele usa a interface de loopback (`\Device\NPF_Loopback`), que serve para testes no próprio computador. Para escolher outra interface:

```bash
python detector_ids.py --iface "NOME_DA_INTERFACE"
```

---

## Testando o monitor localmente

O teste usa dois terminais: o terminal 1 executa o monitor e o terminal 2 envia um ataque simulado para `127.0.0.1` (o próprio computador).

### O que é o `simular_testes.py`

O `simular_testes.py` é um script de teste. Ele não vem junto com o projeto: é criado por um comando no passo 2 e fica na pasta atual. Depois, é executado no passo 3.

O script usa o Scapy para montar e enviar pacotes que se comportam como um ataque. Como o destino é `127.0.0.1`, nada sai do computador.

| Etapa | O que envia | Alerta (limite) |
| :--- | :--- | :--- |
| 1 | 12 portas diferentes (2000 a 2011) | PORT SCAN (10 portas) |
| 2 | 25 pedidos de conexão na porta 8080 | SYN FLOOD (20 pedidos) |
| 3 | 20 pings | ICMP FLOOD (15 pings) |

Cada etapa envia mais pacotes do que o limite do alerta correspondente. Há uma pausa de 2 segundos entre as etapas, para que os alertas apareçam separados.

### Passo a passo

**Preparação:** abra dois terminais (terminal 1 e terminal 2) **como Administrador** e entre na pasta do projeto nos dois:

```bat
cd /d "D:\BACKup\26 - PROJETOS PYTHON\PROJETOS\DIA 1\01-ids_simples - PUBLICAR-01"
```

**Passo 1. Terminal 1: iniciar o monitor**

```bat
python detector_ids.py --log teste_alertas.log
```

Deixe essa janela aberta. Ela escuta a interface `\Device\NPF_Loopback`.

**Passo 2. Terminal 2: criar o `simular_testes.py`**

```bat
python -c "open('simular_testes.py','w',encoding='utf-8').write('import time\nfrom scapy.all import ICMP, IP, TCP, send\n\nALVO = \x27127.0.0.1\x27\n\nfor p in range(2000, 2012):\n    send(IP(dst=ALVO) / TCP(dport=p, flags=\x27S\x27), verbose=False)\n    time.sleep(0.05)\ntime.sleep(2)\n\nfor _ in range(25):\n    send(IP(dst=ALVO) / TCP(dport=8080, flags=\x27S\x27), verbose=False)\n    time.sleep(0.05)\ntime.sleep(2)\n\nfor _ in range(20):\n    send(IP(dst=ALVO) / ICMP(), verbose=False)\n    time.sleep(0.05)\n\nprint(\x27Simulacao concluida.\x27)\n')"
```

**Passo 3. Terminal 2: executar a simulação**

```bat
python simular_testes.py
```

Leva cerca de 10 segundos e termina com `Simulacao concluida.`

**Passo 4. Conferir os alertas**

No terminal 1 devem aparecer os três alertas:

```text
[ALERTA] Possível PORT SCAN de 127.0.0.1 (11 portas SYN em 5.0s -> destino 127.0.0.1)
[ALERTA] Possível SYN FLOOD de 127.0.0.1 (21 SYNs em 5.0s -> destino 127.0.0.1:8080)
[ALERTA] Possível ICMP FLOOD de 127.0.0.1 (16 pings em 5.0s -> destino 127.0.0.1)
```

No terminal 2, confira o arquivo de log:

```bat
type teste_alertas.log
```

> `simular_testes.py` e `*.log` são arquivos de teste local. Coloque-os no `.gitignore` para não enviá-los ao repositório.

---

## Arquivos

```text
monitor-trafego-ids/
├── detector_ids.py     # Programa principal
├── teste_captura.py    # Testa se a captura de pacotes funciona
└── README.md
```

---

## Limitações

- Um mesmo ataque pode gerar dois alertas. Por exemplo, um Port Scan rápido também envia muitos pedidos de conexão e pode ativar o SYN Flood.
- Em testes no próprio computador, não coloque `127.0.0.1` na `--allowlist`, ou todo o tráfego local será ignorado.
- Os limites são fixos: varreduras muito lentas ou ataques vindos de muitos IPs ao mesmo tempo não são detectados.
- O programa apenas **avisa**. Ele não bloqueia nenhum IP.
- Foi testado no loopback. Para monitorar a rede real, use `--iface`.
- Funciona somente no Windows.

Projeto com finalidade educacional. Use apenas em redes e equipamentos que você tem autorização para monitorar.

---

## Licença

Distribuído sob a licença **MIT**.
