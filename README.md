# 🐕 PacketHound

**Detector de ataques de rede em arquivos `.pcap`, escrito em Python com Scapy.**

Você entrega uma captura de tráfego (do Wireshark, tcpdump...) e o PacketHound
aponta o que parece ataque, como um analista de SOC faria.

```
$ packethound samples/portscan.pcap
PacketHound 0.1.0 - 2202 pacotes lidos de samples/portscan.pcap

[ALTA] portscan: 192.168.56.101 -> 192.168.56.102 | SYN enviado para 1024 portas diferentes

Total: 1 alerta(s).
```

## Detectores

| Detector | O que procura | Status |
|---|---|---|
| `portscan` | Varredura de portas (ex.: `nmap -sS`) | ✅ pronto |
| `cleartext` | Senhas em texto puro (FTP, HTTP Basic, formulário HTTP) | ✅ pronto |
| `bruteforce` | Muitas tentativas de login seguidas | 🔜 em breve |
| `arpspoof` | Um IP respondendo com dois MACs diferentes | 🔜 em breve |
| `dns` | Consultas DNS suspeitas (tunelamento) | 🔜 em breve |

## Como funciona o detector de varredura

Numa varredura SYN, o atacante manda um pacote com só a flag **SYN**
("quero abrir conexão") para **muitas portas diferentes** do mesmo alvo.
Um usuário normal abre conexões para poucas portas (80, 443...).

O detector conta, para cada par *(origem, destino)*, quantas portas
**diferentes** receberam SYN sem ACK. Passou de 20 → alerta.
A gravidade sobe com o número de portas (20+ baixa, 100+ média, 500+ alta).

> Filtro equivalente no Wireshark: `tcp.flags.syn == 1 && tcp.flags.ack == 0`

## Como funciona o detector de senhas em texto puro

Protocolos sem criptografia mandam usuário e senha "abertos" na rede:

| Protocolo | Como a senha aparece |
|---|---|
| FTP | comandos `USER msfadmin` e `PASS msfadmin` |
| HTTP Basic | `Authorization: Basic YWRtaW46...`, que é só base64 (não é criptografia) |
| Formulário HTTP | corpo do POST: `username=admin&password=...` |

```
[ALTA] cleartext: 192.168.56.101 -> 192.168.56.102 | FTP: login de 'msfadmin' com senha em texto puro (m*******)
[ALTA] cleartext: 192.168.56.1 -> 192.168.56.102 | HTTP Basic: login de 'admin' com senha em texto puro (a*******)
[ALTA] cleartext: 192.168.56.1 -> 192.168.56.102 | HTTP form: login de 'admin' com senha em texto puro (p*******)
```

**As senhas são mascaradas no alerta.** Um detector de segurança não deve
virar um vazador de senhas, e há um teste garantindo isso.

**Limitação conhecida:** cada pacote é analisado sozinho, sem remontar o fluxo TCP.
Um login dividido em vários pacotes pode passar despercebido.

> Filtro equivalente no Wireshark: `ftp.request.command == "PASS" || http.authorization || http.request.method == "POST"`

## Instalação

```bash
git clone https://github.com/pietro-sys/packethound.git
cd packethound
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
```

## Uso

```bash
packethound captura.pcap
```

Código de saída: `0` = nada encontrado, `1` = alertas encontrados, `2` = erro ao ler o arquivo.
Isso permite usar a ferramenta em scripts e pipelines.

## Tráfego de teste sem precisar de laboratório

O módulo [`packethound/traffic.py`](packethound/traffic.py) **gera tráfego falso**
com o Scapy (nada é enviado para a rede). É assim que os testes funcionam,
e também como os arquivos em `samples/` foram criados:

```bash
python scripts/make_samples.py
```

Os `.pcap` gerados abrem normalmente no Wireshark.

## Testes

```bash
pytest
```

## Estrutura

```
packethound/
├── cli.py            # linha de comando
├── models.py         # classe Alert
├── traffic.py        # gerador de tráfego falso (Scapy)
└── detectors/
    ├── __init__.py   # lista de detectores ativos
    ├── portscan.py   # detector de varredura de portas
    └── cleartext.py  # detector de senhas em texto puro
tests/                # testes com pytest
samples/              # capturas de exemplo
```

## Aviso

Projeto educacional. As capturas de exemplo são sintéticas, e os testes reais
foram feitos em laboratório isolado (Kali + Metasploitable 2 em rede host-only).
Analise apenas tráfego de redes que você tem autorização para monitorar.

## Licença

[MIT](LICENSE)
