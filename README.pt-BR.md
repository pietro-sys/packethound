# 🐕 PacketHound

[🇺🇸 English](README.md) | 🇧🇷 Português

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
| `bruteforce` | Muitas tentativas de login em pouco tempo (FTP, HTTP, SSH...) | ✅ pronto |
| `arpspoof` | ARP spoofing e ataque homem-no-meio (MITM) | ✅ pronto |
| `dns` | Túnel DNS (exfiltração de dados) e DGA (malware) | ✅ pronto |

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

O detector só alerta senhas que **o servidor aceitou** (FTP `230`, HTTP diferente de `401`).
Numa força bruta com 1000 senhas erradas, você recebe 1 alerta com a senha que funcionou,
e não 1000 alertas de ruído.

**Limitação conhecida:** cada pacote é analisado sozinho, sem remontar o fluxo TCP.
Um login dividido em vários pacotes pode passar despercebido.

> Filtro equivalente no Wireshark: `ftp.request.command == "PASS" || http.authorization || http.request.method == "POST"`

## Como funciona o detector de força bruta

Ferramentas como o Hydra testam milhares de senhas seguidas. Isso deixa dois rastros na rede:

1. **Respostas de falha do servidor**, quando o protocolo é legível:
   FTP `530 Login incorrect`, HTTP `401 Unauthorized`
2. **Muitas conexões novas para uma porta de login**. Isso funciona até com
   protocolos **criptografados** como o SSH, onde não dá para ler nada.

Tudo é contado numa **janela deslizante de 60 segundos**: errar a senha 5 vezes
numa semana é normal, mas errar 5 vezes em um minuto não é.

```
[ALTA] bruteforce: 192.168.56.101 -> 192.168.56.102 | FTP: 6 logins falharam em 60s e depois o login DEU CERTO
[MEDIA] bruteforce: 192.168.56.101 -> 192.168.56.102 | HTTP: 20 logins falharam em 60s
[MEDIA] bruteforce: 192.168.56.101 -> 192.168.56.102 | SSH: 40 conexões em 60s
```

Se depois das falhas vier um login aceito, **o ataque deu certo** e a gravidade sobe para alta.

| Limite | Valor padrão |
|---|---|
| Janela de tempo | 60 s |
| Falhas de login na janela | 5 |
| Conexões novas na janela (portas de login) | 15 |

> Filtro equivalente no Wireshark: `ftp.response.code == 530 || http.response.code == 401`

## Como funciona o detector de ARP spoofing

O ARP liga endereços IP a endereços MAC ("192.168.56.1 está no MAC 0a:00:...").
Ele **não tem autenticação**: qualquer máquina pode responder, mesmo sem ninguém
ter perguntado. No ataque **homem-no-meio**, o atacante diz à vítima "o roteador sou eu"
e diz ao roteador "a vítima sou eu". A partir daí, todo o tráfego passa por ele.

O detector guarda o primeiro MAC visto para cada IP e procura:

| Situação | Gravidade |
|---|---|
| Um MAC se passando por **2 ou mais IPs** (homem-no-meio) | alta |
| Um MAC se passando por um IP **repetidamente** | média |
| Um IP que mudou de MAC **uma vez** (troca de placa de rede, DHCP) | baixa |

```
[ALTA] arpspoof: 08:00:27:aa:aa:aa -> 192.168.56.1 | MAC 08:00:27:aa:aa:aa se passa por 192.168.56.1 e também por 192.168.56.102: homem-no-meio | MAC original: 0a:00:27:00:00:01 | impostor é o 192.168.56.101
```

O alerta também conta as **respostas que ninguém pediu** (é assim que `arpspoof` e
`ettercap` agem), mostra **para quem o atacante mentiu** e revela o **IP verdadeiro do impostor**.

**Limitação conhecida:** se a captura já começar com a rede envenenada, o primeiro
MAC visto pode ser o do atacante, e os papéis se invertem.

> Filtro equivalente no Wireshark: `arp.duplicate-address-detected || arp.opcode == 2`

## Como funciona o detector de DNS suspeito

Quase toda rede deixa o DNS passar, mesmo as mais fechadas. Por isso atacantes o usam
como canal escondido. O detector procura dois comportamentos:

**1. Túnel DNS (exfiltração, ex.: iodine, dnscat2).** Os dados roubados vão *dentro* do nome consultado:

```
mzxw6ytboi3dmnzqgezdgnbvgy3tqojq.0.t.exfil.example
on2hezlbmrsxe4tfmnzgk3tjmfzxi5dv.1.t.exfil.example
...
```

O sinal é **muitos subdomínios diferentes** sob o mesmo domínio, **longos** ou com
**entropia alta**. A [entropia de Shannon](packethound/utils.py) mede o quão "aleatório"
é um texto: `google` dá ~1,9 bits por caractere, e dado em base32 passa de 4.
O alerta também estima **quantos dados vazaram**.

**2. DGA (Domain Generation Algorithm).** Malwares geram centenas de domínios aleatórios
(`xkqjzpwm.com`, `bqvtrhlz.net`...) até achar o servidor do criminoso. Quase todos
não existem, então o sinal é **muitas respostas NXDOMAIN** ("não existe") em pouco tempo.

```
[ALTA] dns: 192.168.56.102 -> exfil.example | possível túnel DNS: 68 subdomínios únicos de *.exfil.example (entropia média 4.3, ~2.0 KB de dados codificados nos nomes)
[ALTA] dns: 192.168.56.102 -> servidor DNS | possível malware (DGA): 30 domínios inexistentes consultados em 60s
```

Casos que **não** geram alerta, e há testes para cada um: navegação normal, um erro de
digitação, um CDN com `img1`, `img2`, `img3`... (muitos nomes, mas simples) e um programa
mal configurado repetindo o mesmo domínio inexistente.

**Limitação conhecida:** o domínio base é sempre os 2 últimos rótulos, então
`site.com.br` é agrupado como `com.br`.

> Filtro equivalente no Wireshark: `dns.flags.rcode == 3 || len(dns.qry.name) > 50`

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
├── utils.py          # janela deslizante e entropia de Shannon
└── detectors/
    ├── __init__.py   # lista de detectores ativos
    ├── portscan.py   # detector de varredura de portas
    ├── cleartext.py  # detector de senhas em texto puro
    ├── bruteforce.py # detector de força bruta
    ├── arpspoof.py   # detector de ARP spoofing / homem-no-meio
    └── dns.py        # detector de túnel DNS e DGA
tests/                # testes com pytest
samples/              # capturas de exemplo
```

## Aviso

Projeto educacional. As capturas de exemplo são sintéticas, e os testes reais
foram feitos em laboratório isolado (Kali + Metasploitable 2 em rede host-only).
Analise apenas tráfego de redes que você tem autorização para monitorar.

## Licença

[MIT](LICENSE)
