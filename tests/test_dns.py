from scapy.utils import wrpcap

from packethound import cli
from packethound.detectors import dns
from packethound.traffic import (
    CLIENT,
    TARGET,
    arp_normal,
    dns_cdn,
    dns_dga,
    dns_normal,
    dns_tunnel,
    syn_scan,
)
from packethound.utils import shannon_entropy


# --- Funções auxiliares ------------------------------------------------------

def test_entropia():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert shannon_entropy("abab") == 1.0
    assert shannon_entropy("google") < 2.5
    assert shannon_entropy("mzxw6ytboi3dmnzq") > 3.5


def test_separa_subdominio_do_dominio_base():
    assert dns.split_name("abc.t.exfil.example.") == ("abc.t", "exfil.example")
    assert dns.split_name("github.com") == ("", "github.com")
    assert dns.split_name("WWW.Google.com") == ("www", "google.com")


# --- Túnel DNS ---------------------------------------------------------------

def test_detecta_tunel_dns():
    alerts = dns.detect(dns_tunnel(client=TARGET, domain="t.exfil.example"))

    assert len(alerts) == 1
    a = alerts[0]
    assert a.details["kind"] == "tunnel"
    assert a.src == TARGET
    assert a.dst == "exfil.example"
    assert a.details["avg_entropy"] > dns.ENTROPY_THRESHOLD
    assert a.details["main_qtype"] == "TXT"


def test_estima_quantos_dados_vazaram():
    dados = b"x" * 3000
    alerts = dns.detect(dns_tunnel(data=dados))
    # base32 aumenta o tamanho em 8/5: 3000 bytes viram ~4800 caracteres
    assert 4500 < alerts[0].details["encoded_bytes"] < 5200


def test_poucos_subdominios_nao_e_tunel():
    pequeno = dns_tunnel(data=b"oi" * 100)  # só ~11 consultas
    assert dns.detect(pequeno) == []


def test_cdn_com_muitos_nomes_simples_nao_e_tunel():
    # img0.cdn.example, img1.cdn.example... muitos nomes, mas curtos e previsíveis
    assert dns.detect(dns_cdn(count=60)) == []


# --- DGA ---------------------------------------------------------------------

def test_detecta_dga():
    alerts = dns.detect(dns_dga(client=TARGET, count=30, interval=1.0))

    assert len(alerts) == 1
    a = alerts[0]
    assert a.details["kind"] == "dga"
    assert a.src == TARGET
    assert a.details["nxdomains_in_window"] == 30


def test_dga_lento_fica_abaixo_do_limite():
    # 30 domínios inexistentes, mas um a cada 10 minutos
    assert dns.detect(dns_dga(count=30, interval=600)) == []


def test_repetir_o_mesmo_dominio_errado_nao_e_dga():
    # Um programa mal configurado tentando o mesmo nome 50 vezes
    from packethound.traffic import _dns_exchange
    repetido = [p for i in range(50)
                for p in _dns_exchange(CLIENT, "servidor-antigo.local", nxdomain=True,
                                       when=1_700_000_000 + i, qid=i)]
    assert dns.detect(repetido) == []


# --- Falsos positivos gerais --------------------------------------------------

def test_navegacao_normal_nao_gera_alerta():
    assert dns.detect(dns_normal()) == []


def test_outros_protocolos_sao_ignorados():
    assert dns.detect(syn_scan() + arp_normal()) == []


def test_cli_tunel_e_dga_juntos(tmp_path, capsys):
    arquivo = tmp_path / "dns.pcap"
    wrpcap(str(arquivo), dns_normal() + dns_tunnel() + dns_dga())

    assert cli.main([str(arquivo)]) == 1
    saida = capsys.readouterr().out
    assert "túnel DNS" in saida
    assert "DGA" in saida
