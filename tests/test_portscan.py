from scapy.utils import wrpcap

from packethound import cli
from packethound.detectors import portscan
from packethound.traffic import ATTACKER, TARGET, normal_browsing, syn_scan


def test_detecta_varredura_completa():
    alerts = portscan.detect(syn_scan(ports=range(1, 1025)))

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.src == ATTACKER
    assert alert.dst == TARGET
    assert alert.details["port_count"] == 1024
    assert alert.severity == "alta"


def test_trafego_normal_nao_gera_alerta():
    assert portscan.detect(normal_browsing(connections=200)) == []


def test_respostas_do_alvo_nao_contam_como_varredura():
    # O alvo responde SYN-ACK de muitas portas; isso NÃO é ele atacando.
    alerts = portscan.detect(syn_scan(ports=range(1, 200), open_ports=range(1, 200)))
    assert all(a.src == ATTACKER for a in alerts)


def test_limite_de_portas():
    abaixo = syn_scan(ports=range(1, portscan.DEFAULT_THRESHOLD))      # 19 portas
    no_limite = syn_scan(ports=range(1, portscan.DEFAULT_THRESHOLD + 1))  # 20 portas

    assert portscan.detect(abaixo) == []
    assert len(portscan.detect(no_limite)) == 1


def test_varredura_escondida_no_meio_de_trafego_normal():
    packets = normal_browsing(connections=100) + syn_scan(ports=range(1, 101))
    alerts = portscan.detect(packets)

    assert [a.src for a in alerts] == [ATTACKER]
    assert alerts[0].severity == "media"


def test_cli_le_arquivo_pcap(tmp_path, capsys):
    arquivo = tmp_path / "scan.pcap"
    wrpcap(str(arquivo), syn_scan(ports=range(1, 101)))

    codigo = cli.main([str(arquivo)])

    saida = capsys.readouterr().out
    assert codigo == 1
    assert "portscan" in saida
    assert ATTACKER in saida


def test_cli_arquivo_inexistente(tmp_path):
    assert cli.main([str(tmp_path / "nao-existe.pcap")]) == 2
