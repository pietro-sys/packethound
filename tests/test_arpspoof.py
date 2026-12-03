from scapy.utils import wrpcap

from packethound import cli
from packethound.detectors import arpspoof
from packethound.traffic import (
    ATTACKER,
    GATEWAY,
    MACS,
    TARGET,
    arp_mitm,
    arp_nic_change,
    arp_normal,
    ftp_bruteforce,
    syn_scan,
)


def test_arp_normal_nao_gera_alerta():
    assert arpspoof.detect(arp_normal()) == []


def test_detecta_homem_no_meio():
    alerts = arpspoof.detect(arp_normal() + arp_mitm(rounds=10))

    assert len(alerts) == 2  # um para cada IP roubado
    assert {a.dst for a in alerts} == {GATEWAY, TARGET}
    for a in alerts:
        assert a.severity == "alta"
        assert a.src == MACS[ATTACKER]
        assert a.details["impostor_ip"] == ATTACKER
        assert a.details["stolen_ips"] == sorted([GATEWAY, TARGET])
        assert "homem-no-meio" in a.message


def test_conta_respostas_que_ninguem_pediu():
    alerts = arpspoof.detect(arp_normal() + arp_mitm(rounds=10))
    for a in alerts:
        assert a.details["unsolicited_replies"] == 10
        assert a.details["claims"] == 10


def test_sabe_para_quem_o_atacante_mentiu():
    alerts = {a.dst: a for a in arpspoof.detect(arp_normal() + arp_mitm())}
    # disse à vítima que era o roteador, e ao roteador que era a vítima
    assert alerts[GATEWAY].details["lied_to"] == [TARGET]
    assert alerts[TARGET].details["lied_to"] == [GATEWAY]


def test_troca_de_placa_de_rede_e_gravidade_baixa():
    alerts = arpspoof.detect(arp_normal() + arp_nic_change(ip=TARGET))

    assert len(alerts) == 1
    assert alerts[0].severity == "baixa"
    assert alerts[0].details["original_mac"] == MACS[TARGET]


def test_se_passar_por_um_ip_so_repetidamente_e_gravidade_media():
    # Atacante só engana a vítima (não o roteador): metade de um MITM
    so_um_lado = [p for p in arp_mitm(rounds=10) if p.psrc == GATEWAY]
    alerts = arpspoof.detect(arp_normal() + so_um_lado)

    assert len(alerts) == 1
    assert alerts[0].severity == "media"
    assert alerts[0].dst == GATEWAY


def test_resposta_pedida_nao_conta_como_nao_solicitada():
    alerts = arpspoof.detect(arp_normal() + arp_normal())
    assert alerts == []


def test_arp_probe_sem_ip_e_ignorado():
    from packethound.traffic import _arp
    probe = _arp(1, "08:00:27:dd:dd:dd", "0.0.0.0", "00:00:00:00:00:00", TARGET,
                 eth_dst="ff:ff:ff:ff:ff:ff")
    assert arpspoof.detect(arp_normal() + [probe, probe]) == []


def test_outros_ataques_nao_viram_arpspoof():
    assert arpspoof.detect(syn_scan() + ftp_bruteforce()) == []


def test_cli_mostra_homem_no_meio(tmp_path, capsys):
    arquivo = tmp_path / "mitm.pcap"
    wrpcap(str(arquivo), arp_normal() + arp_mitm())

    assert cli.main([str(arquivo)]) == 1
    saida = capsys.readouterr().out
    assert "arpspoof" in saida
    assert "homem-no-meio" in saida
