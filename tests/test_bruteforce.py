from scapy.utils import wrpcap

from packethound import cli
from packethound.detectors import bruteforce, cleartext, portscan
from packethound.traffic import (
    ATTACKER,
    TARGET,
    ftp_bruteforce,
    ftp_login,
    http_basic_bruteforce,
    normal_browsing,
    ssh_bruteforce,
    syn_scan,
)


# --- Janela deslizante ------------------------------------------------------

def test_janela_deslizante():
    assert bruteforce.max_in_window([]) == 0
    assert bruteforce.max_in_window([0, 10, 20], window=60) == 3
    assert bruteforce.max_in_window([0, 100, 200], window=60) == 1
    # o maior grupo está no meio
    assert bruteforce.max_in_window([0, 500, 501, 502, 503, 900], window=60) == 4
    # a ordem de entrada não importa
    assert bruteforce.max_in_window([503, 0, 501, 900, 500, 502], window=60) == 4


# --- Detecção ---------------------------------------------------------------

def test_detecta_forca_bruta_ftp():
    alerts = bruteforce.detect(ftp_bruteforce(passwords=[f"s{i}" for i in range(30)]))

    assert len(alerts) == 1
    a = alerts[0]
    assert (a.src, a.dst) == (ATTACKER, TARGET)
    assert a.details["service"] == "FTP"
    assert a.details["failures_in_window"] == 30
    assert a.details["compromised"] is False
    assert a.severity == "media"


def test_forca_bruta_que_deu_certo_e_gravidade_alta():
    senhas = ["123456", "admin", "root", "toor", "password", "msfadmin", "nunca-testada"]
    alerts = bruteforce.detect(ftp_bruteforce(passwords=senhas, correct="msfadmin"))

    assert len(alerts) == 1
    assert alerts[0].severity == "alta"
    assert alerts[0].details["compromised"] is True
    assert alerts[0].details["total_failures"] == 5
    assert "DEU CERTO" in alerts[0].message


def test_detecta_forca_bruta_ssh_pelas_conexoes():
    alerts = bruteforce.detect(ssh_bruteforce(attempts=40, interval=1.0))

    assert len(alerts) == 1
    assert alerts[0].details["service"] == "SSH"
    assert alerts[0].details["connections_in_window"] >= bruteforce.CONNECTION_THRESHOLD


def test_detecta_forca_bruta_http_basic():
    alerts = bruteforce.detect(http_basic_bruteforce(attempts=20))

    assert len(alerts) == 1
    assert alerts[0].details["service"] == "HTTP"
    assert alerts[0].details["failures_in_window"] == 20


# --- Falsos positivos -------------------------------------------------------

def test_usuario_que_errou_a_senha_uma_vez_nao_e_ataque():
    alerts = bruteforce.detect(ftp_bruteforce(passwords=["errei", "certa"], correct="certa"))
    assert alerts == []


def test_tentativas_espalhadas_no_tempo_nao_sao_ataque():
    # 30 senhas erradas, mas uma a cada 10 minutos: fica abaixo do limite na janela
    lento = ftp_bruteforce(passwords=[f"s{i}" for i in range(30)], interval=600)
    assert bruteforce.detect(lento) == []


def test_ssh_com_poucas_conexoes_nao_e_ataque():
    assert bruteforce.detect(ssh_bruteforce(attempts=5)) == []


def test_varredura_de_portas_nao_vira_forca_bruta():
    # O nmap toca a porta 22 só uma vez: isso é portscan, não força bruta
    assert bruteforce.detect(syn_scan() + normal_browsing()) == []


def test_forca_bruta_ssh_nao_vira_varredura():
    # 40 conexões, mas todas para a MESMA porta: não é portscan
    assert portscan.detect(ssh_bruteforce(attempts=40)) == []


# --- Integração com o detector cleartext -------------------------------------

def test_cleartext_mostra_so_a_senha_que_funcionou():
    senhas = [f"errada{i}" for i in range(20)] + ["msfadmin"]
    alerts = cleartext.detect(ftp_bruteforce(passwords=senhas, correct="msfadmin"))

    assert len(alerts) == 1  # e não 21!
    assert alerts[0].details["password_masked"] == "m*******"


def test_cli_ataque_completo(tmp_path, capsys):
    """Ataque em etapas: varredura -> força bruta FTP -> login."""
    ataque = syn_scan() + ftp_bruteforce(
        passwords=["123456", "admin", "root", "toor", "password", "msfadmin"],
        correct="msfadmin",
    )
    arquivo = tmp_path / "ataque.pcap"
    wrpcap(str(arquivo), ataque)

    assert cli.main([str(arquivo)]) == 1
    saida = capsys.readouterr().out
    assert "portscan" in saida
    assert "bruteforce" in saida
    assert "DEU CERTO" in saida
    assert "cleartext" in saida


def test_login_normal_nao_gera_alerta_de_forca_bruta():
    assert bruteforce.detect(ftp_login()) == []


def test_cleartext_ignora_senhas_http_recusadas():
    assert cleartext.detect(http_basic_bruteforce(attempts=20)) == []
