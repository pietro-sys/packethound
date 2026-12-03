from scapy.utils import wrpcap

from packethound import cli
from packethound.detectors import cleartext
from packethound.traffic import (
    ATTACKER,
    CLIENT,
    TARGET,
    _conversation,
    ftp_login,
    http_basic_login,
    http_form_login,
    http_normal_page,
    normal_browsing,
)


def test_mascara_senha():
    assert cleartext.mask("msfadmin") == "m*******"
    assert cleartext.mask("a") == "a"
    assert cleartext.mask("") == ""


def test_detecta_login_ftp():
    alerts = cleartext.detect(ftp_login(user="msfadmin", password="msfadmin"))

    assert len(alerts) == 1
    a = alerts[0]
    assert (a.src, a.dst) == (ATTACKER, TARGET)
    assert a.details["protocol"] == "FTP"
    assert a.details["user"] == "msfadmin"
    assert a.details["password_masked"] == "m*******"


def test_detecta_http_basic():
    alerts = cleartext.detect(http_basic_login(user="admin", password="admin123"))

    assert len(alerts) == 1
    assert alerts[0].details["protocol"] == "HTTP Basic"
    assert alerts[0].details["user"] == "admin"
    assert alerts[0].src == CLIENT


def test_detecta_formulario_http():
    alerts = cleartext.detect(http_form_login(user="admin", password="password"))

    assert len(alerts) == 1
    assert alerts[0].details["protocol"] == "HTTP form"
    assert alerts[0].details["user"] == "admin"


def test_botao_login_nao_e_confundido_com_usuario():
    # Bug real: o campo "Login=Login" (botão) era lido como nome de usuário.
    alerts = cleartext.detect(http_form_login(user="admin"))
    assert alerts[0].details["user"] == "admin"


def test_senha_nunca_aparece_inteira_no_alerta():
    senha = "SuperSecreta123"
    packets = (
        ftp_login(password=senha)
        + http_basic_login(password=senha)
        + http_form_login(password=senha)
    )
    for alert in cleartext.detect(packets):
        assert senha not in str(alert)
        assert senha not in str(alert.details)


def test_trafego_sem_login_nao_gera_alerta():
    packets = normal_browsing(connections=50) + http_normal_page()
    assert cleartext.detect(packets) == []


def test_retransmissao_nao_duplica_alerta():
    login = ftp_login()
    assert len(cleartext.detect(login + login)) == 1


def test_base64_invalido_e_ignorado():
    request = b"GET / HTTP/1.1\r\nAuthorization: Basic @@@nao-e-base64@@@\r\n\r\n"
    packets = _conversation(CLIENT, TARGET, 45000, 80, [(True, request)])
    assert cleartext.detect(packets) == []


def test_cli_mostra_os_tres_protocolos(tmp_path, capsys):
    arquivo = tmp_path / "logins.pcap"
    wrpcap(str(arquivo), ftp_login() + http_basic_login() + http_form_login())

    assert cli.main([str(arquivo)]) == 1
    saida = capsys.readouterr().out
    for protocolo in ("FTP", "HTTP Basic", "HTTP form"):
        assert protocolo in saida
    assert "msfadmin" in saida          # usuário aparece
    assert "PASS msfadmin" not in saida  # comando com a senha, não
