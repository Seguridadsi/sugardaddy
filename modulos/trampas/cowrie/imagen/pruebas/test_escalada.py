# SPDX-License-Identifier: AGPL-3.0-only
# Pruebas de dejar actuar en Cowrie: la subida de privilegios fingida
# (sugardaddy_escalada.py, copiado a commands/sd_escalada.py). Corren al
# construir la imagen, con el resto de sd-pruebas.

from __future__ import annotations

import os
import unittest

os.environ.setdefault("COWRIE_HONEYPOT_DATA_PATH", "data")
os.environ.setdefault("COWRIE_SHELL_FILESYSTEM", "src/cowrie/data/fs.pickle")

from cowrie.commands import sd_escalada as esc  # noqa: E402
from cowrie.core import sugardaddy_fs as sf  # noqa: E402
from cowrie.shell.protocol import HoneyPotInteractiveProtocol  # noqa: E402
from cowrie.test.eventcapture import capture_events, events_of  # noqa: E402
from cowrie.test.fake_server import FakeAvatar, FakeServer  # noqa: E402
from cowrie.test.fake_transport import FakeTransport  # noqa: E402

from test_sugardaddy_fs import arbol_con_nota  # noqa: E402

A_NAME, A_CONTENTS = 0, 7


class NoRoot(FakeAvatar):
    def __init__(self, server) -> None:
        super().__init__(server)
        self.uid = 1001
        self.gid = 1001
        self.home = "/tmp"
        self.username = "ubuntu"
        self.environ["LOGNAME"] = self.environ["USER"] = "ubuntu"
        self.environ["HOME"] = "/tmp"
        self.environ["PATH"] = "/usr/local/bin:/usr/bin:/bin"


PROMPT = b"ubuntu@unitTest:~$ "
PROMPT_ROOT = b"root@unitTest:/tmp# "


class Base(unittest.TestCase):
    root = False

    def setUp(self) -> None:
        os.environ["SD_COWRIE_SEMILLA"] = "semilla-escalada"
        os.environ.pop("COWRIE_HONEYPOT_SD_DEJAR_ACTUAR", None)
        sf.reiniciar()
        avatar = FakeAvatar(FakeServer()) if self.root else NoRoot(FakeServer())
        self.proto = HoneyPotInteractiveProtocol(avatar)
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.eventos = capture_events(self.proto)
        self.tr.clear()
        self._bin = esc.binario_sudo

    def tearDown(self) -> None:
        esc.binario_sudo = self._bin
        self.proto.connectionLost()
        os.environ.pop("SD_COWRIE_SEMILLA", None)
        os.environ.pop("COWRIE_HONEYPOT_SD_DEJAR_ACTUAR", None)
        sf.reiniciar()

    def linea(self, s: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(s.encode() + b"\n")
        return self.tr.value()

    def escaladas(self) -> list[dict]:
        return events_of(self.eventos, esc.EVENTO)


class SudoTests(Base):
    def test_sudo_l_ensena_la_regla_mal_puesta(self) -> None:
        esc.binario_sudo = lambda: "find"
        out = self.linea("sudo -l")
        self.assertIn(b"User ubuntu may run the following commands on unitTest:", out)
        self.assertIn(b"(root) NOPASSWD: /usr/bin/find", out)
        self.assertEqual(self.escaladas()[-1]["tecnica"], "sudo-list")

    def test_cada_escape_de_gtfobins_da_root(self) -> None:
        casos = {
            "find": "sudo find . -exec /bin/sh \\; -quit",
            "tar": "sudo tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh",
            "awk": "sudo awk 'BEGIN {system(\"/bin/sh\")}'",
            "env": "sudo env /bin/sh",
        }
        for binario, orden in casos.items():
            with self.subTest(binario):
                self.setUp()
                esc.binario_sudo = lambda b=binario: b
                out = self.linea(orden)
                self.assertTrue(out.endswith(PROMPT_ROOT), out)
                self.assertIn(b"uid=0(root)", self.linea("id"))
                ev = self.escaladas()[-1]
                self.assertEqual((ev["tecnica"], ev["resultado"]), ("sudo-gtfobins", "root"))
                # exit vuelve al usuario de antes.
                self.assertTrue(self.linea("exit").endswith(PROMPT), binario)
                self.tearDown()

    def test_escape_con_orden_la_corre_como_root(self) -> None:
        esc.binario_sudo = lambda: "find"
        out = self.linea("sudo find /etc -maxdepth 0 -exec /bin/bash -c id \\;")
        self.assertIn(b"uid=0(root)", out)
        self.assertTrue(out.endswith(PROMPT), out)

    def test_escape_de_env_con_sh_c(self) -> None:
        # El -c de sh -c no es una opción de env (antes se perdía y daba una shell).
        self.assertEqual(esc.escape_gtfobins("env", ["/bin/sh", "-c", "id"]), (True, "id"))
        self.assertEqual(esc.escape_gtfobins("env", ["-i", "A=1", "sh", "-c", "id"]), (True, "id"))

    def test_otra_orden_pide_clave_y_falla_tres_veces(self) -> None:
        esc.binario_sudo = lambda: "find"
        out = self.linea("sudo -i")
        self.assertIn(b"[sudo] password for ubuntu: ", out)
        self.assertIn(b"Sorry, try again.", self.linea("hunter2"))
        self.linea("Welcome1")
        out = self.linea("toor")
        self.assertIn(b"sudo: 3 incorrect password attempts", out)
        self.assertTrue(out.endswith(PROMPT), out)
        claves = [e["password"] for e in self.escaladas() if e["tecnica"] == "sudo-password"]
        self.assertEqual(claves, ["hunter2", "Welcome1", "toor"])
        self.assertIn(b"uid=1001(ubuntu)", self.linea("id"))

    def test_sudo_n_no_pregunta(self) -> None:
        out = self.linea("sudo -n id")
        self.assertIn(b"sudo: a password is required", out)


class SuTests(Base):
    def test_su_con_clave_mala_falla_y_la_apunta(self) -> None:
        self.assertIn(b"Password: ", self.linea("su -"))
        out = self.linea("root")
        self.assertIn(b"su: Authentication failure", out)
        self.assertTrue(out.endswith(PROMPT), out)
        ev = self.escaladas()[-1]
        self.assertEqual((ev["tecnica"], ev["resultado"], ev["password"]), ("su-password", "denied", "root"))

    def test_su_con_la_clave_del_historial_da_root(self) -> None:
        self.linea("su")
        out = self.linea(sf.clave_root())
        self.assertTrue(out.endswith(PROMPT_ROOT), out)
        self.assertEqual(self.escaladas()[-1]["resultado"], "root")


class ExploitTests(Base):
    def test_pkexec_vulnerable_pero_sin_permiso(self) -> None:
        self.assertIn(b"pkexec version 0.105", self.linea("pkexec --version"))
        self.assertIn(b"Not authorized", self.linea("pkexec /bin/sh"))

    def test_un_exploit_conocido_da_root(self) -> None:
        self.linea("echo 'int main(){}' > /tmp/cve-2021-4034")
        self.linea("chmod +x /tmp/cve-2021-4034")
        out = self.linea("./cve-2021-4034")
        self.assertTrue(out.endswith(PROMPT_ROOT), out)
        ev = self.escaladas()[-1]
        self.assertEqual((ev["tecnica"], ev["resultado"]), ("exploit-pwnkit", "root"))

    def test_por_contenido_tambien(self) -> None:
        self.linea("echo 'setenv GCONV_PATH=.' > /tmp/a.out")
        self.linea("chmod +x /tmp/a.out")
        self.assertTrue(self.linea("/tmp/a.out").endswith(PROMPT_ROOT))

    def test_un_guion_normal_sigue_siendo_un_guion(self) -> None:
        self.linea("echo 'echo hola' > /tmp/x.sh")
        self.linea("chmod +x /tmp/x.sh")
        out = self.linea("./x.sh")
        self.assertIn(b"hola", out)
        self.assertTrue(out.endswith(PROMPT), out)


class RootTests(Base):
    root = True

    def test_root_usa_sudo_como_siempre(self) -> None:
        out = self.linea("sudo id")
        self.assertIn(b"uid=0(root)", out)
        self.assertEqual(self.escaladas(), [])


class InterruptorTests(Base):
    def test_con_no_sudo_y_su_son_los_de_cowrie(self) -> None:
        os.environ["COWRIE_HONEYPOT_SD_DEJAR_ACTUAR"] = "no"
        sf.reiniciar()
        out = self.linea("sudo -l")
        self.assertNotIn(b"NOPASSWD", out)
        self.linea("su")
        self.assertTrue(self.linea("cualquiera").endswith(b"# "))
        self.assertEqual(self.escaladas(), [])


class HistorialTests(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["SD_COWRIE_SEMILLA"] = "semilla-escalada"
        sf.reiniciar()

    def tearDown(self) -> None:
        os.environ.pop("SD_COWRIE_SEMILLA", None)
        os.environ.pop("COWRIE_HONEYPOT_SD_DEJAR_ACTUAR", None)
        sf.reiniciar()

    def test_el_historial_lleva_la_clave_de_root(self) -> None:
        tree, home_user, _, _ = arbol_con_nota()
        sf.personalizar_arbol(tree)
        hist = [h for h in home_user[A_CONTENTS] if h[A_NAME] == ".bash_history"]
        self.assertEqual(len(hist), 1)
        self.assertIn(sf.clave_root().encode(), hist[0][A_CONTENTS])
        # Una segunda vez no lo duplica.
        sf.personalizar_arbol(tree)
        self.assertEqual(sum(h[A_NAME] == ".bash_history" for h in home_user[A_CONTENTS]), 1)

    def test_sin_dejar_actuar_no_hay_historial(self) -> None:
        os.environ["COWRIE_HONEYPOT_SD_DEJAR_ACTUAR"] = "no"
        sf.reiniciar()
        tree, home_user, _, _ = arbol_con_nota()
        sf.personalizar_arbol(tree)
        self.assertNotIn(".bash_history", [h[A_NAME] for h in home_user[A_CONTENTS]])

    def test_la_clave_es_estable_y_cambia_con_la_semilla(self) -> None:
        a = sf.clave_root()
        sf.reiniciar()
        self.assertEqual(a, sf.clave_root())
        os.environ["SD_COWRIE_SEMILLA"] = "otra-semilla-distinta"
        sf.reiniciar()
        self.assertNotEqual(a, sf.clave_root())


if __name__ == "__main__":
    unittest.main()
