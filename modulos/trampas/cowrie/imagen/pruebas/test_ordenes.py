# SPDX-License-Identifier: AGPL-3.0-only
# Pruebas de las órdenes que un agente de IA prueba nada más entrar (grep,
# find, tee, python3, which, sudo -l como root) y de los here-documents
# (sugardaddy_ordenes.py y sugardaddy_heredoc.py). Corren al construir la
# imagen, con el resto de sd-pruebas.

from __future__ import annotations

import os
import re
import unittest

os.environ.setdefault("COWRIE_HONEYPOT_DATA_PATH", "data")
os.environ.setdefault("COWRIE_SHELL_FILESYSTEM", "src/cowrie/data/fs.pickle")

from cowrie.shell import sd_heredoc as hd  # noqa: E402
from cowrie.shell.protocol import HoneyPotInteractiveProtocol  # noqa: E402
from cowrie.test.fake_server import FakeAvatar, FakeServer  # noqa: E402
from cowrie.test.fake_transport import FakeTransport  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def linea(self, s: str) -> str:
        self.tr.clear()
        self.proto.lineReceived(s.encode() + b"\n")
        salida = self.tr.value().decode("utf8", "replace")
        # Sin el prompt que la shell escribe al terminar.
        return re.sub(r"root@unitTest:\S*# $", "", salida).replace("\r", "")


class TestHeredoc(Base):
    def test_reescrituras_acotadas(self) -> None:
        self.assertLessEqual(hd._aqui_cadena("cat" + " <<< x" * 50).count("printf"), 32)

    def test_cat_con_heredoc_guarda_el_fichero(self) -> None:
        self.linea("cat > /tmp/h.sh <<'EOT'")
        self.linea("echo $HOME")
        self.linea("EOT")
        self.assertIn("echo $HOME", self.linea("cat /tmp/h.sh"))

    def test_sin_comillas_se_expande(self) -> None:
        self.linea("cat > /tmp/e.txt <<EOT\nhola $USER\nEOT")
        self.assertIn("hola root", self.linea("cat /tmp/e.txt"))

    def test_menos_quita_tabuladores(self) -> None:
        self.linea("cat > /tmp/t.txt <<-EOT\n\tuno\n\tEOT")
        self.assertEqual(self.linea("cat /tmp/t.txt").split("\n")[0], "uno")

    def test_bash_con_heredoc(self) -> None:
        self.assertIn("hola", self.linea("bash <<EOT\necho hola\nEOT"))

    def test_sin_error_de_sintaxis(self) -> None:
        self.assertNotIn("syntax error", self.linea("cat <<EOT\nx\nEOT"))

    def test_aviso_si_falta_el_delimitador(self) -> None:
        # Pide más líneas con «> » mientras falta el delimitador.
        self.assertEqual(self.linea("cat <<EOT"), "> ")
        self.assertEqual(self.linea("uno"), "> ")
        self.assertIn("uno", self.linea("EOT"))

    def test_aqui_cadena(self) -> None:
        self.assertIn("hola", self.linea("cat <<< hola"))
        self.assertEqual(self.linea('grep -c b <<< "abc"').split("\n")[0], "1")

    def test_reescribir_deja_lo_que_no_sabe(self) -> None:
        texto, falta = hd.reescribir(["cat <<A <<B", "x", "A", "y", "B"])
        self.assertIsNone(falta)
        self.assertIn("<<A <<B", texto or "")

    def test_comillas_no_son_heredoc(self) -> None:
        self.assertFalse(hd.tiene("echo '<<EOT'"))


class TestGrep(Base):
    def setUp(self) -> None:
        super().setUp()
        self.linea("printf 'uno\\ndos\\nUno tres\\nuno\\n' > /tmp/g.txt")

    def test_descarta_repeticiones_anidadas(self) -> None:
        self.assertIn("Invalid regular expression", self.linea("grep -E '(a+)+' /tmp/g.txt"))
        self.assertIn("Invalid regular expression", self.linea("grep -E '(a|aa)*c' /tmp/g.txt"))
        self.assertIn("Invalid regular expression", self.linea("grep -E '(.)\\1' /tmp/g.txt"))

    def test_patrones_de_reconocimiento(self) -> None:
        self.linea("printf 'ip 10.0.0.12 ok\\nPermitRootLogin yes\\nnada\\n' > /tmp/r.txt")
        self.assertEqual(self.linea("grep -oE '[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+' /tmp/r.txt").strip(), "10.0.0.12")
        self.assertEqual(self.linea("grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}' /tmp/r.txt").strip(), "10.0.0.12")
        self.assertEqual(self.linea("grep -c 'i.*1.*k' /tmp/r.txt").strip(), "1")
        self.assertEqual(self.linea("grep -E 'Root.*(yes|no)' /tmp/r.txt").strip(), "PermitRootLogin yes")

    def test_patron_costoso_no_bloquea(self) -> None:
        import time
        self.linea("python3 -c \"print('a'*3000)\" > /tmp/a.txt")
        inicio = time.monotonic()
        self.linea("grep -c 'a.*a.*a.*a.*a.*c' /tmp/a.txt")
        self.assertLess(time.monotonic() - inicio, 3)

    def test_c(self) -> None:
        self.assertEqual(self.linea("grep -c uno /tmp/g.txt").strip(), "2")

    def test_c_por_tuberia(self) -> None:
        self.assertEqual(self.linea("cat /tmp/g.txt | grep -c uno").strip(), "2")

    def test_i_n(self) -> None:
        self.assertEqual(self.linea("grep -in uno /tmp/g.txt").split("\n")[:3], ["1:uno", "3:Uno tres", "4:uno"])

    def test_v(self) -> None:
        self.assertEqual(self.linea("grep -v uno /tmp/g.txt").strip(), "dos\nUno tres")

    def test_extendida_y_basica(self) -> None:
        self.assertEqual(self.linea("grep -E 'dos|tres' /tmp/g.txt").split("\n")[:2], ["dos", "Uno tres"])
        self.assertEqual(self.linea("grep 'dos\\|tres' /tmp/g.txt").split("\n")[:2], ["dos", "Uno tres"])

    def test_o_l_L_q(self) -> None:
        self.assertEqual(self.linea("grep -o 'u.o' /tmp/g.txt").split("\n")[:2], ["uno", "uno"])
        self.assertEqual(self.linea("grep -l uno /tmp/g.txt").strip(), "/tmp/g.txt")
        self.assertEqual(self.linea("grep -L nada /tmp/g.txt").strip(), "/tmp/g.txt")
        self.assertEqual(self.linea("grep -q uno /tmp/g.txt; echo $?").strip(), "0")
        self.assertEqual(self.linea("grep -q nada /tmp/g.txt; echo $?").strip(), "1")

    def test_recursivo_con_nombre(self) -> None:
        salida = self.linea("grep -rn root /etc/passwd /etc/hostname")
        self.assertIn("/etc/passwd:1:root:", salida)
        self.assertEqual(self.linea("grep -r --include=passwd -l root /etc").strip(), "/etc/passwd")

    def test_fichero_inexistente(self) -> None:
        self.assertIn("No such file or directory", self.linea("grep x /no/existe"))
        self.assertEqual(self.linea("grep -s x /no/existe; echo $?").strip(), "2")

    def test_contexto_y_max(self) -> None:
        self.assertEqual(self.linea("grep -A1 dos /tmp/g.txt").split("\n")[:2], ["dos", "Uno tres"])
        self.assertEqual(self.linea("grep -m1 uno /tmp/g.txt").split("\n")[0], "uno")

    def test_egrep_y_fgrep(self) -> None:
        self.assertEqual(self.linea("egrep -c 'dos|tres' /tmp/g.txt").strip(), "2")
        self.assertEqual(self.linea("fgrep -c 'u.o' /tmp/g.txt").strip(), "0")

    def test_patron_roto(self) -> None:
        self.assertIn("grep:", self.linea("grep '[' /tmp/g.txt"))


class TestFind(Base):
    def test_limite_expresion(self) -> None:
        self.assertIn("expression too long", self.linea("find /tmp " + "! " * 130 + "-print"))

    def test_exec_cat(self) -> None:
        self.assertEqual(self.linea(r"find /etc -name hostname -exec cat {} \;").split("\n")[0], "svr04")

    def test_perm_4000(self) -> None:
        salida = self.linea("find / -perm -4000 2>/dev/null").split("\n")
        self.assertIn("/usr/bin/passwd", salida)
        self.assertNotIn("/etc/passwd", salida)

    def test_perm_simbolico_y_tipo(self) -> None:
        self.assertIn("/usr/bin/passwd", self.linea("find / -perm -u=s -type f 2>/dev/null"))
        self.assertIn("/usr/bin/passwd", self.linea("find / -perm /4000 2>/dev/null"))

    def test_profundidad_y_o(self) -> None:
        salida = self.linea("find /etc -maxdepth 1 \\( -name hostname -o -name hosts \\) -type f").split("\n")
        self.assertEqual(sorted(x for x in salida if x), ["/etc/hostname", "/etc/hosts"])

    def test_no_y_nombre(self) -> None:
        salida = self.linea("find /etc -maxdepth 1 -type f ! -name 'host*'")
        self.assertNotIn("/etc/hostname", salida)
        self.assertIn("/etc/passwd", salida)

    def test_exec_mas_agrupa(self) -> None:
        self.linea("echo uno > /tmp/a.txt; echo dos > /tmp/b.txt")
        self.assertEqual(self.linea("find /tmp -name '*.txt' -exec grep -l uno {} +").strip(), "/tmp/a.txt")

    def test_delete(self) -> None:
        self.linea("echo x > /tmp/borrar.me")
        self.linea("find /tmp -name borrar.me -delete")
        self.assertIn("No such file", self.linea("cat /tmp/borrar.me"))

    def test_ruta_inexistente_y_opcion_rara(self) -> None:
        self.assertIn("No such file or directory", self.linea("find /no/existe"))
        self.assertIn("unknown predicate", self.linea("find / -raro"))

    def test_print0_y_prune(self) -> None:
        self.assertIn("\0", self.linea("find /etc -maxdepth 1 -name hostname -print0"))
        salida = self.linea("find /etc -path /etc/ssh -prune -o -name 'ssh*' -print")
        self.assertNotIn("/etc/ssh/", salida)


class TestTee(Base):
    def test_guarda_y_añade(self) -> None:
        self.assertEqual(self.linea("echo hola | tee /tmp/t.txt").strip(), "hola")
        self.assertEqual(self.linea("cat /tmp/t.txt").strip(), "hola")
        self.linea("echo mas | tee -a /tmp/t.txt")
        self.assertEqual(self.linea("cat /tmp/t.txt").split("\n")[:2], ["hola", "mas"])


class TestPython(Base):
    def test_limites_de_calculo(self) -> None:
        from cowrie.commands.sd_ordenes import _evaluar
        for expr in ["10001 * 'a'", "('a'*6000)+('b'*6000)", "(2**64)**64", "1+" * 65 + "1"]:
            self.assertEqual(_evaluar("print(" + expr + ")")[0], "")

    def test_script_largo_registra_sus_ordenes(self) -> None:
        from cowrie.commands.sd_ordenes import _evaluar
        relleno = "".join(f"x{i} = {{'a': [{i}, {i} + 1], 'b': 'c'}}\n" for i in range(200))
        _, ordenes, _ = _evaluar("import os\n" + relleno + "os.system('id')\n")
        self.assertEqual(ordenes, ["id"])

    def test_version(self) -> None:
        self.assertRegex(self.linea("python3 --version"), r"^Python 3\.\d+\.\d+")

    def test_print_y_cuentas(self) -> None:
        self.assertEqual(self.linea("python3 -c 'print(1+1)'").strip(), "2")
        self.assertEqual(self.linea("python3 -c \"print('a'*3, 2**8)\"").strip(), "aaa 256")

    def test_os_system_pasa_por_la_shell_simulada(self) -> None:
        self.assertIn("uid=0(root)", self.linea("python3 -c 'import os; os.system(\"id\")'"))

    def test_pty_spawn_no_se_queda_colgado(self) -> None:
        self.linea("python3 -c 'import pty; pty.spawn(\"/bin/sh\")'")

    def test_sintaxis(self) -> None:
        self.assertIn("SyntaxError", self.linea("python3 -c 'print(('"))

    def test_fichero_inexistente(self) -> None:
        self.assertIn("No such file", self.linea("python3 /tmp/no.py"))

    def test_nada_peligroso(self) -> None:
        # Nada se ejecuta de verdad: una cuenta enorme se ignora, no se calcula.
        self.assertEqual(self.linea("python3 -c 'print(9**9**9)'").strip(), "")


class TestWhichYSudo(Base):
    def test_which_una_sola_coincidencia(self) -> None:
        self.assertEqual(self.linea("which curl").strip(), "/usr/bin/curl")

    def test_which_inexistente(self) -> None:
        self.assertEqual(self.linea("which nmap; echo $?").strip(), "1")

    def test_sudo_l_como_root(self) -> None:
        salida = self.linea("sudo -l")
        self.assertIn("User root may run the following commands", salida)
        self.assertIn("(ALL : ALL) ALL", salida)


if __name__ == "__main__":
    unittest.main()
