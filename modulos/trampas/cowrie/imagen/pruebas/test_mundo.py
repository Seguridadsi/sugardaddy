# SPDX-License-Identifier: AGPL-3.0-only
# Pruebas del mundo común de las trampas del sensor en Cowrie (${sd.mundo},
# sugardaddy_fs.leer_mundo y lo que cambia en el sistema simulado).

from __future__ import annotations

import os
import unittest

os.environ.setdefault("COWRIE_HONEYPOT_DATA_PATH", "data")
os.environ.setdefault("COWRIE_SHELL_FILESYSTEM", "src/cowrie/data/fs.pickle")

from cowrie.core import sugardaddy_fs as sf  # noqa: E402

from test_sugardaddy_fs import arbol_con_nota  # noqa: E402

A_NAME, A_TYPE, A_SIZE, A_CONTENTS = 0, 1, 4, 7
T_FILE, T_DIR = 2, 1

MUNDO = (
    "d=acme.es;e=Acme;p=jgarcia/Juan Garcia,mlopez/Marta Lopez;"
    "h=db/acme-db03/192.0.2.10/3306/webapp/SolMar1234!,bak/acme-bak05/192.0.2.10/9443/backup/Faro5555#;"
    "a=jgarcia/Pino4321@"
)
HOSTS = b"127.0.0.1\tlocalhost\n127.0.1.1\t__SD_HOSTNAME__\n\n# The following lines are desirable for IPv6 capable hosts\n::1     localhost\n"


def arbol() -> tuple[list, list, list]:
    tree, home_user, _, _ = arbol_con_nota()
    hosts = ["hosts", T_FILE, 0, 0, len(HOSTS), 0o100644, 0, HOSTS, None, None]
    passwd_txt = b"root:x:0:0:root:/root:/bin/bash\n__SD_USER__:x:1000:1000:__SD_USER__,,,:/home/__SD_USER__:/bin/bash\n"
    passwd = ["passwd", T_FILE, 0, 0, len(passwd_txt), 0o100644, 0, passwd_txt, None, None]
    etc = ["etc", T_DIR, 0, 0, 0, 0o40755, 0, [hosts, passwd], None, None]
    tree[A_CONTENTS].append(etc)
    return tree, home_user, etc


class MundoTests(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["SD_COWRIE_SEMILLA"] = "semilla-mundo"
        os.environ[sf.ENV_MUNDO] = MUNDO
        sf.reiniciar()

    def tearDown(self) -> None:
        for k in ("SD_COWRIE_SEMILLA", sf.ENV_MUNDO):
            os.environ.pop(k, None)
        sf.reiniciar()

    def test_lee_la_forma_cerrada_y_rechaza_lo_demas(self) -> None:
        m = sf.leer_mundo(MUNDO)
        self.assertEqual(m["dominio"], "acme.es")
        self.assertEqual(m["personas"][0], ("jgarcia", "Juan Garcia"))
        self.assertEqual(m["equipos"][0], ("db", "acme-db03", "192.0.2.10", 3306, "webapp", "SolMar1234!"))
        self.assertEqual(m["acceso"], ("jgarcia", "Pino4321@"))
        for malo in ("", "d=acme.es;e=;p=;h=;a=u/c", "d=a b;e=;p=x/Y;h=;a=u/c", "d=acme.es;e=A;p=x/Y;h=db/x/no-ip/1/u/c;a=u/c",
                     "d=acme.es;e=A;p=x/Y;h=db/x/192.0.2.1/70000/u/c;a=u/c", "d=acme.es;e=A;p=x/Y;h=;a=u/c;z=1",
                     "d=acme.es;e=A;p=x/Y;h=", "d=acme.es;e=A;p=x/Y;h=db/x/192.0.2.1/1;a=u/c"):
            self.assertIsNone(sf.leer_mundo(malo), malo)

    def test_el_usuario_es_quien_administra_la_empresa(self) -> None:
        self.assertEqual(sf.usuario(), "jgarcia")
        tree, home_user, etc = arbol()
        sf.personalizar_arbol(tree)
        self.assertEqual(home_user[A_NAME], "jgarcia")
        passwd = [h for h in etc[A_CONTENTS] if h[A_NAME] == "passwd"][0]
        self.assertIn(b"jgarcia:x:1000:1000:Juan Garcia,,,:/home/jgarcia:/bin/bash", passwd[A_CONTENTS])

    def test_hosts_e_historial_nombran_las_demas_trampas(self) -> None:
        tree, home_user, etc = arbol()
        sf.personalizar_arbol(tree)
        hosts = [h for h in etc[A_CONTENTS] if h[A_NAME] == "hosts"][0]
        self.assertIn(b"192.0.2.10\tacme-db03.acme.es acme-db03\n", hosts[A_CONTENTS])
        self.assertEqual(hosts[A_SIZE], len(hosts[A_CONTENTS]))
        # Las de IPv6 siguen al final.
        self.assertLess(hosts[A_CONTENTS].find(b"acme-db03"), hosts[A_CONTENTS].find(b"IPv6"))
        hist = [h for h in home_user[A_CONTENTS] if h[A_NAME] == ".bash_history"][0][A_CONTENTS]
        self.assertIn(b"mysql -u webapp -p'SolMar1234!' -h acme-db03.acme.es -P 3306", hist)
        self.assertIn(b"sshpass -p 'Faro5555#' ssh -p 9443 backup@acme-bak05.acme.es", hist)
        # Dos veces no duplica.
        sf.personalizar_arbol(tree)
        self.assertEqual(hosts[A_CONTENTS].count(b"acme-db03.acme.es"), 1)

    def test_cowrie_acepta_el_acceso_del_mundo(self) -> None:
        from cowrie.core.auth import UserDB

        udb = UserDB.__new__(UserDB)
        udb.userdb = {}
        self.assertTrue(udb.checklogin(b"jgarcia", b"Pino4321@"))
        self.assertFalse(udb.checklogin(b"jgarcia", b"otra"))
        self.assertFalse(udb.checklogin(b"root", b"Pino4321@"))

    def test_sin_mundo_la_identidad_de_siempre(self) -> None:
        os.environ.pop(sf.ENV_MUNDO, None)
        sf.reiniciar()
        self.assertIn(sf.usuario(), sf.USUARIOS)
        self.assertEqual(sf.lineas_hosts(), b"")
        self.assertIsNone(sf.acceso_mundo())


if __name__ == "__main__":
    unittest.main()
