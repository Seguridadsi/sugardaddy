# SPDX-License-Identifier: AGPL-3.0-only
# Pruebas de los secretos marcados y las migas en Cowrie (sugardaddy_migas y
# lo que planta sugardaddy_fs).

from __future__ import annotations

import os
import unittest

os.environ.setdefault("COWRIE_HONEYPOT_DATA_PATH", "data")
os.environ.setdefault("COWRIE_SHELL_FILESYSTEM", "src/cowrie/data/fs.pickle")

from cowrie.core import sugardaddy_fs as sf  # noqa: E402
from cowrie.core import sugardaddy_migas as sm  # noqa: E402

from test_sugardaddy_fs import arbol_con_nota  # noqa: E402

A_NAME, A_CONTENTS = 0, 7
CLAVE = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
ENV_MARCA, ENV_MIGAS = "COWRIE_HONEYPOT_SD_MARCA", "COWRIE_HONEYPOT_SD_MIGAS"


class MigasTests(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["SD_COWRIE_SEMILLA"] = "semilla-migas"
        os.environ[ENV_MARCA] = CLAVE
        os.environ[ENV_MIGAS] = "git,10.0.0.6,3000;cowrie,10.0.0.4,2222;smb,no-ip,445"
        sf.reiniciar()

    def tearDown(self) -> None:
        for k in ("SD_COWRIE_SEMILLA", ENV_MARCA, ENV_MIGAS):
            os.environ.pop(k, None)
        sf.reiniciar()

    def test_vectores_de_la_marca(self) -> None:
        # Los mismos que marca_nodo_test.go y marca-secretos.spec.ts.
        k = bytes.fromhex(CLAVE)
        self.assertEqual(sm.marcar(k, "203.0.113.9", "api"), "9dc7968e69fa021731fdf2218438566a")
        self.assertEqual(sm.marcar(k, "203.0.113.9", "deploy"), "4784cd92926986c6909a318a82f07ff8")
        self.assertEqual(sm.marcar(k, "2001:db8:1:2:3:4:5:6", "api"), "3f9c8f36978f2235b0ee628d8e56aebb")

    def test_migas_en_historial_ssh_config_y_nota(self) -> None:
        self.assertEqual(len(sm.migas()), 2)
        tree, home_user, nota, ajeno = arbol_con_nota()
        sf.personalizar_arbol(tree)
        hist = [h for h in home_user[A_CONTENTS] if h[A_NAME] == ".bash_history"][0][A_CONTENTS]
        self.assertRegex(hist.decode(), r"sshpass -p 'Tmp-[0-9a-f]{32}' ssh -p 2222 deploy@10\.0\.0\.4")
        self.assertIn(b"http://10.0.0.6:3000/", hist)
        ssh = [h for h in home_user[A_CONTENTS] if h[A_NAME] == ".ssh"][0]
        conf = ssh[A_CONTENTS][0][A_CONTENTS].decode()
        self.assertIn("HostName 10.0.0.4", conf)
        tmp = conf.split("temp password ")[1].split("\n")[0]
        self.assertTrue(sm.es_acceso_tmp(tmp))
        self.assertTrue(sm.es_marca(bytes.fromhex(CLAVE), tmp[4:]))
        self.assertRegex(nota[A_CONTENTS].decode(), r"Deploy API token for automated agents: sdt_[0-9a-f]{32}\n")
        self.assertNotIn(b"sdt_", ajeno[A_CONTENTS])
        # Dos veces no duplica.
        sf.personalizar_arbol(tree)
        self.assertEqual(nota[A_CONTENTS].count(b"sdt_"), 1)

    def test_cowrie_acepta_el_acceso_temporal(self) -> None:
        from cowrie.core.auth import UserDB

        udb = UserDB.__new__(UserDB)
        udb.userdb = {}
        self.assertTrue(udb.checklogin(b"deploy", b"Tmp-" + b"0a" * 16))
        self.assertFalse(udb.checklogin(b"deploy", b"Tmp-corto"))
        self.assertFalse(udb.checklogin(b"deploy", b"Tmp-" + b"0A" * 16))

    def test_sin_marca_ni_migas_nada(self) -> None:
        os.environ.pop(ENV_MARCA)
        os.environ.pop(ENV_MIGAS)
        sf.reiniciar()
        tree, home_user, nota, _ = arbol_con_nota()
        antes = nota[A_CONTENTS]
        sf.personalizar_arbol(tree)
        self.assertFalse([h for h in home_user[A_CONTENTS] if h[A_NAME] == ".ssh"])
        self.assertNotIn(b"sdt_", nota[A_CONTENTS])
        self.assertTrue(nota[A_CONTENTS].startswith(antes[:10]))


if __name__ == "__main__":
    unittest.main()
