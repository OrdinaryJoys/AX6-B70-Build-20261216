#!/usr/bin/env python3
"""Unit & negative controls for tools/rev02/verify_drv_r35.py (no target build)."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify_drv_r35 as gate  # noqa: E402


class TestVerifyDrvR35(unittest.TestCase):
    def test_strip_orig_removes_only_legacy_nss_init_orig(self):
        sample = {"nss_init.c": "a" * 64, "nss_init.c.orig": "b" * 64, "nss_core.c": "c" * 64}
        cleaned = gate.strip_orig(sample)
        self.assertEqual(cleaned, {"nss_init.c": "a" * 64, "nss_core.c": "c" * 64})

    def test_055_057_058_059_contract_verifier_accepts_good_and_rejects_mutants(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drv = root / "drv35"
            drv29 = root / "drv29"
            for base in (drv, drv29):
                (base / "exports").mkdir(parents=True)
                (base / "nss_hal/ipq807x").mkdir(parents=True)
                for rel in ("nss_conn_table.c", "nss_conn_table.h", "nss_ipv4.c", "nss_ipv6.c",
                            "exports/nss_ipv4.h", "exports/nss_ipv6.h", "nss_hal/nss_hal.c", "nss_init.c"):
                    (base / rel).write_text("/* identical */\n")
            good_wifili = (
                "if (nss_cmn_get_msg_len(ncm) > NSS_NBUF_PAYLOAD_SIZE) return NSS_TX_FAILURE;\n"
                "return nss_core_send_cmd(nss_ctx, msg, nss_cmn_get_msg_len(ncm),\n\t\t\t\t NSS_NBUF_PAYLOAD_SIZE);\n"
            )
            good_core = (
                '#include "exports/nss_wifili_if.h"\n'
                "if (!(nss_if == NSS_WIFILI_INTERNAL_INTERFACE &&\n"
                "\t      header.type == NSS_WIFILI_PEER_STATS_MSG &&\n"
                "\t      header.response == NSS_CMN_RESPONSE_NOTIFY) &&\n"
                "\t    nss_cmn_get_msg_len(&header) > contiguous) return;\n"
                "if (skb_shared(nbuf)) return;\n"
                "if (skb_is_nonlinear(nbuf) && skb_linearize(nbuf)) return;\n"
                "avail = min_t(unsigned int, contiguous, nbuf->len);\n"
            )
            good_pvt = (
                "nss_freq_change(&nss_top_main.nss[NSS_CORE_0], my_work->frequency, my_work->stats_enable, 0);\n"
                "nss_freq_change(&nss_top_main.nss[NSS_CORE_1], my_work->frequency, 0, 0);\n"
                "nss_freq_change(&nss_top_main.nss[NSS_CORE_0], my_work->frequency, my_work->stats_enable, 1);\n"
                "nss_freq_change(&nss_top_main.nss[NSS_CORE_1], my_work->frequency, 0, 1);\n"
            )
            (drv / "nss_wifili.c").write_text(good_wifili)
            (drv / "nss_core.c").write_text(good_core)
            (drv / "nss_hal/ipq807x/nss_hal_pvt.c").write_text(good_pvt)

            res = gate.verify_055_057_058_059_contracts(drv, drv29, root / "out-ok")
            self.assertEqual(res["status"], "PASS_055_057_058_059_CONTRACTS")

            # Mutating Core 1 back to stats_enable must fail
            (drv / "nss_hal/ipq807x/nss_hal_pvt.c").write_text(
                good_pvt.replace("NSS_CORE_1], my_work->frequency, 0, 0",
                                 "NSS_CORE_1], my_work->frequency, my_work->stats_enable, 0")
            )
            with self.assertRaisesRegex(ValueError, "059_"):
                gate.verify_055_057_058_059_contracts(drv, drv29, root / "out-bad059")
            (drv / "nss_hal/ipq807x/nss_hal_pvt.c").write_text(good_pvt)

            # Mutating 058 skb_shared check must fail
            (drv / "nss_core.c").write_text(good_core.replace("skb_shared(nbuf)", "0"))
            with self.assertRaisesRegex(ValueError, "058_skb_shared"):
                gate.verify_055_057_058_059_contracts(drv, drv29, root / "out-bad058")
            (drv / "nss_core.c").write_text(good_core)

            # Drifting an unchanged 033 unit must fail
            (drv / "nss_conn_table.c").write_text("/* drifted */\n")
            with self.assertRaisesRegex(ValueError, "unexpectedly modified nss_conn_table.c"):
                gate.verify_055_057_058_059_contracts(drv, drv29, root / "out-drift")

    def test_reverse_chain_order_and_frozen_drv29_presence(self):
        self.assertTrue(gate.DRV29_SCRIPT.is_file())
        self.assertEqual(len(gate.DRV_R35_TO_056), 3)
        self.assertEqual(len(gate.DRV_056_TO_29), 2)
        self.assertEqual(len(gate.DRV_29_TO_27), 4)
        self.assertEqual(len(gate.DRV_27_TO_25), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
