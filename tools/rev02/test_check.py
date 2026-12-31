"""Negative controls for the candidate workflow and prepared source gate."""
from pathlib import Path
import argparse
import tempfile
import unittest
import check


class Controls(unittest.TestCase):
    def test_release_policy(self):
        self.assertEqual(check.load(check.HERE / 'contract.json')['packages'],
                         {'qca-ssdk': '34', 'qca-nss-dp': '11', 'qca-nss-drv': '35', 'qca-nss-clients': '30'})
        build = (check.ROOT / '.github/workflows/build-AX6-NSS.yml').read_text()
        lint = (check.ROOT / '.github/workflows/lint.yml').read_text()
        for name in ('Validate reviewed MDIO lifecycle source and host regressions',
                     'Validate frozen NSS command input source and host regressions'):
            self.assertEqual(build.count('      - name: ' + name + '\n'), 1)
            block = build.split('      - name: ' + name + '\n')[1].split('\n      - name: ')[0]
            self.assertNotIn('if: ${{ false }}', block)
        for line in build.splitlines():
            self.assertNotIn('if: ${{ false }}', line.split('#', 1)[0])
        # R6 removes publication actions altogether. Even disabled ones must not return.
        for banned in ('Upload firmware to Release', 'Delete old releases',
                       'SSH debug (manual trigger)', 'contents: write', 'secrets.',
                       'softprops/action-gh-release', 'delete-release-assets'):
            self.assertNotIn(banned, build)
        self.assertIn('permissions:\n  contents: read\n', build)
        self.assertIn('/usr/bin/python3 -IB tools/ci_boundary/check.py', lint)
        self.assertIn('test "$SSH_INPUT" = false', build)
        self.assertIn("if: success() && env.AX6_DIAGNOSTIC == 'true'", build)
        self.assertIn('if: ${{ inputs.tools_only }}', build)
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.phy_host_only", lint)
        self.assertIn('--cc gcc-11', lint)
        block = build.split('      - name: Validate current MDIO and NSS command host subset (REV-02)\n')[1].split('\n      - name: ')[0]
        self.assertNotIn('if:', block)
        self.assertIn('--cc clang --sanitize --output core-flow-evidence/rev02', block)
        lines = [s.strip().rstrip(chr(92)).strip() for s in block.splitlines()
                 if s.strip() and not s.strip().startswith('#')]
        self.assertEqual(lines, ['run: |', 'set -euo pipefail',
                                 'python3 -B tools/rev02/test_check.py',
                                 'python3 -B tools/rev02/test_r13.py',
                                 'python3 -B tools/rev02/r13.py --source-root openwrt',
                                 '--prepared openwrt/build_dir/target-aarch64_cortex-a53_musl/linux-qualcommax_ipq807x',
                                 '--cc clang --sanitize --output core-flow-evidence/rev02'])
        self.assertEqual(block.count(chr(92) + chr(10)), 2)
        self.assertNotIn('--compiled-snapshot', block)

    def test_client_view(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            tree = out / 'clients'
            tree.mkdir()
            stamp = tree / ('.prepared_' + 'a' * 32 + '_' + 'b' * 32)
            extra = tree / (stamp.name + '_check')
            extra.touch()
            with self.assertRaisesRegex(ValueError, 'unmatched'):
                check.client_view(tree, out)
            stamp.touch()
            extra.write_text('data')
            with self.assertRaisesRegex(ValueError, 'nonempty'):
                check.client_view(tree, out)
            extra.write_text('')
            (tree / 'extra.c').write_text('unchanged')
            view = check.client_view(tree, out)
            self.assertTrue(extra.exists())
            self.assertFalse((view / extra.name).exists())
            self.assertEqual((view / 'extra.c').read_text(), 'unchanged')
            self.assertTrue((view / stamp.name).exists())

    def test_admission(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = argparse.Namespace(source_root=root, prepared=root)
            pkg = root / 'package/qca-nss/qca-nss-drv'
            (pkg / 'patches').mkdir(parents=True)
            (pkg / 'Makefile').write_text('PKG_RELEASE:=35\n')
            drv = root / 'qca-nss-drv'
            drv.mkdir()
            file = drv / 'nss_ppe_vp.c'
            file.write_text('fixture\n')
            test = {'locks': {}, 'packages': {'qca-nss-drv': '35'},
                    'patches': {'qca-nss-drv': []}, 'source': {},
                    'prepared': {'qca-nss-drv': {file.name: check.digest(file)}}}
            check.inputs(args, test)
            file.write_text('changed\n')
            with self.assertRaisesRegex(ValueError, 'prepared drift'):
                check.inputs(args, test)
            (root / 'qca-nss-drv-duplicate').mkdir()
            with self.assertRaisesRegex(ValueError, 'expected one'):
                check.inputs(args, test)
            (pkg / 'patches/rogue.patch').touch()
            with self.assertRaisesRegex(ValueError, 'patch inventory'):
                check.inputs(args, test)
            test['locks'] = {'SOURCE_QCA_NSS_DRV_PKG_RELEASE': '29'}
            with self.assertRaisesRegex(ValueError, 'lock'):
                check.inputs(args, test)


if __name__ == '__main__':
    unittest.main()
