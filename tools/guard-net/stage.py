# SPDX-License-Identifier: GPL-2.0-only
"""Materialize a self-contained target package and the pinned OpenClash delta."""
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import sys

HERE=Path(__file__).resolve().parent
BASE=HERE.parents[1]/'AX6-IPQ'
MODULES=('controller full_update lease update verify_approval runtime deny '
         'procd/joint_gate procd/observe procd/service_batch retire/ordered retire/retirement retire/revocation '
         'retire/zt_endpoint_gate retire/zt_routed_gate retire/zt_multi_gate '
         'retire/zt_dynamic retire/nss_drain retire/ecm retire/conntrack retire/clearance retire/roster_watch retire/renewal retire/tap retire/sessions generation nft_view kernel_view ingress oc_tx oc_temp oc_ui oc_schedule oc_subscription endpoint/endpoint_gate').split()


def package(dest):
    if dest.exists() or dest.is_symlink():
        raise FileExistsError(dest)
    shutil.copytree(BASE/'ax6-guard-net',dest,ignore=shutil.ignore_patterns('.DS_Store','__pycache__'))
    shutil.copyfile(HERE/'procd/guard-exec.c',dest/'src/guard-exec.c')
    for name in MODULES:
        p=dest/'runtime'/(name+'.py')
        p.parent.mkdir(parents=True,exist_ok=True)
        code=(HERE/(name+'.py')).read_bytes()
        compile(code,str(p),'exec')
        p.write_bytes(code)
    for p in [dest,*dest.rglob('*')]:
        if p.is_symlink():
            raise ValueError(p)
        p.chmod(0o755 if p.is_dir() or p.parent==dest/'files' else 0o644)


def overlay(dest):
    src=BASE/'openclash-v2'
    changes=json.loads((src/'manifest.json').read_text())
    web=runpy.run_path(str(HERE/'luci_web.py'))['prepare'](dest)
    if not changes or not (dest/'root/etc/init.d/openclash').is_file():
        raise ValueError('unrecognized layout')
    for n,(before,after,mode) in changes.items():
        p=dest/n
        if (not p.resolve().is_relative_to(dest.resolve()) or p.is_symlink()
            or (hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None)!=before
            or hashlib.sha256((src/'delta'/n).read_bytes()).hexdigest()!=after
            or mode not in (0o644,0o755)):
            raise ValueError(n)
    for n,(_,_,mode) in changes.items():
        p=dest/n
        p.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(src/'delta'/n,p)
        p.chmod(mode)
    for p,data in web:
        p.write_bytes(data)
        p.chmod(0o644)


if __name__=='__main__':
    package(Path('package/ax6-guard-net'))
    overlay(Path('package/luci-app-openclash'))
