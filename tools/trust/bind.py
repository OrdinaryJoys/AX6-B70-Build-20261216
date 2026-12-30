"""Pair a fresh RD-02 D01 observation with a fresh, local signature result."""
import argparse
import datetime as dt
import json
from pathlib import Path
import subprocess
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'rd02'))
import rd02

def check(bundle,manifest,manifest_sha,window,obs,previous,checker,now):
    def locked():
        return rd02.verify(bundle,manifest,manifest_sha,window,'d01',obs,now(),previous)
    first=locked()
    p=first['pins']
    signed=subprocess.run([str(checker),str(bundle.resolve()/'image.bin')],check=True,
                          stdout=subprocess.PIPE,text=True,timeout=90)
    parts=signed.stdout.split()
    if len(parts)!=6 or parts[0]!='AX6-VERIFIED' or not parts[4].isdigit():
        raise ValueError('invalid verifier response')
    _,digest,fp,key,serial,revision=parts
    plan=rd02.strict_json(rd02.read(manifest,sealed=True))['plan']
    if (digest,fp,key,revision)!=(p['EXPECT_IMAGE_SHA'],p['EXPECT_KEY_FP'],p['EXPECT_KEY_SHA'],plan['target_rev']):
        raise ValueError('window and verified image disagree')
    if locked()!=first:
        raise ValueError('window or backup changed during signature verification')
    return dict(receipt=first,receipt_sha=rd02.digest(rd02.canon(first)),release_sequence=int(serial),
                revision=revision,local_signature=True,device_verified=False,release_approved=False)

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    for key in ['bundle','manifest','manifest_sha','window','observation','previous']:
        ap.add_argument(key,type=Path if key in ('bundle','manifest','observation') else str)
    x=ap.parse_args()
    try:
        result=check(x.bundle,x.manifest,x.manifest_sha,x.window,x.observation,x.previous,
                     HERE/'verify.sh',lambda: dt.datetime.now(dt.timezone.utc))
    except (ValueError,TypeError,OSError,KeyError,subprocess.SubprocessError) as exc:
        sys.exit('D01 rejected: '+str(exc))
    print(json.dumps(result,sort_keys=True))
