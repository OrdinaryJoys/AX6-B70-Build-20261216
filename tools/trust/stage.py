"""Create a non-live validator overlay for the pinned B84b image only."""
import hashlib, subprocess
from pathlib import Path
HERE=Path(__file__).resolve().parent
ORIGINAL='344d0f57b3af9ee13bb1fb4e64eca931d431b3c5157076d693d72a585fc46d43'
def render(source):
    if hashlib.sha256(source).hexdigest()!=ORIGINAL:
        raise ValueError('unexpected validate_firmware_image')
    text=source.decode().replace('fwtool_check_signature "$1" >&2','/usr/libexec/ax6-check-stock "$1" >&2')
    text=text.replace('[ "$FWTOOL_SIGNATURE" -ne 0 ] && notify_firmware_invalid',
        '[ "$FWTOOL_SIGNATURE" -ne 0 ] && notify_firmware_broken')
    text=text.replace('[ "$FWTOOL_DEVICE_MATCH" -ne 0 ] && notify_firmware_invalid',
        '[ "$FWTOOL_DEVICE_MATCH" -ne 0 ] && notify_firmware_broken')
    # A nonzero stock NAND checker result must also refuse forced admission.
    text=text.replace('\n\t\t\tnotify_firmware_invalid\n', '\n\t\t\tnotify_firmware_broken\n')
    if text.count('/usr/libexec/ax6-check-stock')!=1 or text.count('notify_firmware_broken')!=5:
        raise ValueError('validator anchors')
    return text
def stage(source, dest):
    out=dest/'usr/libexec'
    data=render(source.read_bytes()).encode()
    dest.mkdir(mode=0o700)
    out.mkdir(parents=True)
    for name,body in [('validate_firmware_image',data),('ax6-check-stock',(HERE/'verify.sh').read_bytes())]:
        subprocess.run(['sh','-n'], input=body,check=True)
        (out/name).write_bytes(body)
        (out/name).chmod(0o755)
if __name__=='__main__':
    import sys
    stage(Path(sys.argv[1]), HERE/'candidate-only')
