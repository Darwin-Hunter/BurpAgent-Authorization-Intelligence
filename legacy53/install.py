"""Verify and install the additive V5.3 package. No prior engine is imported."""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys

FILES={'adaptive53.py','adaptive53_gui.py','test_adaptive53.py','install.py','Install.ps1','Launch.ps1','README.md','LICENSE-NOTICES.md'}

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def verify(src):
    manifest=src/'SHA256SUMS.txt'
    if not manifest.is_file() or manifest.is_symlink():raise ValueError('Missing manifest')
    records={}
    for line in manifest.read_text('ascii').splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_.-]+)',line)
        if not m or m[2] in records:raise ValueError('Invalid manifest')
        records[m[2]]=m[1]
    if set(records)!=FILES:raise ValueError('Manifest file set differs from expected release')
    for name,d in records.items():
        p=src/name
        if p.is_symlink() or not p.is_file() or sha(p)!=d:raise ValueError('Checksum failure: '+name)
    print('[VERIFY] SHA256 manifest PASS ('+str(len(records))+' files)',flush=True)
    return records

def install(root,src,check_only=False):
    root=Path(root).resolve();src=Path(src).resolve()
    if not root.is_dir():raise ValueError('Existing Local Model folder not found: '+str(root))
    if sys.version_info<(3,10):raise ValueError('Python 3.10+ required')
    records=verify(src)
    dest=root/'Unified53'
    if dest.is_symlink() or dest.resolve()!=dest:raise ValueError('Unsafe destination')
    names=sorted(records)+['SHA256SUMS.txt']
    for name in names:
        old=dest/name
        if old.is_symlink() or (old.exists() and (not old.is_file() or sha(old)!=sha(src/name))):raise ValueError('Existing V5.3 file differs; refusing overwrite: '+name)
    print('[TEST] Adaptive V5.3 offline tests',flush=True)
    subprocess.run([sys.executable,'-B',str(src/'test_adaptive53.py')],cwd=src,check=True)
    previous=[name for name in ('unified_v52.py','unified_v521.py') if (root/name).is_file()]
    print('[INFO] Previous engine files present: '+(', '.join(previous) or 'none; standalone report review still works'),flush=True)
    if check_only:print('[PASS] Check-only; no install files written');return
    dest.mkdir(exist_ok=True)
    created=0
    for name in names:
        out=dest/name
        if out.exists():continue
        try:
            with (src/name).open('rb') as r,out.open('xb') as w:shutil.copyfileobj(r,w)
            created+=1
        except Exception:
            # Never unlink an existing file owned by somebody else.
            raise
        if sha(out)!=sha(src/name):raise ValueError('Post-copy checksum mismatch: '+name)
    subprocess.run([sys.executable,'-B',str(dest/'adaptive53.py'),'--root',str(root),'doctor'],cwd=dest,check=True)
    print(f'[PASS] V5.3 installed. New files: {created}. Previous versions untouched.',flush=True)

def main():
    p=argparse.ArgumentParser();p.add_argument('--install-root',required=True);p.add_argument('--check-only',action='store_true');args=p.parse_args()
    try:install(args.install_root,Path(__file__).parent,args.check_only);return 0
    except (ValueError,OSError,subprocess.SubprocessError) as e:print('[ERROR]',e,file=sys.stderr);return 1

if __name__=='__main__':raise SystemExit(main())
