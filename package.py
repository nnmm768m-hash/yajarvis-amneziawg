#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Package explicitly allowlisted release inputs. Never include local configs or QA logs."""
from pathlib import Path
import gzip
import hashlib
import json
import stat
import tarfile
import zipfile

root=Path(__file__).resolve().parent
binary=root/'amnezia-bridge'
manifest=json.loads((root/'plugin.json').read_text(encoding='utf-8'))
assert manifest['id']=='nnmm-amneziawg' and manifest['arch']=='arm64'
version=manifest['version']
header=binary.read_bytes()[:64]
assert header[:6]==b'\x7fELF\x02\x01' and int.from_bytes(header[18:20],'little')==183, 'expected Linux AArch64 ELF'

runtime_files=['plugin.json','amnezia-bridge','import-config.html','README.md','CHANGELOG.md','LICENSE','LICENSE-0.1.0-MIT','THIRD_PARTY.md','THIRD_PARTY_LICENSES.txt','GO-LICENSE']
source_files=['.gitignore','main.go','main_test.go','go.mod','go.sum','plugin.json','import-config.html','import-config.test.cjs','browser-smoke.cjs','build.ps1','build.sh','package.py','README.md','CHANGELOG.md','RELEASE-QA.md','LICENSE','LICENSE-0.1.0-MIT','THIRD_PARTY.md','THIRD_PARTY_LICENSES.txt','GO-LICENSE']
def checked(rel):
    p=root/rel
    assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root)
    return p

with zipfile.ZipFile(root/'jarvis-plugin-arm64.zip','w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for rel in sorted(runtime_files):
        info=zipfile.ZipInfo(rel,(1980,1,1,0,0,0))
        info.create_system=3
        info.external_attr=(stat.S_IFREG|(0o755 if rel=='amnezia-bridge' else 0o644))<<16
        info.compress_type=zipfile.ZIP_DEFLATED
        z.writestr(info,checked(rel).read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
with zipfile.ZipFile(root/'jarvis-plugin-arm64.zip') as z:
    assert z.testzip() is None
    assert z.namelist()==sorted(runtime_files)
    assert (z.getinfo('amnezia-bridge').external_attr>>16)&0o777==0o755

v=root/'vendor'
assert (v/'modules.txt').is_file(), 'run go mod vendor first'
vendor_files=[]
for p in v.rglob('*'):
    assert not p.is_symlink(), 'unexpected symlink in vendored source'
    if p.is_file():vendor_files.append(p.relative_to(root).as_posix())

# Deterministic complete corresponding source, without unrelated files.
with (root/'corresponding-source.tar.gz').open('wb') as raw:
    with gzip.GzipFile(filename='',fileobj=raw,mode='wb',mtime=0,compresslevel=9) as gz:
        with tarfile.open(fileobj=gz,mode='w|',format=tarfile.PAX_FORMAT) as t:
            for rel in sorted(source_files+vendor_files):
                p=checked(rel)
                info=tarfile.TarInfo('nnmm-amneziawg-'+version+'/'+rel)
                info.size=p.stat().st_size
                info.mode=0o755 if rel=='build.sh' else 0o644
                info.mtime=0
                with p.open('rb') as f:t.addfile(info,f)

checks=['jarvis-plugin-arm64.zip','import-config.html','corresponding-source.tar.gz']
with (root/'SHA256SUMS').open('w',encoding='ascii',newline='\n') as f:
    for rel in checks:
        digest=hashlib.file_digest(checked(rel).open('rb'),'sha256').hexdigest()
        f.write(digest+'  '+rel+'\n')
for rel in checks: print(rel,(root/rel).stat().st_size,'bytes')
print('corresponding source:',len(source_files),'own files +',len(vendor_files),'vendored files')

