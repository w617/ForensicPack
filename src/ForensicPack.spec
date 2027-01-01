# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all

datas = [('assets', 'assets'), ('release_version.txt', '.'),
         ('build/rclone-tools/rclone-LICENSE.txt', 'tools')]
binaries = [('build/rclone-tools/rclone.exe', 'tools')]
hiddenimports = []
for package in ('reportlab', 'cryptography', 'tkinterdnd2', 'psutil', 'py7zr'):
    d, b, h = collect_all(package)
    datas += d
    binaries += b
    hiddenimports += h

a = Analysis(['forensicpack.py'], pathex=[], binaries=binaries, datas=datas,
             hiddenimports=hiddenimports, hookspath=[], hooksconfig={},
             runtime_hooks=[], excludes=[], noarchive=False, optimize=0)
pyz = PYZ(a.pure)

def executable(name, elevated):
    return EXE(pyz, a.scripts, [], exclude_binaries=True, name=name, debug=False,
               bootloader_ignore_signals=False, strip=False, upx=True, console=False,
               disable_windowed_traceback=False, argv_emulation=False,
               target_arch=None, codesign_identity=None, entitlements_file=None,
               icon=['assets/forensicpack_icon.ico'], uac_admin=elevated,
               version='build/ForensicPack.version')

admin = executable('ForensicPack', True)
coll = COLLECT(admin, a.binaries, a.datas, strip=False, upx=True,
               upx_exclude=['rclone.exe'], name='ForensicPack')
