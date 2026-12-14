# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_data_files
from PyInstaller.utils.hooks import collect_submodules
from PyInstaller.utils.hooks import copy_metadata

datas = []
hiddenimports = []
datas += collect_data_files('fwmigrate')
datas += collect_data_files('tzdata')
datas += copy_metadata('firewall-migration-tool')
hiddenimports += collect_submodules('fwmigrate')
hiddenimports += collect_submodules('waitress')


a = Analysis(
    ['C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/scripts/desktop_server.py'],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['webview', 'pythonnet', 'clr_loader', 'gunicorn', 'pytest', '_pytest', 'pip', 'setuptools', 'wheel', 'fwmigrate.main', 'tkinter', 'unittest', 'doctest', 'pydoc', 'pdb'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='fwmigrate-server',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/scripts/assets/app.ico'],
    manifest='C:/Users/ziyu.cha-c/Documents/GitHub/firewall-migration-tool/scripts/assets/FirewallMigrationTool.manifest',
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='fwmigrate-server',
)
