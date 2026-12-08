#!/usr/bin/env python3
"""Stage the Next settings entry and its fresh-config gate."""
import argparse
from pathlib import Path
import re

METHOD = ('Lcom/dsh/android/MainActivity;', 'onCreate$lambda$17',
          '(Lcom/dsh/android/MainActivity;Landroid/view/View;)V')
PC = 20  # Byte offset inside the signed method's instruction stream.
BEFORE = (bytes.fromhex('6e300301'),
          (b'Lcom/dsh/android/backup/BackupDialog;', b'showImport',
           (b'Landroid/content/Context;', b'Lkotlin/jvm/functions/Function1;'), b'V'))
AFTER = (bytes.fromhex('71300301'),
         (b'Lcom/dsh/android/engine/StandaloneSettingsActivity;', b'open',
          (b'Ljava/lang/Object;', b'Landroid/content/Context;', b'Ljava/lang/Object;'), b'V'))
CONFIG_CLAIM = (b'Lcom/dsh/android/engine/NextConfigDiagnostic;', b'claimOrDeny',
                (b'Ljava/lang/ProcessBuilder;',), b'Ljava/lang/Process;')


def patch(root):
    side = root / 'smali/com/dsh/android/MainActivity.smali'
    source = side.read_text()
    header = re.escape('.method private static final ' + METHOD[1] + METHOD[2])
    matches = list(re.finditer(r'^' + header + r'\n.*?^\.end method$', source, re.M | re.S))
    if len(matches) != 1:
        raise ValueError('NEXT_SETTINGS_METHOD_MISSING')
    method = matches[0]
    previous = ('    invoke-virtual {p1, v0, v1}, Lcom/dsh/android/backup/BackupDialog;'
                '->showImport(Landroid/content/Context;Lkotlin/jvm/functions/Function1;)V\n')
    current = ('    invoke-static {p1, v0, v1}, Lcom/dsh/android/engine/StandaloneSettingsActivity;'
               '->open(Ljava/lang/Object;Landroid/content/Context;Ljava/lang/Object;)V\n')
    if method[0].count(previous) != 1:
        raise ValueError('NEXT_SETTINGS_ORIGINAL_CALL_MISSING')
    side.write_text(source[:method.start()] + method[0].replace(previous, current) + source[method.end():])
    bridge = root / 'smali/com/dsh/android/p40/P40ProcessBridge.smali'
    text = bridge.read_text()
    previous = 'Lcom/dsh/android/p47/P47LaunchGate;->configOrDeny(Ljava/lang/ProcessBuilder;)Ljava/lang/Process;'
    current = 'Lcom/dsh/android/engine/NextConfigDiagnostic;->claimOrDeny(Ljava/lang/ProcessBuilder;)Ljava/lang/Process;'
    if text.count(previous) != 1:
        raise ValueError('NEXT_CONFIG_BRIDGE_MISSING')
    bridge.write_text(text.replace(previous, current))


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('root', type=Path)
    patch(cli.parse_args().root)
