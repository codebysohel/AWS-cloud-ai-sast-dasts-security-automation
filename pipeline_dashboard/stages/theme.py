"""Apply the reviewed palette on the test copy or sync that exact change for Harbor."""
import difflib
import os
from pathlib import Path
import sys
import tempfile

PALETTE = {
    '#0f172a': '#201416', '#1e293b': '#312024', '#0b1220': '#170d10',
    '#334155': '#584046', '#e2e8f0': '#f3eaec', '#94a3b8': '#bca9ae',
    '#2563eb': '#c92e45', '#64748b': '#ae959c', '#cbd5e1': '#dfcdd2',
}
action, copy = sys.argv[1:]
maintained = Path('/home/hck/secure-encryption/app/styles.css')
target = Path(copy) / 'styles.css' if action == 'edit' else maintained
before = target.read_text()
after = before
if '--brand:#2563eb' in before:
    for blue, red in PALETTE.items():
        after = after.replace(blue, red)
elif '--brand:#c92e45' not in before:
    raise SystemExit('Unrecognized source palette. Review styles.css.')
if action == 'sync' and after != (Path(copy) / 'styles.css').read_text():
    raise SystemExit('Maintained stylesheet changed independently. Push stopped.')
if before != after:
    with tempfile.NamedTemporaryFile('w', dir=target.parent, delete=False) as temp:
        temp.write(after)
    os.chmod(temp.name, target.stat().st_mode & 0o777)
    os.replace(temp.name, target)
    print(''.join(difflib.unified_diff(before.splitlines(True), after.splitlines(True), 'original/styles.css', str(target))))
print('styles.css verified: --brand:#c92e45')

