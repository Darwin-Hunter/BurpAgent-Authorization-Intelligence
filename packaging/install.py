"""Transactional installer with byte-pinned upgrades from V5.4.0–V5.4.2."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import uuid


REQUIRED = {
    'authz54.py', 'authz_core.py', 'authz54_gui.py', 'install.py',
    'Install.ps1', 'Launch.ps1', 'legacy53/adaptive53.py',
    'legacy53/test_adaptive53.py',
}
MANIFEST = 'SHA256SUMS.txt'
RELEASE = '5.4.3'
# Pin the exact manifest shipped inside the original release ZIP (SHA-256
# 320f9a0dc3742a3a37c1cd103dccf98981c721342c5827d3c9f3774a1fcebd0d).
# The V5.4.1 ZIP is pinned by its shipped manifest as well (ZIP SHA-256
# c5ee76979abe4c829fae843e02bd674b4ec13478cd2725e51ed2b74d2dea5079).
# Matching the manifest is necessary but not sufficient: verify() also checks
# every owned byte and rejects extra files before an upgrade can move anything.
SUPPORTED_UPGRADES = {
    'fec8386fd18b93f17ea6171d1882d31a03facdea27b7af13f3846bbf9b0e39d1': '5.4.0',
    '9c6793d4c526a9cd6f5b50dcf86f6b3ef456aceb6534daca8b912b317c5d542f': '5.4.1',
    'f72336abea252fad71bdb3f7af0b4f8ed2a0970561b8621f1311f8aab473a0ed': '5.4.2',
}
RESERVED = {'CON', 'PRN', 'AUX', 'NUL'} | {
    prefix + str(i) for prefix in ('COM', 'LPT') for i in range(1, 10)
}


class InstallError(ValueError):
    """An actionable installation failure."""


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def safe_name(name):
    if not isinstance(name, str) or len(name) > 240:
        return False
    parts = name.split('/')
    return all(
        re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', part)
        and not part.endswith('.')
        and part.split('.')[0].upper() not in RESERVED
        for part in parts
    )


def package_files(src):
    """List exact release files; reject redirected paths, including junctions."""
    result = set()
    for current, dirs, files in os.walk(src, followlinks=False):
        base = Path(current)
        for name in dirs + files:
            path = base / name
            if path.is_symlink() or path.resolve() != path:
                raise InstallError('Redirected package path: ' + str(path.relative_to(src)))
        dirs[:] = [name for name in dirs if name != '__pycache__']
        for name in files:
            path = base / name
            if not path.is_file():
                raise InstallError('Package contains a non-regular file')
            relative = path.relative_to(src).as_posix()
            if relative != MANIFEST:
                result.add(relative)
    return result


def verify(src):
    src = Path(src).absolute()
    if src.is_symlink() or src.resolve() != src or not src.is_dir():
        raise InstallError('Package directory must be a regular directory')
    manifest = src / MANIFEST
    if manifest.is_symlink() or not manifest.is_file():
        raise InstallError('Missing SHA256SUMS.txt')
    if manifest.stat().st_size > 1024 * 1024:
        raise InstallError('Manifest is too large')
    records = {}
    insensitive = set()
    try:
        lines = manifest.read_text('ascii').splitlines()
    except UnicodeError as exc:
        raise InstallError('Manifest must be ASCII') from exc
    for line in lines:
        match = re.fullmatch(r'([0-9a-f]{64})  (.+)', line)
        if not match or not safe_name(match[2]) or match[2] == MANIFEST:
            raise InstallError('Invalid manifest entry')
        name = match[2]
        if name.casefold() in insensitive:
            raise InstallError('Duplicate or Windows-colliding manifest path')
        insensitive.add(name.casefold())
        records[name] = match[1]
    if not REQUIRED <= set(records):
        raise InstallError('Required release files are absent from the manifest')
    actual = package_files(src)
    if actual != set(records):
        missing = sorted(set(records) - actual)
        extra = sorted(actual - set(records))
        raise InstallError('Package file set differs. Missing: ' + ', '.join(missing[:4])
                           + '; extra: ' + ', '.join(extra[:4]))
    for name, expected in records.items():
        if sha(src / name) != expected:
            raise InstallError('Checksum mismatch: ' + name)
    return records


def run_tests(src):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONUTF8='1')
    print('[TEST] V' + RELEASE + ' offline tests', flush=True)
    subprocess.run([sys.executable, '-B', '-m', 'unittest', 'discover', '-s', 'tests'],
                   cwd=src, env=env, check=True)
    print('[TEST] Preserved V5.3 regression tests', flush=True)
    subprocess.run([sys.executable, '-B', str(src / 'legacy53' / 'test_adaptive53.py')],
                   cwd=src / 'legacy53', env=env, check=True)


def smoke_check(src, root):
    subprocess.run([sys.executable, '-B', str(src / 'authz54.py'), '--root', str(root), 'doctor'],
                   cwd=src, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONUTF8='1'),
                   check=True)


def check_existing(dest, src, records, upgrade=False):
    if dest.is_symlink() or dest.resolve() != dest:
        raise InstallError('Unified54 is a redirected path')
    if not dest.exists():
        return {'action': 'install', 'previous_version': None}
    if not dest.is_dir():
        raise InstallError('Unified54 exists but is not a directory')
    try:
        current = verify(dest)
    except (OSError, ValueError) as exc:
        raise InstallError(
            'Unified54 contains different files, missing files, or additional files. '
            'Automatic upgrade preserves this folder and stops: ' + str(exc)
        ) from exc
    manifest_hash = sha(dest / MANIFEST)
    if current == records and manifest_hash == sha(src / MANIFEST):
        return {'action': 'identical', 'previous_version': RELEASE}
    previous_version = SUPPORTED_UPGRADES.get(manifest_hash)
    if not upgrade:
        hint = ' Re-run Install.ps1 with -Upgrade to install this repair.' if previous_version else ''
        raise InstallError('Unified54 contains different files from this release.' + hint
                           + ' No existing program or data has been changed.')
    if previous_version is None:
        raise InstallError('This Unified54 manifest is not a recognized upgrade source. '
                           'Only exact released V5.4.0, V5.4.1 or V5.4.2 packages can be upgraded automatically; '
                           'the existing program and data are preserved.')
    return {'action': 'upgrade', 'previous_version': previous_version,
            'manifest_sha256': manifest_hash}


def backup_destination(root, previous_version):
    directory = root / 'BurpAgentBackups'
    if directory.is_symlink() or directory.resolve() != directory:
        raise InstallError('Backup directory is a redirected path')
    if directory.exists() and not directory.is_dir():
        raise InstallError('BurpAgentBackups exists but is not a directory')
    created = not directory.exists()
    directory.mkdir(exist_ok=True)
    return directory / ('Unified54-' + previous_version + '-' + uuid.uuid4().hex), created


def rollback(root, dest, backup, committed, records, manifest_hash):
    """Restore the old directory without copying or rewriting its files."""
    failed_new = None
    if committed:
        if dest.is_symlink() or dest.resolve() != dest or not dest.is_dir():
            raise InstallError('The new destination changed unexpectedly during rollback')
        failed_new = root / ('.Unified54-failed-' + uuid.uuid4().hex)
        dest.rename(failed_new)
    if backup is not None:
        if dest.exists() or dest.is_symlink():
            raise InstallError('The destination is occupied; the prior program is retained at ' + str(backup))
        backup.rename(dest)
        print('[ROLLBACK] Restored the prior Unified54 directory', flush=True)
    if failed_new is not None:
        # Only discard an unchanged package created by this invocation. If any
        # external edits appeared, retain them rather than erasing unknown data.
        try:
            unchanged = verify(failed_new) == records and sha(failed_new / MANIFEST) == manifest_hash
        except (OSError, ValueError):
            unchanged = False
        if unchanged:
            try:
                shutil.rmtree(failed_new)
            except OSError:
                print('[INFO] New package cleanup pending at ' + str(failed_new), flush=True)
        else:
            print('[INFO] Changed new-package files retained at ' + str(failed_new), flush=True)


def install(root, src, check_only=False, upgrade=False):
    if sys.version_info < (3, 10):
        raise InstallError('Python 3.10+ required')
    src = Path(src).absolute()
    root = Path(root).expanduser().absolute()
    if root.is_symlink() or root.resolve() != root:
        raise InstallError('Install root must not traverse a symlink or junction')
    if root.exists() and not root.is_dir():
        raise InstallError('Install root exists but is not a directory')
    if src == root or root in src.parents:
        # A staged package under Downloads/Local Model is fine unless it is the destination.
        if src == root or src == root / 'Unified54':
            raise InstallError('Run Install.ps1 from the extracted release folder, outside Unified54')
    records = verify(src)
    print('[VERIFY] SHA256 manifest PASS (' + str(len(records)) + ' files)', flush=True)
    dest = root / 'Unified54'
    disposition = check_existing(dest, src, records, upgrade)
    manifest_hash = sha(src / MANIFEST)
    run_tests(src)
    if check_only:
        print('[PASS] Check-only completed; no installation files written', flush=True)
        return {'status': 'CHECKED', 'destination': str(dest), 'files': len(records),
                'planned_action': disposition['action']}
    root.mkdir(parents=True, exist_ok=True)
    lock = root / '.Unified54-install.lock'
    try:
        descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise InstallError('Another install lock exists: ' + str(lock)
                           + '. If no installer is running, remove that stale lock and retry.') from exc
    stage = None
    committed = False
    backup = None
    backup_directory_created = False
    try:
        with os.fdopen(descriptor, 'w') as stream:
            stream.write(str(os.getpid()))
        # Recheck under the lock, since another installer may have finished during tests.
        disposition = check_existing(dest, src, records, upgrade)
        if disposition['action'] == 'identical':
            smoke_check(dest, root)
            print('[PASS] Exact V' + RELEASE + ' release is already installed', flush=True)
            return {'status': 'ALREADY_INSTALLED', 'destination': str(dest), 'files': len(records)}
        stage = Path(tempfile.mkdtemp(prefix='.Unified54-stage-', dir=root))
        for name in sorted(records) + [MANIFEST]:
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src / name, target)
        if verify(stage) != records or sha(stage / MANIFEST) != manifest_hash:
            raise InstallError('Release contents changed during staging')
        smoke_check(stage, root)
        latest = check_existing(dest, src, records, upgrade)
        if latest != disposition:
            raise InstallError('Unified54 changed during staging; install cancelled')
        if disposition['action'] == 'upgrade':
            proposed_backup, backup_directory_created = backup_destination(root, disposition['previous_version'])
            dest.rename(proposed_backup)
            backup = proposed_backup
            # Recheck the moved directory before installing the replacement.
            if sha(backup / MANIFEST) != disposition['manifest_sha256']:
                raise InstallError('Prior package manifest changed during upgrade')
            verify(backup)
        stage.rename(dest)
        stage = None
        committed = True
        smoke_check(dest, root)
        status = 'UPGRADED' if backup is not None else 'INSTALLED'
        print('[PASS] ' + status + ' V' + RELEASE + ': ' + str(dest), flush=True)
        if backup is not None:
            print('[BACKUP] ' + str(backup), flush=True)
        return {'status': status, 'destination': str(dest), 'files': len(records),
                'backup': str(backup) if backup is not None else None}
    except BaseException as original:
        try:
            rollback(root, dest, backup, committed, records, manifest_hash)
        except (OSError, ValueError) as rollback_error:
            raise InstallError('Installation failed and automatic rollback was blocked: '
                               + str(rollback_error)
                               + '. Prior program backup: ' + str(backup)) from original
        raise
    finally:
        if stage is not None and stage.is_dir():
            shutil.rmtree(stage)
        if backup_directory_created:
            try:
                (root / 'BurpAgentBackups').rmdir()
            except OSError:
                pass
        lock.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Install BurpAgent V' + RELEASE + ' or upgrade an exact released V5.4.0/V5.4.1/V5.4.2 package')
    parser.add_argument('--install-root', required=True)
    parser.add_argument('--check-only', action='store_true')
    parser.add_argument('--upgrade', action='store_true',
                        help='Upgrade an exact released V5.4.0/V5.4.1/V5.4.2 package, retaining a full backup')
    args = parser.parse_args(argv)
    try:
        install(args.install_root, Path(__file__).parent, args.check_only, args.upgrade)
        return 0
    except KeyboardInterrupt:
        print('[ERROR] Installation interrupted; see any rollback message above.', file=sys.stderr)
        return 130
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print('[ERROR]', str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
