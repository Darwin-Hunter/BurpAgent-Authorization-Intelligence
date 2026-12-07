"""Regression gates for package integrity and non-destructive installation."""
from __future__ import annotations

import hashlib
import importlib.util
import io
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location('burpagent54_installer', Path(__file__).resolve().parents[1] / 'install.py')
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.source = self.base / 'Release Folder'
        self.source.mkdir()
        for name in installer.REQUIRED | {'docs/guide.md', 'examples/demo.json'}:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('release-file:' + name, encoding='utf-8')
        self.manifest()
        self.root = self.base / 'Local Model'
        self.run_tests = patch.object(installer, 'run_tests')
        self.smoke = patch.object(installer, 'smoke_check')
        self.tests_mock = self.run_tests.start()
        self.smoke_mock = self.smoke.start()
        self.addCleanup(self.run_tests.stop)
        self.addCleanup(self.smoke.stop)
        quiet = patch('sys.stdout', new_callable=io.StringIO)
        quiet.start()
        self.addCleanup(quiet.stop)

    def manifest(self, directory=None):
        directory = directory or self.source
        entries = []
        for path in sorted(directory.rglob('*')):
            if path.is_file() and path.name != 'SHA256SUMS.txt':
                entries.append(hashlib.sha256(path.read_bytes()).hexdigest()
                               + '  ' + path.relative_to(directory).as_posix())
        (directory / 'SHA256SUMS.txt').write_text('\n'.join(entries) + '\n', encoding='ascii')

    def old_release(self, recognized=True, version='5.4.0'):
        old = self.root / 'Unified54'
        old.parent.mkdir(exist_ok=True)
        shutil.copytree(self.source, old)
        (old / 'authz54.py').write_bytes(('exact prior release program ' + version).encode('ascii'))
        self.manifest(old)
        pin = installer.sha(old / installer.MANIFEST)
        supported = {pin: version} if recognized else {}
        patcher = patch.object(installer, 'SUPPORTED_UPGRADES', supported)
        patcher.start()
        self.addCleanup(patcher.stop)
        return old

    @staticmethod
    def snapshot(directory):
        return {path.relative_to(directory).as_posix(): path.read_bytes()
                for path in directory.rglob('*') if path.is_file()}

    def test_hash_mismatch_stops_before_install(self):
        (self.source / 'authz54.py').write_text('modified')
        with self.assertRaisesRegex(installer.InstallError, 'Checksum mismatch'):
            installer.install(self.root, self.source)
        self.assertFalse(self.root.exists())
        self.tests_mock.assert_not_called()

    def test_extra_unmanifested_file_is_rejected(self):
        (self.source / 'surprise.py').write_text('unexpected')
        with self.assertRaisesRegex(installer.InstallError, 'file set differs'):
            installer.verify(self.source)

    def test_missing_file_is_rejected(self):
        (self.source / 'docs' / 'guide.md').unlink()
        with self.assertRaisesRegex(installer.InstallError, 'file set differs'):
            installer.verify(self.source)

    def test_path_traversal_entry_is_rejected(self):
        with (self.source / 'SHA256SUMS.txt').open('a') as stream:
            stream.write('0' * 64 + '  ../outside.py\n')
        with self.assertRaisesRegex(installer.InstallError, 'Invalid manifest'):
            installer.verify(self.source)

    def test_windows_case_collision_is_rejected(self):
        with (self.source / 'SHA256SUMS.txt').open('a') as stream:
            stream.write('0' * 64 + '  AUTHZ54.py\n')
        with self.assertRaisesRegex(installer.InstallError, 'colliding'):
            installer.verify(self.source)

    def test_duplicate_entry_is_rejected(self):
        manifest = self.source / 'SHA256SUMS.txt'
        text = manifest.read_text('ascii')
        manifest.write_text(text + text.splitlines()[0] + '\n', encoding='ascii')
        with self.assertRaisesRegex(installer.InstallError, 'Duplicate'):
            installer.verify(self.source)

    def test_check_only_does_not_create_root(self):
        result = installer.install(self.root, self.source, check_only=True)
        self.assertEqual(result['status'], 'CHECKED')
        self.assertFalse(self.root.exists())
        self.tests_mock.assert_called_once()
        self.smoke_mock.assert_not_called()

    def test_space_path_install_preserves_prior_code_and_data(self):
        old = self.root / 'Unified53'
        old.mkdir(parents=True)
        (old / 'adaptive53.py').write_bytes(b'old module')
        data = self.root / 'authz_v54'
        data.mkdir()
        (data / 'memory.sqlite3').write_bytes(b'keep existing database bytes')
        result = installer.install(self.root, self.source)
        self.assertEqual(result['status'], 'INSTALLED')
        self.assertEqual((old / 'adaptive53.py').read_bytes(), b'old module')
        self.assertEqual((data / 'memory.sqlite3').read_bytes(), b'keep existing database bytes')
        self.assertTrue((self.root / 'Unified54' / 'docs' / 'guide.md').is_file())
        self.assertEqual(len(list(self.root.glob('.Unified54-*'))), 0)

    def test_identical_install_is_idempotent(self):
        installer.install(self.root, self.source)
        target = self.root / 'Unified54' / 'authz54.py'
        before = target.stat().st_mtime_ns
        result = installer.install(self.root, self.source)
        self.assertEqual(result['status'], 'ALREADY_INSTALLED')
        self.assertEqual(target.stat().st_mtime_ns, before)

    def test_different_existing_file_is_preserved(self):
        installer.install(self.root, self.source)
        target = self.root / 'Unified54' / 'authz54.py'
        target.write_bytes(b'user edit')
        with self.assertRaisesRegex(installer.InstallError, 'different files'):
            installer.install(self.root, self.source)
        self.assertEqual(target.read_bytes(), b'user edit')

    def test_unrelated_existing_file_causes_refusal_and_is_preserved(self):
        installer.install(self.root, self.source)
        extra = self.root / 'Unified54' / 'my_notes.txt'
        extra.write_bytes(b'user notes')
        with self.assertRaisesRegex(installer.InstallError, 'different files'):
            installer.install(self.root, self.source)
        self.assertEqual(extra.read_bytes(), b'user notes')
        self.assertTrue((self.root / 'Unified54' / 'authz54.py').is_file())

    def test_failed_source_tests_do_not_create_install(self):
        self.tests_mock.side_effect = subprocess.CalledProcessError(1, ['test'])
        with self.assertRaises(subprocess.CalledProcessError):
            installer.install(self.root, self.source)
        self.assertFalse(self.root.exists())

    def test_failed_staged_smoke_cleans_stage_and_lock(self):
        self.smoke_mock.side_effect = subprocess.CalledProcessError(1, ['doctor'])
        with self.assertRaises(subprocess.CalledProcessError):
            installer.install(self.root, self.source)
        self.assertFalse((self.root / 'Unified54').exists())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_failed_post_commit_smoke_rolls_back_only_new_program(self):
        self.root.mkdir()
        sentinel = self.root / 'unified_v52.py'
        sentinel.write_bytes(b'keep prior version')
        self.smoke_mock.side_effect = [None, subprocess.CalledProcessError(1, ['doctor'])]
        with self.assertRaises(subprocess.CalledProcessError):
            installer.install(self.root, self.source)
        self.assertFalse((self.root / 'Unified54').exists())
        self.assertEqual(sentinel.read_bytes(), b'keep prior version')
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), ['unified_v52.py'])

    def test_existing_install_lock_is_preserved(self):
        self.root.mkdir()
        lock = self.root / '.Unified54-install.lock'
        lock.write_bytes(b'other installer')
        with self.assertRaisesRegex(installer.InstallError, 'install lock'):
            installer.install(self.root, self.source)
        self.assertEqual(lock.read_bytes(), b'other installer')
        self.assertFalse((self.root / 'Unified54').exists())

    def test_symlink_package_path_is_rejected(self):
        target = self.source / 'docs' / 'guide.md'
        target.unlink()
        external = self.base / 'external.md'
        external.write_bytes(b'external')
        try:
            target.symlink_to(external)
        except (OSError, NotImplementedError):
            self.skipTest('Symlink creation is not available')
        with self.assertRaisesRegex(installer.InstallError, 'Redirected'):
            installer.verify(self.source)

    def test_pycache_does_not_prevent_idempotence(self):
        installer.install(self.root, self.source)
        cache = self.root / 'Unified54' / '__pycache__'
        cache.mkdir()
        (cache / 'authz54.cpython-312.pyc').write_bytes(b'cache')
        result = installer.install(self.root, self.source)
        self.assertEqual(result['status'], 'ALREADY_INSTALLED')

    def test_known_release_upgrade_requires_explicit_switch(self):
        old = self.old_release()
        before = self.snapshot(old)
        with self.assertRaisesRegex(installer.InstallError, '-Upgrade'):
            installer.install(self.root, self.source)
        self.assertEqual(self.snapshot(old), before)
        self.assertFalse((self.root / 'BurpAgentBackups').exists())
        self.tests_mock.assert_not_called()

    def test_upgrade_backs_up_exact_old_program_and_preserves_sibling_data(self):
        old = self.old_release()
        cache = old / '__pycache__'
        cache.mkdir()
        (cache / 'authz54.cpython-312.pyc').write_bytes(b'old cache retained in backup')
        before = self.snapshot(old)
        data = self.root / 'authz_v54'
        data.mkdir()
        (data / 'memory.sqlite3').write_bytes(b'existing analyst memory')
        (data / 'report.json').write_bytes(b'existing analyst report')
        older = self.root / 'Unified53'
        older.mkdir()
        (older / 'custom.txt').write_bytes(b'older module data')
        data_before, older_before = self.snapshot(data), self.snapshot(older)

        result = installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(result['status'], 'UPGRADED')
        backup = Path(result['backup'])
        self.assertEqual(backup.parent, self.root / 'BurpAgentBackups')
        self.assertTrue(backup.name.startswith('Unified54-5.4.0-'))
        self.assertEqual(self.snapshot(backup), before)
        self.assertEqual(self.snapshot(old), self.snapshot(self.source))
        self.assertEqual(self.snapshot(data), data_before)
        self.assertEqual(self.snapshot(older), older_before)
        self.assertEqual(list(self.root.glob('.Unified54-*')), [])

        again = installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(again['status'], 'ALREADY_INSTALLED')
        self.assertEqual(list(backup.parent.iterdir()), [backup])

    def test_known_541_upgrade_uses_541_backup_and_keeps_memory(self):
        old = self.old_release(version='5.4.1')
        before = self.snapshot(old)
        earlier_backup = self.root / 'BurpAgentBackups' / 'Unified54-5.4.0-earlier'
        earlier_backup.mkdir(parents=True)
        (earlier_backup / 'authz54.py').write_bytes(b'preserve backup from the 540 to 541 upgrade')
        earlier_before = self.snapshot(earlier_backup)
        memory = self.root / 'authz_v54' / 'memory.sqlite3'
        memory.parent.mkdir()
        memory.write_bytes(b'541 analyst memory is unchanged')
        result = installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(result['status'], 'UPGRADED')
        backup = Path(result['backup'])
        self.assertTrue(backup.name.startswith('Unified54-5.4.1-'))
        self.assertEqual(self.snapshot(backup), before)
        self.assertEqual(self.snapshot(old), self.snapshot(self.source))
        self.assertEqual(self.snapshot(earlier_backup), earlier_before)
        self.assertEqual(set(backup.parent.iterdir()), {earlier_backup, backup})
        self.assertEqual(memory.read_bytes(), b'541 analyst memory is unchanged')
        self.assertEqual(list(self.root.glob('.Unified54-*')), [])

    def test_known_541_requires_upgrade_switch(self):
        old = self.old_release(version='5.4.1')
        before = self.snapshot(old)
        with self.assertRaisesRegex(installer.InstallError, '-Upgrade'):
            installer.install(self.root, self.source)
        self.assertEqual(self.snapshot(old), before)
        self.tests_mock.assert_not_called()

    def test_known_542_upgrade_keeps_memory_and_prior_backups(self):
        old = self.old_release(version='5.4.2')
        before = self.snapshot(old)
        memory = self.root / 'authz_v54' / 'memory.sqlite3'
        memory.parent.mkdir()
        memory.write_bytes(b'542 analyst memory retained')
        earlier = []
        for version in ('5.4.0', '5.4.1'):
            directory = self.root / 'BurpAgentBackups' / ('Unified54-' + version + '-earlier')
            directory.mkdir(parents=True)
            (directory / 'authz54.py').write_bytes(('retain backup ' + version).encode('ascii'))
            earlier.append((directory, self.snapshot(directory)))

        result = installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(result['status'], 'UPGRADED')
        backup = Path(result['backup'])
        self.assertTrue(backup.name.startswith('Unified54-5.4.2-'))
        self.assertEqual(self.snapshot(backup), before)
        self.assertEqual(self.snapshot(old), self.snapshot(self.source))
        self.assertEqual(memory.read_bytes(), b'542 analyst memory retained')
        for directory, contents in earlier:
            self.assertEqual(self.snapshot(directory), contents)
        self.assertEqual(len(list(backup.parent.iterdir())), 3)
        self.assertEqual(list(self.root.glob('.Unified54-*')), [])

    def test_modified_542_is_preserved_and_not_upgraded(self):
        old = self.old_release(version='5.4.2')
        (old / 'authz54.py').write_bytes(b'local 542 edit')
        before = self.snapshot(old)
        with self.assertRaisesRegex(installer.InstallError, 'Checksum mismatch'):
            installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(self.snapshot(old), before)
        self.assertFalse((self.root / 'BurpAgentBackups').exists())

    def test_modified_541_is_preserved_and_not_upgraded(self):
        old = self.old_release(version='5.4.1')
        (old / 'authz54.py').write_bytes(b'local 541 edit')
        before = self.snapshot(old)
        with self.assertRaisesRegex(installer.InstallError, 'Checksum mismatch'):
            installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(self.snapshot(old), before)
        self.assertFalse((self.root / 'BurpAgentBackups').exists())

    def test_failed_541_upgrade_restores_exact_541_files(self):
        old = self.old_release(version='5.4.1')
        before = self.snapshot(old)
        self.smoke_mock.side_effect = [None, subprocess.CalledProcessError(1, ['doctor'])]
        with self.assertRaises(subprocess.CalledProcessError):
            installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(self.snapshot(old), before)
        self.assertFalse((self.root / 'BurpAgentBackups').exists())
        self.assertEqual(list(self.root.glob('.Unified54-*')), [])

    def test_check_only_upgrade_leaves_old_program_and_data_untouched(self):
        old = self.old_release()
        before = self.snapshot(self.root)
        result = installer.install(self.root, self.source, check_only=True, upgrade=True)
        self.assertEqual(result['status'], 'CHECKED')
        self.assertEqual(result['planned_action'], 'upgrade')
        self.assertEqual(self.snapshot(self.root), before)
        self.assertTrue(old.is_dir())
        self.assertFalse((self.root / 'BurpAgentBackups').exists())
        self.smoke_mock.assert_not_called()

    def test_modified_old_byte_is_rejected_even_with_known_manifest(self):
        old = self.old_release()
        (old / 'authz54.py').write_bytes(b'user edit')
        before = self.snapshot(old)
        with self.assertRaisesRegex(installer.InstallError, 'Checksum mismatch'):
            installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(self.snapshot(old), before)
        self.assertFalse((self.root / 'BurpAgentBackups').exists())

    def test_extra_old_user_file_is_rejected_and_preserved_during_upgrade(self):
        old = self.old_release()
        (old / 'personal-notes.txt').write_bytes(b'keep personal notes')
        before = self.snapshot(old)
        with self.assertRaisesRegex(installer.InstallError, 'additional files'):
            installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(self.snapshot(old), before)
        self.assertFalse((self.root / 'BurpAgentBackups').exists())

    def test_unknown_valid_release_is_not_an_automatic_upgrade_source(self):
        old = self.old_release(recognized=False)
        before = self.snapshot(old)
        with self.assertRaisesRegex(installer.InstallError, 'not a recognized upgrade source'):
            installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(self.snapshot(old), before)
        self.assertFalse((self.root / 'BurpAgentBackups').exists())

    def test_upgrade_staged_doctor_failure_never_moves_old_program(self):
        old = self.old_release()
        before = self.snapshot(old)
        self.smoke_mock.side_effect = subprocess.CalledProcessError(1, ['doctor'])
        with self.assertRaises(subprocess.CalledProcessError):
            installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(self.snapshot(old), before)
        self.assertFalse((self.root / 'BurpAgentBackups').exists())
        self.assertEqual(list(self.root.glob('.Unified54-*')), [])

    def test_upgrade_final_doctor_failure_restores_old_directory(self):
        old = self.old_release()
        before = self.snapshot(old)
        sentinel = self.root / 'authz_v54'
        sentinel.mkdir()
        (sentinel / 'memory.sqlite3').write_bytes(b'untouched memory')
        self.smoke_mock.side_effect = [None, subprocess.CalledProcessError(1, ['doctor'])]
        with self.assertRaises(subprocess.CalledProcessError):
            installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(self.snapshot(old), before)
        self.assertEqual((sentinel / 'memory.sqlite3').read_bytes(), b'untouched memory')
        self.assertFalse((self.root / 'BurpAgentBackups').exists())
        self.assertEqual(list(self.root.glob('.Unified54-*')), [])

    def test_failed_stage_swap_restores_old_directory(self):
        old = self.old_release()
        before = self.snapshot(old)
        original_rename = Path.rename

        def rename(path, target):
            if path.name.startswith('.Unified54-stage-') and Path(target) == old:
                raise OSError('simulated Windows rename failure')
            return original_rename(path, target)

        with patch.object(Path, 'rename', new=rename):
            with self.assertRaisesRegex(OSError, 'rename failure'):
                installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(self.snapshot(old), before)
        self.assertFalse((self.root / 'BurpAgentBackups').exists())
        self.assertEqual(list(self.root.glob('.Unified54-*')), [])

    def test_interrupt_after_swap_restores_old_directory(self):
        old = self.old_release()
        before = self.snapshot(old)
        self.smoke_mock.side_effect = [None, KeyboardInterrupt()]
        with self.assertRaises(KeyboardInterrupt):
            installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(self.snapshot(old), before)
        self.assertFalse((self.root / 'BurpAgentBackups').exists())
        self.assertEqual(list(self.root.glob('.Unified54-*')), [])

    def test_blocked_rollback_retains_original_backup_and_reports_path(self):
        old = self.old_release()
        before = self.snapshot(old)
        original_rename = Path.rename
        self.smoke_mock.side_effect = [None, subprocess.CalledProcessError(1, ['doctor'])]

        def rename(path, target):
            if path.parent.name == 'BurpAgentBackups' and Path(target) == old:
                raise OSError('simulated restore lock')
            return original_rename(path, target)

        with patch.object(Path, 'rename', new=rename):
            with self.assertRaisesRegex(installer.InstallError, 'automatic rollback was blocked'):
                installer.install(self.root, self.source, upgrade=True)
        backups = list((self.root / 'BurpAgentBackups').iterdir())
        self.assertEqual(len(backups), 1)
        self.assertEqual(self.snapshot(backups[0]), before)
        self.assertEqual(len(list(self.root.glob('.Unified54-failed-*'))), 1)
        self.assertFalse((self.root / '.Unified54-install.lock').exists())

    def test_redirected_backup_directory_does_not_move_old_program(self):
        old = self.old_release()
        before = self.snapshot(old)
        external = self.base / 'external-backups'
        external.mkdir()
        try:
            (self.root / 'BurpAgentBackups').symlink_to(external, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest('Symlink creation is not available')
        with self.assertRaisesRegex(installer.InstallError, 'Backup directory'):
            installer.install(self.root, self.source, upgrade=True)
        self.assertEqual(self.snapshot(old), before)
        self.assertEqual(list(external.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
