"""Exercise the real CLI/data contract consumed by the desktop and PS launcher.

These are offline integration checks; mocked model returns are never inference tests.
"""
from __future__ import annotations

import contextlib
import csv
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


PACKAGE = Path(__file__).resolve().parents[1]
if str(PACKAGE) not in sys.path:
    sys.path.insert(0, str(PACKAGE))

import authz54
from authz_core import write_synthetic_bundle
from benchmark_cases import scenarios


class DesktopContractTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / 'Local Model'
        self.root.mkdir()
        self.case = write_synthetic_bundle(scenarios()[0]['doc'], self.base / 'Evidence Folder')

    def invoke(self, *args):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = authz54.main(['--root', str(self.root), *args])
        return code, output.getvalue(), errors.getvalue()

    def reports(self):
        return sorted((self.root / 'authz_v54' / 'reports').glob('*.json'))

    def test_offline_exports_and_feedback_roundtrip_in_space_paths(self):
        with patch.object(authz54, 'review_model', side_effect=AssertionError('Offline flow contacted the model')):
            code, output, errors = self.invoke('analyze', '--case', str(self.case), '--baseline',
                                               '--model', 'qwen3.5-9b', '--tokens', '1024', '--timeout', '180',
                                               '--transport', 'auto')
        self.assertEqual(code, 0, errors)
        result_path = self.reports()[0]
        result = json.loads(result_path.read_text('utf-8'))
        self.assertEqual(result['model_review']['status'], 'NOT_RUN')
        self.assertEqual(result['model_review']['calls'], 0)
        self.assertFalse(result['adaptive'])
        self.assertIn('[HTML]', output)
        self.assertIn('[MATRIX_CSV]', output)
        files = list(result_path.parent.iterdir())
        self.assertEqual(len(files), 4)
        with next(path for path in files if path.suffix == '.csv').open(newline='', encoding='utf-8') as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), result['summary']['matrix_cells'])
        self.assertEqual({row['verdict'] for row in rows}, {'ALLOW', 'DENY'})
        baseline_status = next(row['status'] for row in result['assessments'] if row['observation_id'] == 'O002')

        code, output, errors = self.invoke('feedback', '--result', str(result_path),
                                           '--observation', 'O002', '--check', 'REPRODUCE', '--rating', 'useful')
        self.assertEqual(code, 0, errors)
        self.assertTrue(json.loads(output)['recorded'])
        followup = authz54.run_analysis(self.root, self.case)
        plan = next(plan for plan in followup['plans'] if plan['observation_id'] == 'O002')
        check = next(check for check in plan['checks'] if check['id'] == 'REPRODUCE')
        self.assertEqual(check['feedback_samples'], 1)
        self.assertEqual(next(row['status'] for row in followup['assessments'] if row['observation_id'] == 'O002'), baseline_status)

    def test_model_failure_returns_two_and_keeps_offline_exports(self):
        fallback = {'status': 'MODEL_CONNECTION_FAILED_OFFLINE_FALLBACK',
                    'model': 'qwen3.5-9b', 'calls': 1, 'reviews': []}
        with patch.object(authz54, 'review_model', return_value=fallback) as model_call:
            code, output, errors = self.invoke('analyze', '--case', str(self.case), '--use-model',
                                               '--model', 'qwen3.5-9b', '--tokens', '512', '--timeout', '30',
                                               '--transport', 'native')
        self.assertEqual(model_call.call_args.kwargs['transport'], 'native')
        self.assertEqual(code, 2)
        self.assertIn('[OFFLINE RESULT SAVED]', errors)
        self.assertIn('[JSON]', output)
        result = json.loads(self.reports()[0].read_text('utf-8'))
        self.assertEqual(result['summary']['probe_count'], 1)
        self.assertEqual(result['model_review']['status'], fallback['status'])
        self.assertEqual(len(list(self.reports()[0].parent.iterdir())), 4)

    def test_model_compare_forwards_launcher_settings_and_saves_json(self):
        calls = []

        def structured_model(result, **settings):
            calls.append(settings)
            return {'status': 'MODEL_STRUCTURE_VALID', 'calls': 1, 'model': settings['model'],
                    'reviews': [], 'condition': 'augmented' if settings['augmented'] else 'baseline'}

        with patch.object(authz54, 'review_model', side_effect=structured_model):
            code, _, errors = self.invoke('model-compare', '--case', str(self.case),
                                          '--model', 'qwen3.5-9b', '--tokens', '1536', '--timeout', '45',
                                          '--transport', 'structured')
        self.assertEqual(code, 0, errors)
        self.assertEqual(len(calls), 2)
        self.assertEqual([call['augmented'] for call in calls], [False, True])
        self.assertTrue(all(call['model'] == 'qwen3.5-9b' and call['tokens'] == 1536 and call['timeout'] == 45 for call in calls))
        self.assertTrue(all(call['transport'] == 'structured' for call in calls))
        result = json.loads(self.reports()[0].read_text('utf-8'))
        self.assertIsNone(result['ground_truth_accuracy'])
        self.assertEqual(len(result['trials']), 2)
        self.assertEqual(len(list(self.reports()[0].parent.iterdir())), 1)

    def test_missing_case_fails_without_creating_reports(self):
        code, _, errors = self.invoke('analyze', '--case', str(self.base / 'missing case.json'))
        self.assertEqual(code, 1)
        self.assertIn('[ERROR]', errors)
        self.assertFalse((self.root / 'authz_v54' / 'reports').exists())

    def test_legacy_entrypoint_preserves_root_as_one_argument(self):
        with patch.object(authz54.subprocess, 'call', return_value=0) as start:
            code, _, errors = self.invoke('legacy')
        self.assertEqual(code, 0, errors)
        command = start.call_args.args[0]
        self.assertEqual(command[-3:], ['--root', str(self.root), 'gui'])
        self.assertEqual(Path(command[2]), PACKAGE / 'legacy53' / 'adaptive53.py')
        self.assertEqual(start.call_args.kwargs['cwd'], PACKAGE / 'legacy53')


if __name__ == '__main__':
    unittest.main()
