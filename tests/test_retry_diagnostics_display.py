"""Retry exports show measured metadata without claiming a token-caused cutoff."""
from __future__ import annotations

import copy
from html.parser import HTMLParser
from pathlib import Path
import sys
import tempfile
import unittest


PACKAGE = Path(__file__).resolve().parents[1]
if str(PACKAGE) not in sys.path:
    sys.path.insert(0, str(PACKAGE))

import authz54 as app
from authz_core import write_synthetic_bundle
from benchmark_cases import scenarios


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attributes):
        self.tags.append(tag)


class RetryDiagnosticsDisplayTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='authz543-display-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        case = write_synthetic_bundle(scenarios()[0]['doc'], self.root / 'case')
        self.base = app.run_analysis(self.root, case)

    def result(self, attempt=None):
        attempt = copy.deepcopy(attempt) if attempt is not None else {
            'attempt': 1, 'observation_id': 'O002', 'transport': 'native',
            'status': 'SCHEMA_REJECTED', 'requested_output_tokens': 1024,
            'output_limit_evidence': 'BELOW_REQUESTED_CAP',
            'response_metadata': {'input_tokens': 1543, 'output_tokens': 377},
            'validation_error': {
                'code': 'INVALID_JSON', 'field': 'response',
                'json_diagnostic': {
                    'kind': 'SYNTAX_ERROR', 'reason': 'EXPECTED_COMMA',
                    'offset': 42, 'line': 3, 'column': 9, 'normalized_input_chars': 91,
                    'framing': 'json_fence', 'offset_basis': 'normalized_json',
                    'offset_unit': 'characters',
                },
            },
        }
        result = copy.deepcopy(self.base)
        result['model_review'] = {
            'status': 'MODEL_SCHEMA_REJECTED_OFFLINE_FALLBACK', 'model': 'qwen3.5-9b',
            'calls': 1, 'selected_count': 1, 'sent_count': 1, 'reviewed_count': 0,
            'failed_count': 1, 'selected_not_attempted_count': 0, 'not_sent_count': 0,
            'consistency_status': 'NOT_CHECKED', 'reviews': [], 'attempts': [attempt],
            'row_results': [{'observation_id': 'O002', 'status': attempt['status'], 'attempts': [attempt]}],
        }
        return result

    def visible_exports(self, result):
        return {
            'console': app.render_text(result),
            'html': app._html(result).split('<details id="model-json">', 1)[0],
            'markdown': app._markdown(result),
        }

    def test_invalid_json_position_kind_and_reported_tokens_are_visible(self):
        result = self.result()
        before = copy.deepcopy(result)
        for name, output in self.visible_exports(result).items():
            with self.subTest(format=name):
                for value in ('kind=SYNTAX_ERROR', 'reason=EXPECTED_COMMA', 'line=3', 'column=9',
                              'offset=42', 'normalized_input_chars=91', 'framing=json_fence',
                              'offset_basis=normalized_json', 'offset_unit=characters',
                              'input_tokens=1543', 'output_tokens=377', 'requested_output_tokens=1024',
                              'output_limit_evidence=BELOW_REQUESTED_CAP'):
                    self.assertIn(value, output)
        self.assertEqual(result, before)

    def test_at_cap_usage_is_explicitly_an_indicator_not_confirmed_cutoff(self):
        result = self.result()
        attempt = result['model_review']['attempts'][0]
        attempt['response_metadata']['output_tokens'] = 1024
        attempt['output_limit_evidence'] = 'AT_REQUESTED_CAP_ONLY'
        for name, output in self.visible_exports(result).items():
            with self.subTest(format=name):
                self.assertIn('output_tokens=1024', output)
                self.assertIn('output_limit_evidence=AT_REQUESTED_CAP_ONLY', output)
                self.assertIn('chưa xác nhận phản hồi bị cắt', output)
                self.assertNotIn('Server báo kết thúc vì giới hạn output', output)
                self.assertNotIn('SERVER_REPORTED', output)
                self.assertNotIn('truncated', output.lower())

    def test_server_reported_length_limit_is_distinct_from_cap_only(self):
        result = self.result()
        attempt = result['model_review']['attempts'][0]
        attempt['output_limit_evidence'] = 'SERVER_REPORTED'
        attempt['response_metadata']['finish_reason'] = 'length'
        for name, output in self.visible_exports(result).items():
            with self.subTest(format=name):
                self.assertIn('output_limit_evidence=SERVER_REPORTED', output)
                self.assertIn('Server báo kết thúc vì giới hạn output (finish_reason=length)', output)
                self.assertNotIn('AT_REQUESTED_CAP_ONLY', output)

    def test_unknown_server_usage_does_not_fabricate_failed_attempt_tokens(self):
        result = self.result()
        attempt = result['model_review']['attempts'][0]
        attempt['response_metadata'] = {}
        attempt['output_limit_evidence'] = 'NOT_REPORTED'
        for name, output in self.visible_exports(result).items():
            with self.subTest(format=name):
                self.assertIn('input_tokens=NOT_REPORTED', output)
                self.assertIn('output_tokens=NOT_REPORTED', output)
                self.assertIn('requested_output_tokens=1024', output)
                self.assertIn('output_limit_evidence=NOT_REPORTED', output)
                self.assertNotIn('output_tokens=0', output)
                self.assertNotIn('AT_REQUESTED_CAP_ONLY', output)

    def test_old_report_without_new_fields_gets_no_invented_diagnostics(self):
        old = {'attempt': 1, 'observation_id': 'O002', 'transport': 'native',
               'status': 'SCHEMA_REJECTED',
               'validation_error': {'code': 'INVALID_JSON', 'field': 'response'}}
        self.assertEqual(app._attempt_diagnostic_lines(old), [])
        for name, output in self.visible_exports(self.result(old)).items():
            with self.subTest(format=name):
                self.assertIn('SCHEMA_REJECTED', output)
                self.assertNotIn('JSON diagnostic:', output)
                self.assertNotIn('Tokens:', output)
                self.assertNotIn('output_limit_evidence=', output)

    def test_absent_json_positions_are_not_replaced_with_zero(self):
        result = self.result()
        detail = result['model_review']['attempts'][0]['validation_error']['json_diagnostic']
        detail.update(kind='DUPLICATE_KEY', reason='DUPLICATE_KEY', offset=None, line=None, column=None)
        for name, output in self.visible_exports(result).items():
            with self.subTest(format=name):
                self.assertIn('kind=DUPLICATE_KEY', output)
                self.assertNotIn('line=', output)
                self.assertNotIn('column=', output)
                self.assertNotIn('offset=', output)

    def test_structural_projection_ignores_raw_snippets_and_parser_prose(self):
        result = self.result()
        attempt = result['model_review']['attempts'][0]
        attempt['validation_error']['json_diagnostic'].update(
            raw_text='PRIVATE_MODEL_RESPONSE', snippet='PRIVATE_MODEL_RESPONSE',
            message='PRIVATE_MODEL_RESPONSE', key='PRIVATE_MODEL_RESPONSE')
        for output in self.visible_exports(result).values():
            self.assertNotIn('PRIVATE_MODEL_RESPONSE', output)
        self.assertNotIn('PRIVATE_MODEL_RESPONSE', '\n'.join(app._attempt_diagnostic_lines(attempt)))

    def test_html_escapes_diagnostic_fields_and_rejects_untyped_counts(self):
        result = self.result()
        attempt = result['model_review']['attempts'][0]
        attack = '<script>alert("x")</script><img src=x onerror="alert(1)"><svg/onload=alert(2)>'
        attempt['validation_error'].update(code=attack, field=attack)
        attempt['validation_error']['json_diagnostic'].update(kind=attack, reason=attack, framing=attack)
        attempt['response_metadata'].update(input_tokens=attack, output_tokens=True)
        attempt['requested_output_tokens'] = -1
        attempt['output_limit_evidence'] = attack
        projected = '\n'.join(app._attempt_diagnostic_lines(attempt))
        self.assertNotIn(attack, projected)
        self.assertNotIn('Tokens:', projected)
        html = app._html(result)
        self.assertNotIn(attack, html)
        self.assertIn('&lt;script&gt;', html)
        parsed = Tags()
        parsed.feed(html)
        self.assertNotIn('img', parsed.tags)
        self.assertNotIn('svg', parsed.tags)
        self.assertEqual(parsed.tags.count('script'), 1)

    def test_display_uses_each_attempt_usage_instead_of_a_later_success(self):
        result = self.result()
        model = result['model_review']
        first = model['attempts'][0]
        first['response_metadata'] = {}
        first['output_limit_evidence'] = 'NOT_REPORTED'
        second = {'attempt': 2, 'observation_id': 'O002', 'transport': 'native',
                  'status': 'STRUCTURE_VALID', 'requested_output_tokens': 1024,
                  'response_metadata': {'input_tokens': 1800, 'output_tokens': 91},
                  'output_limit_evidence': 'BELOW_REQUESTED_CAP'}
        model['attempts'].append(second)
        self.assertIn('output_tokens=NOT_REPORTED', '\n'.join(app._attempt_diagnostic_lines(first)))
        self.assertIn('output_tokens=91', '\n'.join(app._attempt_diagnostic_lines(second)))
        text = app.render_text(result)
        first_section = text.split('Attempt 1 [native]', 1)[1].split('Attempt 2 [native]', 1)[0]
        self.assertIn('output_tokens=NOT_REPORTED', first_section)
        self.assertNotIn('output_tokens=91', first_section)


if __name__ == '__main__':
    unittest.main()
