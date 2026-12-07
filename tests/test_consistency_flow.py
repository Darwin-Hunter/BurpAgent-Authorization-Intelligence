"""Replay the user's actual 5.4.1 proposals; no live model or expected-label injection."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import authz54 as app
import authz_behavior as behavior

PACKAGE = Path(__file__).resolve().parents[1]


def wire_data(payload):
    return json.loads(payload['input'] if 'input' in payload else payload['messages'][-1]['content'])


class ConsistencyFlowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='authz542-flow-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.result = app.run_analysis(self.root, PACKAGE / 'examples/demo/case.json', adaptive=False)
        self.original = copy.deepcopy(self.result)
        self.data, self.mapping = behavior.model_input(self.result)
        self.inverse = {alias: original for original, alias in self.mapping['observations'].items()}
        self.fixture = json.loads((PACKAGE / 'tests/fixtures/native-demo-541.json').read_text(encoding='utf-8'))
        self.recorded = {row['observation_id']: row for row in self.fixture['model_review']['reviews']}

    def recorded_reply(self, payload, correct_retry=False):
        data = wire_data(payload)
        row = data['observations'][0]
        original = self.inverse[row['observation_id']]
        recorded = self.recorded[original]
        proposal = {'observation_id': row['observation_id'], 'assessment': recorded['assessment'],
                    'evidence_ids': [self.mapping['evidence'][eid] for eid in recorded['evidence_ids']],
                    'check_ids': recorded['check_ids']}
        if correct_retry and 'retry_feedback' in data:
            # This is a scripted recovery fixture, not a model-generated or
            # hidden expected answer. The original proposal remains in history.
            if original == 'O002':
                proposal['assessment'] = 'SUPPORTED_POLICY_VIOLATION'
            proposal['evidence_ids'] = [row['observation_evidence_ids'][0]]
        return json.dumps({'reviews': [proposal]})

    def test_recorded_bad_proposals_remain_visible_and_only_two_are_accepted(self):
        report = behavior.review_model(self.result, client=lambda p, t: self.recorded_reply(p))
        self.assertEqual(report['status'], 'MODEL_PARTIAL_OFFLINE_FALLBACK')
        self.assertEqual(report['calls'], 8)
        self.assertEqual(report['structure_valid_count'], 5)
        self.assertEqual(report['consistency_checked_count'], 5)
        self.assertEqual(report['consistency_rejected_count'], 3)
        self.assertEqual(report['unresolved_consistency_count'], 3)
        self.assertEqual(report['consistency_recovered_count'], 0)
        self.assertEqual(report['reviewed_count'], 2)
        self.assertEqual({r['observation_id'] for r in report['reviews']}, {'O004', 'O006'})
        self.assertEqual(report['consistency_status'], 'ISSUES_REMAIN')
        attempts = [r for r in report['attempts'] if r['observation_id'] == 'O002']
        self.assertEqual(len(attempts), 2)
        for attempt in attempts:
            self.assertEqual(attempt['status'], 'CONSISTENCY_REJECTED')
            self.assertEqual(attempt['proposal']['assessment'], 'DENIAL_OBSERVED')
            self.assertEqual(attempt['proposal']['evidence_ids'], ['E-policy'])
            self.assertEqual(attempt['consistency']['status'], 'ISSUES_FOUND')
        self.assertTrue(attempts[1]['repeated_response'])
        self.assertEqual(self.result, self.original)

    def test_targeted_retry_can_recover_without_erasing_initial_proposals(self):
        observed_inputs = []

        def client(payload, remaining):
            observed_inputs.append(wire_data(payload))
            return self.recorded_reply(payload, correct_retry=True)

        report = behavior.review_model(self.result, client=client)
        self.assertEqual(report['status'], 'MODEL_STRUCTURE_VALID')
        self.assertEqual(report['consistency_status'], 'CHECKS_PASSED')
        self.assertEqual(report['calls'], 8)
        self.assertEqual(report['reviewed_count'], 5)
        self.assertEqual(report['consistency_rejected_count'], 3)
        self.assertEqual(report['consistency_recovered_count'], 3)
        self.assertEqual(report['unresolved_consistency_count'], 0)
        original_o002 = next(a for a in report['attempts'] if a['observation_id'] == 'O002')
        accepted_o002 = next(a for a in report['reviews'] if a['observation_id'] == 'O002')
        self.assertEqual(original_o002['proposal']['assessment'], 'DENIAL_OBSERVED')
        self.assertEqual(accepted_o002['assessment'], 'SUPPORTED_POLICY_VIOLATION')
        self.assertEqual(accepted_o002['evidence_ids'], ['E-O002'])
        retried = [d for d in observed_inputs if 'retry_feedback' in d]
        self.assertEqual(len(retried), 3)
        self.assertTrue(all(d['retry_feedback']['code'] == 'MODEL_CONSISTENCY' for d in retried))
        for data in retried:
            self.assertNotIn('expected_assessment', json.dumps(data))
            self.assertNotIn('classifier_verdict', json.dumps(data))
            self.assertTrue(data['retry_feedback']['issues'])
        self.assertEqual(self.result, self.original)

    def test_conservative_disagreement_is_not_forced_to_match_classifier(self):
        def client(payload, remaining):
            row = wire_data(payload)['observations'][0]
            return json.dumps({'reviews': [{'observation_id': row['observation_id'],
                'assessment': 'INSUFFICIENT_EVIDENCE', 'evidence_ids': row['observation_evidence_ids'][:1],
                'check_ids': [row['checks'][0]['id']]}]})

        report = behavior.review_model(self.result, client=client)
        self.assertEqual(report['calls'], 5)
        self.assertEqual(report['reviewed_count'], 5)
        self.assertEqual(report['disagreement_count'], 4)
        self.assertEqual(report['consistency_rejected_count'], 0)
        self.assertTrue(all(r['assessment'] == 'INSUFFICIENT_EVIDENCE' for r in report['reviews']))
        self.assertEqual(self.result, self.original)

    def test_consistency_retry_keeps_successful_structured_transport(self):
        result = copy.deepcopy(self.result)
        result['assessments'] = [r for r in result['assessments'] if r['observation_id'] == 'O002']
        data, mapping = behavior.model_input(result)
        alias = data['observations'][0]['observation_id']
        seen = []

        def client(payload, remaining):
            self.assertIn('messages', payload)
            row = wire_data(payload)['observations'][0]
            seen.append(payload)
            return json.dumps({'reviews': [{'observation_id': alias,
                'assessment': 'DENIAL_OBSERVED' if len(seen) == 1 else 'SUPPORTED_POLICY_VIOLATION',
                'evidence_ids': row['observation_evidence_ids'][:1],
                'check_ids': [row['checks'][0]['id']]}]})

        report = behavior.review_model(result, client=client, transport='auto')
        self.assertEqual(report['calls'], 2)
        self.assertEqual(report['reviewed_count'], 1)
        self.assertNotIn('transport_fallback', report)
        self.assertEqual(report['consistency_recovered_count'], 1)

    def test_budget_exhaustion_after_bad_proposal_keeps_it_without_accepting_it(self):
        clock = [0.0]

        def client(payload, remaining):
            row = wire_data(payload)['observations'][0]
            if self.inverse[row['observation_id']] == 'O002':
                clock[0] = 2.0
            return self.recorded_reply(payload)

        with mock.patch.object(behavior.time, 'monotonic', side_effect=lambda: clock[0]):
            report = behavior.review_model(self.result, client=client, timeout=1)
        self.assertEqual(report['calls'], 2)
        self.assertEqual(report['reviewed_count'], 1)
        self.assertEqual(report['selected_not_attempted_count'], 3)
        self.assertEqual(report['unresolved_consistency_count'], 1)
        self.assertEqual(report['stop_reason'], 'TIME_BUDGET_EXHAUSTED')
        row = next(r for r in report['row_results'] if r['observation_id'] == 'O002')
        self.assertEqual(row['last_proposal']['assessment'], 'DENIAL_OBSERVED')
        self.assertEqual(row['status'], 'CONSISTENCY_REJECTED')

    def test_no_valid_model_rows_yields_explicit_consistency_fallback(self):
        result = copy.deepcopy(self.result)
        result['assessments'] = [r for r in result['assessments'] if r['observation_id'] == 'O002']

        def client(payload, remaining):
            row = wire_data(payload)['observations'][0]
            return json.dumps({'reviews': [{'observation_id': row['observation_id'],
                'assessment': 'DENIAL_OBSERVED', 'evidence_ids': row['observation_evidence_ids'][:1],
                'check_ids': [row['checks'][0]['id']]}]})

        report = behavior.review_model(result, client=client)
        self.assertEqual(report['status'], 'MODEL_CONSISTENCY_REJECTED_OFFLINE_FALLBACK')
        self.assertEqual(report['reviewed_count'], 0)
        self.assertEqual(report['structure_valid_count'], 1)
        self.assertEqual(report['calls'], 2)
        self.assertEqual(len(report['row_results'][0]['attempts']), 2)

    def test_roles_follow_case_bindings_not_evidence_id_spelling(self):
        from authz_core import load_case, write_synthetic_bundle
        doc = load_case(PACKAGE / 'examples/demo/case.json')
        doc['policy']['evidence_id'] = 'receipt-A'
        for index, obs in enumerate(doc['observations']):
            obs['evidence_id'] = 'receipt-' + str(index)
        path = write_synthetic_bundle(doc, self.root / 'opaque')
        result = app.run_analysis(self.root, path, adaptive=False)
        o002 = next(r for r in result['assessments'] if r['observation_id'] == 'O002')
        roles = {r['id']: r['roles'] for r in o002['evidence_bindings']}
        self.assertEqual(roles['receipt-A'], ['policy'])
        self.assertEqual(roles['receipt-0'], ['control'])
        self.assertEqual(roles['receipt-1'], ['observation'])
        data, mapping = behavior.model_input(result)
        row = next(r for r in data['observations'] if r['observation_id'] == mapping['observations']['O002'])
        self.assertEqual(row['observation_evidence_ids'], [mapping['evidence']['receipt-1']])
        self.assertNotIn('receipt-', json.dumps(data))


if __name__ == '__main__':
    unittest.main()
