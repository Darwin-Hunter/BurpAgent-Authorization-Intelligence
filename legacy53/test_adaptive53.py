import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import adaptive53 as a

class AdaptiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name); self.report=a.project_report(a.sample())
    def tearDown(self):self.tmp.cleanup()
    def test_projection(self):self.assertEqual(len(self.report['facts']),7)
    def test_claim_projection(self):self.assertIn('TRACE',a.project_report(a.sample('claim-to-evidence-review'))['weights'])
    def test_offline_projection(self):self.assertIn('BENCH',a.project_report(a.sample('multi-category-offline-benchmark'))['weights'])
    def test_wrong_schema(self):
        with self.assertRaises(a.ReviewError):a.project_report({'schema':'other'})
    def test_bad_counts(self):
        doc=a.sample();doc['trials'][0]['audit_issues']=True
        with self.assertRaises(a.ReviewError):a.project_report(doc)
    def test_inconsistent_counts(self):
        doc=a.sample('multi-category-offline-benchmark');doc['total']=2
        with self.assertRaises(a.ReviewError):a.project_report(doc)
    def test_duplicate_key(self):
        with self.assertRaises(a.ReviewError):a.parse_json('{"a":1,"a":2}')
    def test_nan(self):
        with self.assertRaises(a.ReviewError):a.parse_json('{"a":NaN}')
    def test_no_raw_data(self):
        doc=a.sample();doc['raw_http']='SECRET_RAW';doc['trials'][0]['issue_codes']=['CWE_SECRET_TOKEN'];doc['trials'][0]['target']='SECRET_TARGET'
        result=a.project_report(doc);text=a.canonical(a.payload(result,a.plan(self.root,result),512))
        self.assertNotIn(b'SECRET',text)
    def test_no_model_offline(self):
        with patch.object(a,'local_call',side_effect=AssertionError('network')):r=a.review(self.root,self.report)
        self.assertEqual(r['model_calls'],0); self.assertFalse((self.root/'adaptive_v53').exists())
    def test_one_model(self):self.assertEqual(a.payload(self.report,a.plan(self.root,self.report),512)['model'],'qwen3.5-9b')
    def test_memory_adapts(self):
        before=a.plan(self.root,self.report);a.vote(self.root,self.report,'LIMITS',1); after=a.plan(self.root,self.report)
        self.assertNotEqual(before,after);self.assertEqual(set(x['id'] for x in before),set(x['id'] for x in after))
    def test_duplicate_vote_replaces(self):
        for _ in range(5):a.vote(self.root,self.report,'LIMITS',1)
        self.assertEqual(a.learned(self.root,self.report['mode'])['LIMITS']['samples'],1)
    def test_reverse_vote(self):
        a.vote(self.root,self.report,'LIMITS',1);a.vote(self.root,self.report,'LIMITS',-1)
        self.assertEqual(a.learned(self.root,self.report['mode'])['LIMITS']['net'],-1)
    def test_memory_cross_session(self):
        a.vote(self.root,self.report,'LIMITS',1);other=a.sample();other['dummy']='different';r=a.project_report(other)
        self.assertEqual(next(x for x in a.plan(self.root,r) if x['id']=='LIMITS')['samples'],1)
    def test_memory_mode_isolation(self):
        a.vote(self.root,self.report,'LIMITS',1);r=a.project_report(a.sample('claim-to-evidence-review'))
        self.assertTrue(all(x['samples']==0 for x in a.plan(self.root,r)))
    def test_baseline_ignores_memory(self):
        before=a.plan(self.root,self.report,False);a.vote(self.root,self.report,'LIMITS',1);self.assertEqual(before,a.plan(self.root,self.report,False))
    def test_unrelated_vote(self):
        with self.assertRaises(a.ReviewError):a.vote(self.root,self.report,'TRACE',1)
    def test_rank_adjustment_capped(self):
        for i in range(10):d=a.sample();d['session']=i;a.vote(self.root,a.project_report(d),'LIMITS',1)
        self.assertEqual(a.learned(self.root,self.report['mode'])['LIMITS']['adjustment'],4)
    def test_valid_model(self):
        response='{"priority_ids":["BENCH","LIMITS"],"fact_ids":["F01"]}'
        r=a.review(self.root,self.report,use_model=True,client=lambda *_:response)
        self.assertEqual(r['status'],'MODEL_PROPOSAL_SCHEMA_VALID');self.assertEqual(r['model_calls'],1)
    def test_reject_invented_fact(self):
        with self.assertRaises(a.ReviewError):a.validate_proposal('{"priority_ids":["BENCH"],"fact_ids":["F99"]}',self.report)
    def test_reject_unknown_topic(self):
        with self.assertRaises(a.ReviewError):a.validate_proposal('{"priority_ids":["UNKNOWN"],"fact_ids":["F01"]}',self.report)
    def test_reject_extra_fields(self):
        with self.assertRaises(a.ReviewError):a.validate_proposal('{"priority_ids":["BENCH"],"fact_ids":["F01"],"verified":true}',self.report)
    def test_retry_once(self):
        replies=iter(['bad','{"priority_ids":["BENCH"],"fact_ids":["F01"]}']);r=a.review(self.root,self.report,use_model=True,client=lambda *_:next(replies));self.assertEqual(r['model_calls'],2);self.assertEqual(r['status'],'MODEL_PROPOSAL_SCHEMA_VALID')
    def test_bad_model_fallback(self):
        r=a.review(self.root,self.report,use_model=True,client=lambda *_:'bad');self.assertEqual(r['model_calls'],2);self.assertEqual(r['status'],'MODEL_SCHEMA_REJECTED_OFFLINE_FALLBACK');self.assertEqual(r['verified_findings'],0)
    def test_connection_fallback(self):
        def failure(*_):raise OSError('offline')
        r=a.review(self.root,self.report,use_model=True,client=failure);self.assertEqual(r['model_calls'],1);self.assertEqual(r['status'],'MODEL_CONNECTION_FAILED_OFFLINE_FALLBACK')
    def test_json_fence(self):self.assertEqual(a.validate_proposal('```json\n{"priority_ids":["BENCH"],"fact_ids":["F01"]}\n```',self.report)['fact_ids'],['F01'])
    def test_invalid_tokens(self):
        with self.assertRaises(a.ReviewError):a.payload(self.report,a.plan(self.root,self.report),100000)
    def test_save_unique(self):
        r=a.review(self.root,self.report);p=a.save_review(self.root,r);q=a.save_review(self.root,r);self.assertNotEqual(p,q);self.assertEqual(json.loads(p.read_text())['verified_findings'],0)
    def test_load_real_file(self):
        p=self.root/'report.json';p.write_text(json.dumps(a.sample()));self.assertEqual(a.load_report(p)['mode'],self.report['mode'])
    def test_non_json(self):
        p=self.root/'report.txt';p.write_text('{}')
        with self.assertRaises(a.ReviewError):a.load_report(p)
    def test_doctor(self):self.assertEqual(a.doctor(self.root)['local_model'],'not contacted')
    def test_all_checks_visible(self):
        r=a.review(self.root,self.report,use_model=True,client=lambda *_:'{"priority_ids":["BENCH"],"fact_ids":["F01"]}');text=a.render(r,'en');self.assertTrue(all(t+' |' in text for t in self.report['weights']))

    def test_native_adapter(self):
        import io
        from unittest.mock import MagicMock
        native={'output':[{'type':'message','content':'{"priority_ids":["BENCH"],"fact_ids":["F01"]}'}]}
        response=MagicMock();response.status=200;response.read.return_value=json.dumps(native).encode();response.__enter__.return_value=response
        opener=MagicMock();opener.open.return_value=response
        with patch.object(a.urllib.request,'build_opener',return_value=opener):
            result=a.review(self.root,self.report,use_model=True)
        request=opener.open.call_args.args[0]
        self.assertEqual(request.full_url,a.URL)
        sent=json.loads(request.data);self.assertEqual(sent['model'],a.MODEL);self.assertFalse(sent['store']);self.assertFalse(sent['stream'])
        self.assertEqual(result['status'],'MODEL_PROPOSAL_SCHEMA_VALID')
    def test_native_adapter_no_message(self):
        from unittest.mock import MagicMock
        response=MagicMock();response.status=200;response.read.return_value=b'{"output":[]}';response.__enter__.return_value=response
        opener=MagicMock();opener.open.return_value=response
        with patch.object(a.urllib.request,'build_opener',return_value=opener):
            self.assertRaises(a.ReviewError,a.local_call,{},10)
    def test_redirect_rejected(self):
        with self.assertRaises(a.ReviewError):a.NoRedirect().redirect_request(None,None,302,None,None,'https://example.com')
    def test_attempt_hashes(self):
        replies=iter(['bad','{"priority_ids":["BENCH"],"fact_ids":["F01"]}']);r=a.review(self.root,self.report,use_model=True,client=lambda *_:next(replies));self.assertNotEqual(r['attempts'][0]['request_sha256'],r['attempts'][1]['request_sha256'])
    def test_model_does_not_override_learning(self):
        a.vote(self.root,self.report,'LIMITS',1)
        first=a.review(self.root,self.report)
        r=a.review(self.root,self.report,use_model=True,client=lambda *_:'{"priority_ids":["FORMAT"],"fact_ids":["F01"]}')
        self.assertEqual(first['priority_ids'],r['priority_ids']);self.assertEqual(r['model_priority_ids'],['FORMAT'])
    def test_invalid_schema_type(self):
        d=a.sample();d['schema']=[]
        with self.assertRaises(a.ReviewError):a.project_report(d)
    def test_invalid_condition_type(self):
        d=a.sample();d['trials'][0]['condition']=[]
        with self.assertRaises(a.ReviewError):a.project_report(d)

if __name__=='__main__':unittest.main(verbosity=2)
