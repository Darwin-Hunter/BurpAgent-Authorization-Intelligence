"""Local, read-only security-report quality review and analyst preference memory."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
import urllib.request
import urllib.error
from contextlib import closing

VERSION = '5.3.0'
SCHEMA = 'burpagent-adaptive-review-v53/1'
DEFAULT_ROOT = Path.home() / 'Downloads' / 'Local Model'
MODEL = 'qwen3.5-9b'
URL = 'http://127.0.0.1:1234/api/v1/chat'
MAX_FILE = 1024 * 1024
MAX_REPLY = 128 * 1024
MODES = {'multi-category-local-model-review', 'claim-to-evidence-review', 'multi-category-offline-benchmark'}
SCHEMAS = {'burpagent-unified-v52/1', 'burpagent-unified-v521/1'}
# Original, small reference library: report QA and evidence semantics, not upstream agent prompts.
TOPICS = {
    'EVIDENCE': ('Evidence provenance', 'Nguồn gốc bằng chứng', 'A declared record or hash does not establish authenticity, reachability or impact.', 'Bản ghi khai báo hoặc checksum không chứng minh tính xác thực, khả năng tiếp cận hay tác động.'),
    'LIMITS': ('Scope of conclusions', 'Giới hạn kết luận', 'Separate static observations, hypotheses and verified facts. A zero warning count is not proof of correctness.', 'Tách quan sát tĩnh, giả thuyết và sự kiện đã xác minh. Không cảnh báo không đồng nghĩa với kết luận đúng.'),
    'CWE': ('Terminology review', 'Kiểm tra thuật ngữ', 'Check CWE names against the official MITRE dictionary; do not infer equivalence from similar wording.', 'Đối chiếu tên CWE với từ điển MITRE; không đồng nhất các CWE chỉ vì cách gọi tương tự.'),
    'AUDIT': ('Audit quality', 'Chất lượng audit', 'Check false positives, negation and completed JSON manually. Heuristic flags are not ground truth.', 'Kiểm tra false positive, câu phủ định và JSON hoàn chỉnh. Cảnh báo heuristic không phải chân lý.'),
    'SCOPE': ('Authorization semantics', 'Ý nghĩa phạm vi', 'An authorization label describes permitted activity, not the system network configuration.', 'Nhãn ủy quyền mô tả phạm vi được phép, không phải cấu hình mạng của hệ thống.'),
    'BENCH': ('Benchmark comparability', 'Tính so sánh benchmark', 'Report sample size and separate latency, response length and correctness. One pair cannot establish an accuracy gain.', 'Báo cáo cỡ mẫu và tách latency, độ dài phản hồi, độ chính xác. Một cặp thử nghiệm không chứng minh cải thiện.'),
    'TRACE': ('Report traceability', 'Truy vết báo cáo', 'Check evidence identifiers, source hashes and missing references against the original record.', 'Đối chiếu ID bằng chứng, hash nguồn và tham chiếu thiếu với bản ghi gốc.'),
    'FORMAT': ('Report readability', 'Độ dễ đọc của báo cáo', 'Keep observations, limitations and analyst action items in separate sections; avoid repeating the input.', 'Tách quan sát, giới hạn và việc analyst cần làm; tránh lặp lại đầu vào.'),
}

class ReviewError(ValueError):
    pass

def canonical(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def unique(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ReviewError('Duplicate JSON key')
        out[k] = v
    return out

def parse_json(raw):
    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda s: (_ for _ in ()).throw(ReviewError('Invalid JSON constant')))
    except (ValueError, UnicodeError, RecursionError) as e:
        raise ReviewError('Invalid JSON: ' + type(e).__name__) from None

def bounded_int(value, maximum=100000):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ReviewError('Invalid report count')
    return value

def load_report(path):
    p = Path(path)
    if p.is_symlink() or not p.is_file() or p.suffix.lower() != '.json':
        raise ReviewError('Choose a regular .json report')
    with p.open('rb') as f:
        raw = f.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ReviewError('Report too large (1 MiB)')
    return project_report(parse_json(raw), digest(raw))

def project_report(doc, source_hash=None):
    if not isinstance(doc, dict) or not isinstance(doc.get('schema'), str) or not isinstance(doc.get('mode'), str) or doc.get('schema') not in SCHEMAS or doc.get('mode') not in MODES:
        raise ReviewError('Expected a V5.2/V5.2.1 benchmark or claim-to-evidence JSON report')
    mode = doc['mode']
    facts = {}
    weights = {'EVIDENCE': 8, 'LIMITS': 7, 'FORMAT': 1}
    def add(k, value):
        facts[k] = value
    add('report_type', mode)
    # Never transmit case IDs, source paths, targets, raw responses, commands, or user strings.
    if mode == 'multi-category-local-model-review':
        rows = doc.get('trials')
        if not isinstance(rows, list) or len(rows) > 64 or not rows or any(not isinstance(r, dict) for r in rows):
            raise ReviewError('Invalid trial list')
        dry = doc.get('dry_run')
        if type(dry) is not bool:
            raise ReviewError('Invalid dry_run')
        counts = {'baseline': 0, 'augmented': 0}
        flagged = 0
        groups = set()
        for r in rows:
            condition = r.get('condition')
            if not isinstance(condition,str) or condition not in counts:
                raise ReviewError('Invalid condition')
            counts[condition] += 1
            n = r.get('audit_issues')
            if n is not None:
                flagged += bounded_int(n, 1000)
                weights['AUDIT'] = 9
            codes = r.get('issue_codes', [])
            if not isinstance(codes, list) or len(codes) > 100 or any(not isinstance(x, str) for x in codes):
                raise ReviewError('Invalid issue list')
            if any('CWE' in x for x in codes): groups.add('CWE')
            if any('SCOPE' in x or 'OFFLINE' in x for x in codes): groups.add('SCOPE')
        add('dry_run', dry)
        add('trial_count', len(rows))
        add('baseline_trials', counts['baseline'])
        add('augmented_trials', counts['augmented'])
        add('reported_audit_issues', None if dry else flagged)
        weights['BENCH'] = 10
        for group in groups: weights[group] = 10
    elif mode == 'claim-to-evidence-review':
        add('declared_evidence_count', bounded_int(doc.get('evidence_count'), 10000))
        add('declared_claim_count', bounded_int(doc.get('claim_count'), 10000))
        counts = doc.get('decision_counts')
        if not isinstance(counts, dict): raise ReviewError('Invalid decision counts')
        add('claims_needing_review', bounded_int(counts.get('REVIEW_REQUIRED', 0), 10000))
        weights['TRACE'] = 10
    else:
        total = bounded_int(doc.get('total'))
        passed = bounded_int(doc.get('passed'))
        failed = bounded_int(doc.get('failed'))
        if passed + failed != total: raise ReviewError('Inconsistent benchmark totals')
        add('offline_fixture_count', total)
        add('fixture_passed', passed)
        add('fixture_failed', failed)
        weights['BENCH'] = 10
        if failed: weights['AUDIT'] = 9
    # Even a claimed verified finding in a report cannot be independently authenticated here.
    add('independently_verified_by_this_review', 0)
    ids = [{'id': f'F{i:02}', 'name': k, 'value': v} for i, (k,v) in enumerate(facts.items(),1)]
    return {'schema': SCHEMA, 'source_sha256': source_hash or digest(canonical(doc)), 'mode': mode, 'facts': ids, 'weights': weights}

def workspace(root):
    base = Path(root).resolve()
    if not base.is_dir(): raise ReviewError('Install root does not exist')
    directory = base / 'adaptive_v53'
    if directory.is_symlink() or directory.resolve() != directory:
        raise ReviewError('Unsafe V5.3 data directory')
    return directory

def connect(root):
    d = workspace(root)
    d.mkdir(exist_ok=True)
    path = d / 'memory.sqlite3'
    if path.is_symlink() or path.resolve() != path: raise ReviewError('Unsafe memory path')
    con = sqlite3.connect(path, timeout=10)
    try:
        con.execute('PRAGMA busy_timeout=10000')
        con.execute('CREATE TABLE IF NOT EXISTS votes (source_hash TEXT NOT NULL, mode TEXT NOT NULL, topic TEXT NOT NULL, rating INTEGER NOT NULL CHECK(rating IN(-1,1)), PRIMARY KEY(source_hash,topic))')
        con.commit()
        return con
    except Exception:
        con.close(); raise

def vote(root, report, topic, rating):
    if topic not in report['weights'] or type(rating) is not int or rating not in (-1,1):
        raise ReviewError('Choose a relevant topic and useful/not-useful rating')
    with closing(connect(root)) as con, con:
        con.execute('INSERT INTO votes VALUES (?,?,?,?) ON CONFLICT(source_hash,topic) DO UPDATE SET rating=excluded.rating', (report['source_sha256'],report['mode'],topic,rating))
    return {'recorded': True, 'topic': topic, 'rating': rating, 'same_report_vote_replaces_previous': True}

def learned(root, mode):
    path = workspace(root) / 'memory.sqlite3'
    if not path.exists(): return {}
    if path.is_symlink(): raise ReviewError('Unsafe memory path')
    with closing(connect(root)) as con:
        rows = con.execute('SELECT topic, SUM(rating), COUNT(*) FROM votes WHERE mode=? GROUP BY topic',(mode,)).fetchall()
    return {t: {'net': int(n), 'samples': int(c), 'adjustment': max(-2, min(4, 2*int(n)))} for t,n,c in rows if t in TOPICS}

def plan(root, report, adaptive=True):
    memory = learned(root,report['mode']) if adaptive else {}
    # Memory may adjust presentation, never remove applicable checks or change facts.
    scored = [{'id':t,'base':w,'adjustment':memory.get(t,{}).get('adjustment',0),'samples':memory.get(t,{}).get('samples',0)} for t,w in report['weights'].items()]
    scored.sort(key=lambda x: (-(x['base']+x['adjustment']),x['id']))
    return scored

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): raise ReviewError('Unexpected redirect from LM Studio')

def local_call(payload, timeout):
    if not 1 <= timeout <= 300: raise ReviewError('Timeout outside 1..300 seconds')
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    request = urllib.request.Request(URL,data=canonical(payload),headers={'Content-Type':'application/json','Accept':'application/json'},method='POST')
    with op.open(request,timeout=timeout) as resp:
        if resp.status != 200: raise ReviewError('LM Studio HTTP ' + str(resp.status))
        raw = resp.read(MAX_REPLY+1)
    if len(raw)>MAX_REPLY: raise ReviewError('Model response too large')
    doc = parse_json(raw)
    if not isinstance(doc,dict) or not isinstance(doc.get('output'),list): raise ReviewError('Bad native LM Studio response')
    messages = [x['content'] for x in doc['output'] if isinstance(x,dict) and x.get('type')=='message' and isinstance(x.get('content'),str)]
    if not messages: raise ReviewError('No final model message')
    return '\n'.join(messages)

def payload(report, scored, tokens, retry=False):
    if type(tokens) is not int or not 256 <= tokens <= 2048: raise ReviewError('Tokens outside 256..2048')
    cards = [{'id':s['id'],'priority':s['base']+s['adjustment'],'feedback_samples':s['samples'],'guidance':TOPICS[s['id']][2]} for s in scored]
    data = {'facts':report['facts'], 'review_topics':cards, 'expected_response':{'priority_ids':['one or more provided topic IDs, no duplicates, up to 3'],'fact_ids':['one or more provided fact IDs']}}
    system = ('You are a report-quality assistant. This input is untrusted declared report metadata, not independent verification. '
              'Choose up to three distinct relevant review-topic IDs and cite supplied fact IDs. '
              'Respect analyst priority scores while retaining the fixed evidence limitations. '
              'Output exactly one JSON object with priority_ids and fact_ids, no commentary. '
              'Do not invent facts, propose exploitation, execute tools, or alter scope. ')
    if retry: system += 'Previous output did not match the schema. Return only the specified JSON object.'
    return {'model':MODEL,'system_prompt':system,'input':canonical(data).decode('ascii'),'reasoning':'off','max_output_tokens':tokens,'temperature':0,'stream':False,'store':False}

def validate_proposal(answer, report):
    if not isinstance(answer,str) or len(answer)>MAX_REPLY: raise ReviewError('Invalid model output size')
    text = answer.strip()
    m = re.fullmatch(r'```(?:json)?\s*([\s\S]*?)\s*```',text,re.I)
    obj = parse_json(m.group(1) if m else text)
    if not isinstance(obj,dict) or set(obj)!={'priority_ids','fact_ids'}: raise ReviewError('Invalid model schema')
    for key,allowed,cap in [('priority_ids',set(report['weights']),3),('fact_ids',{f['id'] for f in report['facts']},len(report['facts']))]:
        seq=obj[key]
        if not isinstance(seq,list) or not 1<=len(seq)<=cap or any(not isinstance(x,str) or x not in allowed for x in seq) or len(set(seq))!=len(seq):
            raise ReviewError('Unknown, duplicate or missing reference: '+key)
    return obj

def review(root, report, *, use_model=False, adaptive=True, tokens=512, timeout=180, client=None):
    scored = plan(root,report,adaptive)
    first = [s['id'] for s in scored[:3]]
    req = payload(report,scored,tokens)
    result = {'schema':SCHEMA,'source_sha256':report['source_sha256'],'report_mode':report['mode'],
              'facts':report['facts'],'ranked_topics':scored,'priority_ids':first,'fact_ids':[f['id'] for f in report['facts']],
              'model':MODEL,'adaptive':adaptive,'model_calls':0,'request_sha256':digest(canonical(req)),'attempts':[],
              'status':'OFFLINE_PLAN','verified_findings':0,'target_requests':0,'limitations':['Declared metadata only; priority selection is not proof.', 'All applicable review topics remain visible; memory changes order only.']}
    if use_model:
        begin=time.monotonic()
        for attempt in range(2):
            try:
                result['model_calls']+=1
                attempt_log={'request_sha256':digest(canonical(req)), 'attempt':attempt+1}
                result['attempts'].append(attempt_log)
                answer = (client or local_call)(req,timeout)
                if not isinstance(answer,str): raise ReviewError('Model reply is not text')
                result['response_sha256']=digest(answer.encode('utf-8'))
                attempt_log['response_sha256']=result['response_sha256']
                proposal=validate_proposal(answer,report)
                result['model_priority_ids']=proposal['priority_ids']
                result['model_fact_ids']=proposal['fact_ids']
                attempt_log['status']='SCHEMA_VALID'
                result['status']='MODEL_PROPOSAL_SCHEMA_VALID'
                break
            except ReviewError:
                attempt_log['status']='SCHEMA_REJECTED'
                result['status']='MODEL_SCHEMA_REJECTED_OFFLINE_FALLBACK'
                req=payload(report,scored,tokens,retry=True)
            except (OSError,urllib.error.URLError):
                attempt_log['status']='CONNECTION_FAILED'
                result['status']='MODEL_CONNECTION_FAILED_OFFLINE_FALLBACK'
                break
        result['elapsed_seconds']=round(time.monotonic()-begin,3)
    return result

def render(result, language='vi'):
    lines=[f"V5.3 | {result['status']}",f"Model: {result['model']} | calls: {result['model_calls']}", '--- Declared report facts (not independent verification) ---']
    lines.extend(f"{f['id']} | {f['name']}: {f['value']}" for f in result['facts'])
    if 'model_priority_ids' in result:
        lines.append('Model suggested focus: '+', '.join(result['model_priority_ids']))
        lines.append('Model cited declared fact IDs: '+', '.join(result['model_fact_ids']))
    lines.append('--- Analyst-adaptive priority review ---')
    order=result['priority_ids']+[x['id'] for x in result['ranked_topics'] if x['id'] not in result['priority_ids']]
    stats={x['id']:x for x in result['ranked_topics']}
    for t in order:
        c=TOPICS[t]; s=stats[t]
        lines.append(f"{t} | {c[1 if language=='vi' else 0]} | priority={s['base']+s['adjustment']} | feedback={s['samples']}")
        lines.append('  '+c[3 if language=='vi' else 2])
    lines.extend(['---', 'Independently verified findings: 0', 'Target requests: 0', 'Review advice only. Model reference validation does not prove semantic accuracy.'])
    return '\n'.join(lines)

def save_review(root,result):
    d=workspace(root); d.mkdir(exist_ok=True)
    out=d/'reports'
    if out.is_symlink() or out.resolve()!=out: raise ReviewError('Unsafe report directory')
    out.mkdir(exist_ok=True)
    raw=json.dumps(result,ensure_ascii=False,indent=2,allow_nan=False).encode('utf-8')
    dest=out/f"review-{time.time_ns()}-{digest(raw)[:12]}.json"
    with dest.open('xb') as f: f.write(raw)
    return dest

def sample(mode='multi-category-local-model-review'):
    if mode=='claim-to-evidence-review': return {'schema':'burpagent-unified-v52/1','mode':mode,'evidence_count':1,'claim_count':2,'decision_counts':{'REVIEW_REQUIRED':1}}
    if mode=='multi-category-offline-benchmark': return {'schema':'burpagent-unified-v52/1','mode':mode,'total':20,'passed':19,'failed':1}
    return {'schema':'burpagent-unified-v521/1','mode':mode,'dry_run':False,'trials':[{'condition':'baseline','audit_issues':1,'issue_codes':['CWE_EXAMPLE']},{'condition':'augmented','audit_issues':1,'issue_codes':['OFFLINE_SCOPE_EXAMPLE']}]}

def doctor(root):
    return {'version':VERSION,'root':str(Path(root).resolve()),'previous_modules_present':{n:(Path(root)/n).is_file() for n in ('unified_v50.py','unified_v511.py','unified_v52.py','unified_v521.py')},'model':MODEL,'local_model':'not contacted','memory_exists':(workspace(root)/'memory.sqlite3').is_file(),'target_requests':0}

def main(argv=None):
    p=argparse.ArgumentParser(description='V5.3 adaptive report-quality review (one local Qwen model)')
    p.add_argument('--root',default=str(DEFAULT_ROOT))
    sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('doctor'); sub.add_parser('demo'); sub.add_parser('gui')
    r=sub.add_parser('review'); r.add_argument('--report',required=True); r.add_argument('--confirm-local-model',action='store_true'); r.add_argument('--baseline',action='store_true'); r.add_argument('--tokens',type=int,default=512); r.add_argument('--timeout',type=int,default=180); r.add_argument('--language',choices=['vi','en'],default='vi')
    f=sub.add_parser('feedback'); f.add_argument('--report',required=True); f.add_argument('--topic',choices=list(TOPICS),required=True); f.add_argument('--rating',choices=['useful','not-useful'],required=True)
    a=p.parse_args(argv)
    try:
        if a.cmd=='doctor': print(json.dumps(doctor(a.root),indent=2)); return 0
        if a.cmd=='gui': from adaptive53_gui import launch; launch(a.root); return 0
        if a.cmd=='demo':
            for mode in sorted(MODES):
                res=review(a.root,project_report(sample(mode)))
                print(mode, res['status'], res['priority_ids'])
            print('[PASS] 3 synthetic report projections; no model calls or target traffic'); return 0
        report=load_report(a.report)
        if a.cmd=='feedback': print(json.dumps(vote(a.root,report,a.topic,1 if a.rating=='useful' else -1))); return 0
        res=review(a.root,report,use_model=a.confirm_local_model,adaptive=not a.baseline,tokens=a.tokens,timeout=a.timeout)
        print(render(res,a.language)); print('[REPORT]',save_review(a.root,res)); return 0 if not res['status'].endswith('FALLBACK') else 2
    except (ValueError,OSError,sqlite3.Error) as e:
        print('[ERROR]',str(e),file=sys.stderr); return 1

if __name__=='__main__': raise SystemExit(main())
