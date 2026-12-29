import base64, copy, hashlib, json, pathlib, subprocess, sys
u=pathlib.Path(sys.argv[1]).resolve()
pin='bfc9ffef482536815467b2c73e29672f30704878'
assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=u,text=True).strip()==pin
sys.path[:0]=[str(u),str(u/'tools')]
import vrcheck, run_all, answer_seal
out=pathlib.Path(__file__).resolve().parent
(out/'vectors').mkdir(exist_ok=True)
def canon(x): return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def b64(b): return base64.b64encode(b).decode()
def dump(p,x): p.write_text(json.dumps(x,indent=2,sort_keys=True)+'\n')
k=2**53
pairs=[(k-1,k),(k,k+1),(k+1,k),(k+2,k+3),(k+3,k+2),(-k-1,-k),(-k,-k-1),(k,k)]
fields=['state','named','steps','rule_ran']; answers={}; observations={}
for i,(n,m) in enumerate(pairs,1):
 for mode,template in [('exact','g49-number-read-exact.json'),('binary64','g50-number-read-binary64.json')]:
  truth=n>=m if mode=='exact' else float(n)>=float(m)
  for good in (True,False):
   v=json.loads((u/template).read_text()); v.pop('answer_commitment',None)
   rec=json.loads(base64.b64decode(v['record_b64'])); ev=canon({'m':m,'n':n}); rec['evidence'][0]['sha256']=sha(ev); rec['check']['result']='pass' if truth==good else 'fail'; raw=canon(rec)
   name=f'ws-num-{i:02}-{mode}-'+('correct' if good else 'incorrect')
   v.update(name=name,section='draft-wright-verdict-record-05 Section 4.3',description=f'n={n}, m={m}; {mode}; declared result '+rec['check']['result'],record_b64=b64(raw),record_sha256=sha(raw)); v['evidence_items'][0]['b64']=b64(ev)
   expected={'state':'released' if good else 'refused','named':'PASS' if good else 'FAIL at step 3','steps':{'1':'PASS','2':'PASS','3':'PASS' if good else 'FAIL'},'rule_ran':'specification'}
   report=vrcheck.run_vector(v); actual=answer_seal.answer_of(report,fields); problems=run_all.report_problems(v,report)
   assert sha(base64.b64decode(v['record_b64']))==v['record_sha256'] and sha(base64.b64decode(v['evidence_items'][0]['b64']))==rec['evidence'][0]['sha256'] and sha(canon(v['policy']))==v['policy_sha256']
   dump(out/'vectors'/f'{name}.json',v); answers[name]=expected; observations[name]={'actual':actual,'report_problems':problems,'match':actual==expected and not problems}
   print(name,observations[name]['match'])
dump(out/'expected.json',{'base_commit':pin,'fields':fields,'answers':answers}); dump(out/'results.json',{'base_commit':pin,'observations':observations}); assert all(x['match'] for x in observations.values()); print('PASS',len(observations))
