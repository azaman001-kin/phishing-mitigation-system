"""Train and evaluate a frozen text/URL/DOM model without deploying it."""
import argparse
import hashlib
import json
import multiprocessing
import platform
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import HashingVectorizer, TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics.pairwise import linear_kernel
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold
from threadpoolctl import threadpool_limits

from evaluate_benchmark import predict_exported
from improve_model import export_model, quality
from page_features import extract_page, features, NAMES, valid_context, normalize_url
from prepare_data import clean, Groups, url_info, write_rows
from preprocess import preprocess
from run_recall_experiment import read, select_threshold, targets_met, old_examples

DATA = Path(__file__).resolve().parents[1] / 'data'
PREVIOUS = DATA / 'runs/recall-20261012'
OUT = DATA / 'runs/context-20261013'
CONFIGS = [{'C': c, 'context_scale': s} for s in (.25, 1.) for c in (.1, 1., 3.)]
TARGETS = {'phishing_precision': .90, 'phishing_recall': .80, 'false_positive_rate': .05}


def sha(path):
    digest=hashlib.sha256()
    with path.open('rb') as stream:
        while chunk:=stream.read(1024*1024): digest.update(chunk)
    return digest.hexdigest()


def save(name, value):
    (OUT / name).write_text(json.dumps(value, indent=2) + '\n')


def verify_shard(name):
    path = DATA / 'raw/phreshphish' / name
    metadata = json.loads((path.parent / 'pinned-files.json').read_text())
    item = next(r for r in metadata if r['path'] == 'data/' + name)
    if not path.exists() and path.with_suffix('.parquet.part').exists():
        partial = path.with_suffix('.parquet.part')
        assert partial.stat().st_size == item['size'] and sha(partial) == item['lfs']['oid']
        partial.rename(path)
    assert path.stat().st_size == item['size'] and sha(path) == item['lfs']['oid'], name
    return path


def parse_source(r):
    if r['lang'] != 'en': return '', None
    return extract_page(r['url'],r['html'],r.get('text_needed',True))


def extract_shard(name, cached=None):
    path = verify_shard(name); count = 0; english = 0
    print('Starting extraction',name,flush=True)
    with multiprocessing.get_context('fork').Pool(2) as workers:
        for batch in pq.ParquetFile(path).iter_batches(batch_size=24, columns=['url','label','lang','html','date']):
            raw = batch.to_pylist()
            for r in raw: r['text_needed'] = cached is None
            parsed = workers.map(parse_source,raw,chunksize=1)
            for r,(text,context) in zip(raw,parsed):
                count += 1
                if count % 500 == 0: print('Extracted',name,count,flush=True)
                if r['lang'] != 'en': continue
                english += 1
                if cached is not None:
                    old=cached[(name,count)]
                    assert old['url']==r['url'] and old['date']==str(r['date']) and old['language']==r['lang']
                    text=old['text']
                yield {'url': normalize_url(r['url']), 'label': {'phish':'phishing','benign':'legitimate'}.get(r['label']),
                       'text': text, 'language': r['lang'], 'page_context': context,
                       'source': 'PhreshPhish', 'source_shard': name, 'date': str(r['date'])}
    save(name + '.extraction.json',{'raw_records':count,'english_records':english,'non_english_excluded':count-english})


def template_tokens(text):
    return preprocess(text)[:4000]


def template_matrix(rows):
    vectorizer = HashingVectorizer(tokenizer=template_tokens, token_pattern=None, lowercase=False,
        ngram_range=(3,5), n_features=2**20, alternate_sign=False)
    return vectorizer.transform([r['text'] for r in rows])


def exclude(rows, reference):
    domains = set(); copies = set(); texts = set()
    for r in reference:
        try: domains.add(url_info(r['url'])[1])
        except (ValueError, UnicodeError): continue
        tokens = ' '.join(preprocess(r['text'][:150000])); copies.add(tokens)
        if tokens: texts.add(tokens)
    cleaned, audit = clean(rows); drops = Counter(r['exclusion_reason'] for r in audit)
    candidates = []
    for r in cleaned:
        if r['domain'] in domains: drops['previous_domain'] += 1
        elif ' '.join(preprocess(r['text'])) in copies: drops['previous_token_copy'] += 1
        elif not valid_context(r['page_context']): drops['missing_context'] += 1
        else: candidates.append(r)
    print('Novel before templates:', len(candidates), flush=True)
    if not candidates: raise RuntimeError('No novel pages')
    # Cache the CSR transpose to avoid repeated matrix conversions per batch.
    ref_t = template_matrix([{'text': t} for t in sorted(texts)]).T.tocsr()
    x = template_matrix(candidates); usable = x.getnnz(axis=1) >= 10; kept = []
    for start in range(0,len(candidates),32):
        scores = (x[start:start+32] @ ref_t).tocoo()
        similar = {start+int(i) for i,s in zip(scores.row,scores.data) if usable[start+int(i)] and s >= .90}
        kept += [candidates[i] for i in range(start,min(start+32,len(candidates))) if i not in similar]
        drops['previous_near_template'] += len(similar)
        if start % 256 == 0: print('Template exclusion',start,'/',len(candidates),flush=True)
    return kept, dict(drops)


def group(rows):
    groups = Groups(len(rows)); seen = {}
    for i,r in enumerate(rows):
        for key in [('domain',r['domain']),('copy',r['token_sha256']),('group',r['group_id']),('retained',r['retained_group'])]:
            if key in seen: groups.union(i,seen[key])
            else: seen[key] = i
    x = template_matrix(rows); usable = x.getnnz(axis=1) >= 10; links = 0
    xt = x.T.tocsr()
    for start in range(0,len(rows),32):
        scores = (x[start:start+32] @ xt).tocoo()
        for offset,j,s in zip(scores.row,scores.col,scores.data):
            i = start+int(offset)
            if i < j and usable[i] and usable[j] and s >= .90:
                groups.union(i,int(j)); links += 1
        if start % 512 == 0: print('Template grouping',start,'/',len(rows),flush=True)
    for i,r in enumerate(rows): r['group_id'] = 'context-group-' + str(groups.find(i))
    return links


def protected():
    return old_examples() + read(PREVIOUS / 'source_training.jsonl') + read(PREVIOUS / 'validation.jsonl') + read(PREVIOUS / 'benchmark_rows.jsonl')


def prepare_normalized():
    """Repair archive URL normalization in a new run; preserve the earlier fit."""
    parent=DATA/'runs/context-20261013'
    if OUT==parent or (OUT/'protocol.json').exists(): raise RuntimeError('Choose an unused run directory')
    OUT.mkdir(parents=True,exist_ok=True)
    protocol=json.loads((parent/'protocol.json').read_text())
    protocol.update(created_at=datetime.now(timezone.utc).isoformat(),
        url_normalization='Strip ASCII whitespace; add https:// to archived URLs without a scheme before structure extraction and numeric features. Browser HTTP(S) URLs stay unchanged.',
        preparation='Reuse the earlier domain/copy/template split; URLs retain canonical identity. Correct structure on scheme-less archive rows from pinned HTML. No model selection or benchmark results guide this repair.',
        parent_data_sha256=sha(parent/'data_report.json'))
    save('protocol.json',protocol)
    corrections={}
    for name in ('train-000.parquet','train-001.parquet','train-002.parquet','train-003.parquet'):
        path=verify_shard(name)
        for batch in pq.ParquetFile(path).iter_batches(batch_size=32,columns=['url','html','date','lang']):
            for r in batch.to_pylist():
                if r['lang']=='en' and normalize_url(r['url'])!=r['url']:
                    _,context=extract_page(normalize_url(r['url']),r['html'],False)
                    corrections[(r['url'],str(r['date']))]=context
        print('Checked normalization',name,flush=True)
    changed=Counter()
    for name in ('source_training','train','validation'):
        rows=read(parent/f'{name}.jsonl')
        for r in rows:
            if normalize_url(r['url'])!=r['url']:
                key=(r['url'],r['date'])
                assert key in corrections,key
                r['page_context']=corrections[key]; r['url']=normalize_url(r['url']); changed[name]+=1
            if name!='source_training': assert valid_context(r['page_context'])
        write_rows(OUT/f'{name}.jsonl',rows)
    report=json.loads((parent/'data_report.json').read_text())
    report['normalization_corrected_rows']=dict(changed); report['split_reused_without_label_or_text_changes']=True
    for n in ('train','validation'):
        rows=read(OUT/f'{n}.jsonl'); previous=read(parent/f'{n}.jsonl')
        assert [(r['canonical_url'],r['token_sha256'],r['group_id'],r['label']) for r in rows]==[(r['canonical_url'],r['token_sha256'],r['group_id'],r['label']) for r in previous]
    save('data_report.json',report)
    save('downloads.json',json.loads((parent/'downloads.json').read_text()))
    print('NORMALIZATION REPAIR',json.dumps(dict(changed)),flush=True)


def prepare():
    if (OUT / 'data_report.json').exists() or (OUT / 'model.json').exists(): raise RuntimeError('Completed preparation cannot be replaced')
    OUT.mkdir(parents=True,exist_ok=True)
    protocol = {'targets':TARGETS,'configurations':CONFIGS,'test_shard':'test-002.parquet',
        'new_training_shard':'train-003.parquet','selection':'Max grouped OOF recall under precision >=90% and FPR <=5%; tie AP and lower C. Validation freezes warning threshold on .05..95 step .025 grid.',
        'promotion':'All three point-estimate targets must hold on new validation and one untouched independent benchmark; runtime parity and API/browser checks required.',
        'features':list(NAMES),'context_version':1,'minimum_known_text_features':2,'clear_threshold':.15,
        'ablation':'Text-only C=3, same word vocabulary and train/validation pages; separately frozen validation threshold; no test tuning.',
        'template_protocol':'Label-blind 2^20-bin hashing word 3-5 grams, nonnegative L2, first 4000 preprocessed tokens, >=10 nonzeros, cosine >=.90. Domain/copy groups and previous training group links preserved. Heuristic, not proof of campaign independence.',
        'text_extraction':'Existing text cache retained. New pages use lxml static approximation, skipping script/style/head/noscript/template/hidden text, cap 150000. Does not execute JS/CSS; malformed HTML recovery may differ from browser.',
        'prior_evaluations_protected':['cleaned validation/test','improved benchmark test-000','recall validation and benchmark test-001'],
        'created_at':datetime.now(timezone.utc).isoformat()}
    if (OUT / 'protocol.json').exists():
        existing = json.loads((OUT / 'protocol.json').read_text()); protocol['created_at'] = existing['created_at']; assert existing == protocol
    else: save('protocol.json',protocol)
    cache = OUT / 'source_training.jsonl'
    if not cache.exists():
        cached = {}; offsets=Counter()
        for r in read(PREVIOUS/'source_training.jsonl'):
            offsets[r['source_shard']]+=1; cached[(r['source_shard'],offsets[r['source_shard']])]=r
        rows = [r for name in ('train-000.parquet','train-001.parquet','train-002.parquet') for r in extract_shard(name,cached)]
        rows += list(extract_shard('train-003.parquet'))
        write_rows(cache, rows)
    else: rows = read(cache)
    old_context = {(url_info(r['url'])[0],hashlib.sha256(' '.join(preprocess(r['text'])).encode()).hexdigest()):r['page_context']
                   for r in rows if r['source_shard'] != 'train-003.parquet'}
    base = []
    for r in read(PREVIOUS/'train.jsonl'):
        context = old_context.get((r['canonical_url'],r['token_sha256']))
        if r['source'] == 'PhreshPhish' and valid_context(context):
            base.append(dict(r,page_context=context,origin='previous_training',retained_group='old:'+r['group_id']))
    new = [r for r in rows if r['source_shard'] == 'train-003.parquet']
    added,drops = exclude(new,protected())
    for r in added: r.update(origin='new',retained_group='new:'+r['group_id'])
    merged,audit = clean(base+added); links = group(merged)
    anchors = {r['group_id'] for r in merged if r['origin']=='previous_training'}
    novel = [r for r in merged if r['group_id'] not in anchors]
    y = np.array([r['label']=='phishing' for r in novel]); groups = [r['group_id'] for r in novel]
    best = None
    for seed in range(42,142):
        fit,held = next(GroupShuffleSplit(n_splits=1,test_size=.20,random_state=seed).split(novel,y,groups))
        if len(set(y[fit]))<2 or len(set(y[held]))<2: continue
        loss = abs(len(held)/len(novel)-.20)+abs(y[held].mean()-y.mean())
        if best is None or loss<best[0]: best=(loss,seed,fit,held)
    if best is None: raise RuntimeError('Not enough novel groups')
    train = [r for r in merged if r['group_id'] in anchors]+[novel[int(i)] for i in best[2]]
    validation = [novel[int(i)] for i in best[3]]
    for key in ('domain','group_id','canonical_url','token_sha256'):
        assert not ({r[key] for r in train}&{r[key] for r in validation}),key
    write_rows(OUT/'train.jsonl',train); write_rows(OUT/'validation.jsonl',validation)
    save('data_report.json',{'base_with_html':len(base),'new_pages':len(added),'exclusions':drops,
        'merged_exclusions':dict(Counter(r['exclusion_reason'] for r in audit)),'template_links':links,'split_seed':best[1],
        'splits':{name:{'records':len(rs),'labels':dict(Counter(r['label'] for r in rs)),'domains':len({r['domain'] for r in rs})} for name,rs in [('train',train),('validation',validation)]},
        'input_hashes':{n:sha(DATA/'raw/phreshphish'/n) for n in ['train-000.parquet','train-001.parquet','train-002.parquet','train-003.parquet']},
        'context_unavailable_training_dropped':len(read(PREVIOUS/'train.jsonl'))-len(base),'cross_split_overlap':0})
    print('PREPARATION',json.dumps(json.loads((OUT/'data_report.json').read_text())),flush=True)


def vec():
    return TfidfVectorizer(tokenizer=preprocess,token_pattern=None,lowercase=False,ngram_range=(1,2),min_df=3,max_df=.98,max_features=60000,sublinear_tf=True)


def matrix(v,rows,scale,fit=False):
    text = v.fit_transform([r['text'] for r in rows]) if fit else v.transform([r['text'] for r in rows])
    numeric = csr_matrix(np.array([features(r['url'],r['page_context']) for r in rows])*scale)
    return hstack([text,numeric],format='csr'), text.getnnz(axis=1)>=2


def fit_clf(x,y,c):
    clf = LogisticRegression(C=c,class_weight='balanced',solver='liblinear',max_iter=1000,random_state=42).fit(x,y)
    assert np.max(clf.n_iter_)<1000,'Optimizer did not converge'
    return clf


def train():
    if (OUT/'model.json').exists(): raise RuntimeError('Frozen model cannot be replaced')
    protocol=json.loads((OUT/'protocol.json').read_text()); assert protocol['configurations']==CONFIGS and protocol['targets']==TARGETS
    assert protocol['features']==list(NAMES) and protocol['context_version']==1
    rows=read(OUT/'train.jsonl'); validation=read(OUT/'validation.jsonl')
    y=np.array([r['label']=='phishing' for r in rows],dtype=int); groups=[r['group_id'] for r in rows]
    splits=list(StratifiedGroupKFold(n_splits=3,shuffle=True,random_state=42).split(rows,y,groups)); results=[]
    with threadpool_limits(limits=1):
        # Fit each fold vocabulary once, reused across declared hyperparameters.
        folds=[]
        for fit,held in splits:
            v=vec(); x,e=matrix(v,[rows[i] for i in fit],1,True); xh,eh=matrix(v,[rows[i] for i in held],1)
            folds.append((fit,held,x,xh,e,eh,len(v.vocabulary_)))
        for config in CONFIGS:
            p=np.zeros(len(rows)); eligible=np.zeros(len(rows),dtype=bool); training=[]; heldscores=[]
            for fit,held,raw,rawh,e,eh,ntext in folds:
                x=hstack([raw[:,:ntext],raw[:,ntext:]*config['context_scale']],format='csr')
                xh=hstack([rawh[:,:ntext],rawh[:,ntext:]*config['context_scale']],format='csr')
                clf=fit_clf(x,y[fit],config['C']); p[held]=clf.predict_proba(xh)[:,1]; eligible[held]=eh
                training.append(quality(y[fit],clf.predict_proba(x)[:,1],e)); heldscores.append(quality(y[held],p[held],eh))
            point,_,feasible=select_threshold(y,p,eligible)
            result={'config':config,'oof_operating_point':point,'precision_fpr_feasible':feasible,'training_cv_f1_gap':float(np.mean([r['phishing_f1'] for r in training])-np.mean([r['phishing_f1'] for r in heldscores])), 'fold_training':training,'fold_held_out':heldscores}
            results.append(result); print('CV',json.dumps({k:v for k,v in result.items() if not k.startswith('fold')}),flush=True)
        feasible=[r for r in results if r['precision_fpr_feasible']]
        winner=max(feasible or results,key=lambda r:(r['oof_operating_point']['phishing_recall'] if feasible else r['oof_operating_point']['phishing_f1'],r['oof_operating_point']['average_precision'],-r['config']['C']))
        config=winner['config']; v=vec(); x,e=matrix(v,rows,config['context_scale'],True); clf=fit_clf(x,y,config['C'])
        xv,ev=matrix(v,validation,config['context_scale']); yv=np.array([r['label']=='phishing' for r in validation],dtype=int); pv=clf.predict_proba(xv)[:,1]
        point,grid,_=select_threshold(yv,pv,ev)
        # Fixed text-only ablation on the identical training/validation pages.
        ntext=len(v.vocabulary_)
        text_clf=fit_clf(x[:,:ntext],y,3.)
        text_p=text_clf.predict_proba(xv[:,:ntext])[:,1]
        text_point,_,_=select_threshold(yv,text_p,ev)
        save('ablation_model.json',export_model(v,text_clf,{'algorithm':'tfidf_logistic','C':3.},text_point['threshold']))
        model=export_model(v,clf,{'algorithm':'tfidf_logistic','C':config['C']},point['threshold'])
        model.update(algorithm='tfidf_context_logistic',format_version=3,context_version=1,context_features=list(NAMES),context_weights=(clf.coef_[0][len(v.vocabulary_):]*config['context_scale']).tolist(),training_configuration=config,training_documents=len(rows),requires_context=True)
        save('model.json',model)
        write_rows(OUT/'validation_predictions.jsonl',[dict(url=r['url'],actual_label=r['label'],model_score=float(p),eligible=bool(e)) for r,p,e in zip(validation,pv,ev)])
        save('selection.json',{'configurations':results,'selected_configuration':config,'validation_selected':point,'validation_threshold_grid':grid,'validation_targets_met':targets_met(point),'training_fit':quality(y,clf.predict_proba(x)[:,1],e,point['threshold']),'text_only_ablation':{'C':3.,'validation_selected':text_point,'model_sha256':sha(OUT/'ablation_model.json')},'input_hashes':{n:sha(OUT/f'{n}.jsonl') for n in ('train','validation')},'protocol_sha256':sha(OUT/'protocol.json'),'model_sha256':sha(OUT/'model.json'),'independent_test_read':False})
        save('environment.json',{'python':platform.python_version(),'numpy':np.__version__,'sklearn':__import__('sklearn').__version__,
            'scipy':__import__('scipy').__version__,'lxml':__import__('lxml').__version__,'pyarrow':__import__('pyarrow').__version__,
            'source_sha256':{n:sha(Path(__file__).parent/n) for n in ('run_context_experiment.py','page_features.py','preprocess.py','prepare_data.py','improve_model.py')}})
        print('VALIDATION',json.dumps(point),'targets_met',targets_met(point),flush=True)


def predict(model,row):
    score,known=predict_exported(model,row['text'])
    logit=np.log(score/(1-score)) if 0<score<1 else (-700 if score==0 else 700)
    logit+=sum(a*b for a,b in zip(features(row['url'],row['page_context']),model['context_weights']))
    p=1/(1+np.exp(-logit)) if logit>=0 else np.exp(logit)/(1+np.exp(logit))
    return float(p),known


def evaluate():
    if (OUT/'benchmark_started.json').exists(): raise RuntimeError('Independent benchmark already consumed; cannot tune and rerun')
    selection=json.loads((OUT/'selection.json').read_text()); model=json.loads((OUT/'model.json').read_text()); assert selection['model_sha256']==sha(OUT/'model.json')
    assert selection['protocol_sha256']==sha(OUT/'protocol.json')
    assert selection['text_only_ablation']['model_sha256']==sha(OUT/'ablation_model.json')
    assert json.loads((OUT/'protocol.json').read_text())['test_shard']=='test-002.parquet'
    verify_shard('test-002.parquet')
    save('benchmark_started.json',{'model_sha256':sha(OUT/'model.json'),'started_at':datetime.now(timezone.utc).isoformat()})
    with threadpool_limits(limits=1): rows,drops=exclude(list(extract_shard('test-002.parquet')),protected()+read(OUT/'source_training.jsonl'))
    y=np.array([r['label']=='phishing' for r in rows],dtype=int); assert len(set(y))==2
    predictions=[predict(model,r) for r in rows]; p=np.array([p for p,k in predictions]); eligible=np.array([k>=2 and valid_context(r['page_context']) for r,(p,k) in zip(rows,predictions)])
    result=quality(y,p,eligible,model['warning_threshold']); statuses=['inconclusive' if not e else 'phishing' if s>=model['warning_threshold'] else 'no_phishing_detected' if s<=model['clear_threshold'] else 'inconclusive' for s,e in zip(p,eligible)]
    comparisons={}
    for name,path in [('active_text',DATA/'improved/model.json'),('previous_candidate',PREVIOUS/'model.json'),('same_data_text_ablation',OUT/'ablation_model.json')]:
        old=json.loads(path.read_text()); oldpred=[predict_exported(old,r['text']) for r in rows]
        comparisons[name]={'model_sha256':sha(path),**quality(y,np.array([p for p,k in oldpred]),np.array([k>=2 for p,k in oldpred]),old['warning_threshold'])}
    write_rows(OUT/'benchmark_rows.jsonl',rows)
    write_rows(OUT/'benchmark_predictions.jsonl',[dict(url=r['url'],actual_label=r['label'],model_score=float(s),known_features=k,status=status) for r,(s,k),status in zip(rows,predictions,statuses)])
    result.update(model_sha256=sha(OUT/'model.json'),shard_sha256=sha(DATA/'raw/phreshphish/test-002.parquet'),domains=len({r['domain'] for r in rows}),counts=dict(Counter(r['label'] for r in rows)),exclusions=drops,targets_met=targets_met(result),validation_targets_met=selection['validation_targets_met'],comparisons=comparisons,statuses=dict(Counter(statuses)),status_by_actual_label={label:dict(Counter(s for r,s in zip(rows,statuses) if r['label']==label)) for label in ('phishing','legitimate')},known_url_lookup_excluded=True,limitations=['English static HTML convenience shard; not representative live deployment.','Domain/template exclusion is heuristic, not guaranteed campaign independence.','Uncalibrated scores and point estimates; precision varies with prevalence.','No phishing URLs visited; no real-time end-to-end combined-feed accuracy claim.'])
    result['source_extraction']=json.loads((OUT/'test-002.parquet.extraction.json').read_text())
    save('benchmark.json',result); print('BENCHMARK',json.dumps(result,indent=2),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('stage',choices=('prepare','prepare-normalized','train','evaluate'))
    parser.add_argument('--run-dir',type=Path,default=OUT); args=parser.parse_args(); OUT=args.run_dir.resolve()
    with threadpool_limits(limits=1): globals()[args.stage.replace('-','_')]()
