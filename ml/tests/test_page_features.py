import json
import math
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'ml/src'))
from page_features import COUNTS, NAMES, extract_page, features, valid_context

class FeaturesTest(unittest.TestCase):
    def test_destinations_and_base(self):
        text,c=extract_page('https://shop.invalid/login', '<form action="/pay"><input type="password" value="SECRET"><input type="hidden"></form><base href="https://sso.invalid/"><form></form><a href="https://shop.invalid/help">Help</a><script>secret</script><p hidden>hidden</p>')
        self.assertEqual(c['forms'],2); self.assertEqual(c['external_forms'],1)
        self.assertEqual(c['passwords'],1); self.assertEqual(c['hidden_inputs'],1)
        self.assertEqual(c['inputs'],2); self.assertEqual(c['external_links'],0)
        self.assertEqual(text,'Help'); self.assertTrue(valid_context(c))
        self.assertNotIn('SECRET',json.dumps(c))

    def test_contract_rejects_invalid_counts(self):
        c=dict(version=1,**dict.fromkeys(COUNTS,0))
        for bad in [-1,10001,True,float('inf'),float('nan'),'1']:
            self.assertFalse(valid_context(dict(c,inputs=bad)))
        self.assertFalse(valid_context(dict(c,external_forms=1)))
        self.assertFalse(valid_context(dict(c,passwords=1)))
        self.assertFalse(valid_context(None)); self.assertFalse(valid_context(dict(c,version=2)))

    def test_php_feature_parity(self):
        c=dict(version=1,**dict.fromkeys(COUNTS,0)); c.update(forms=2,passwords=1,inputs=5,hidden_inputs=2,links=8,external_forms=1,insecure_forms=1,empty_forms=1,external_links=6)
        urls=['https://login-123.xn--example.invalid/a/verify?q=secure%20account', 'http://user:pass@192.0.2.1:8080//auth/', 'https://[2001:db8::1]/signin', 'https://CAFÉ.invalid/登入?é=1','https://example.invalid/0//login#verify','www.example.invalid/auth']
        rows=[{'url':u,'context':ctx} for u in urls for ctx in [c,None]]
        code='require $argv[1]; $rows=json_decode(stream_get_contents(STDIN),true); echo json_encode(array_map(fn($r)=>\\App\\PageFeatures::values($r["url"],$r["context"]),$rows));'
        result=subprocess.run([str(ROOT/'ml/.runtime/php-8.4.26/sapi/cli/php'),'-r',code,str(ROOT/'phishing-mitigation-system/backend/src/PageFeatures.php')],input=json.dumps(rows),text=True,capture_output=True,check=True)
        for row,got in zip(rows,json.loads(result.stdout)):
            want=features(row['url'],row['context'])
            self.assertEqual(len(got),28)
            for a,b in zip(want,got): self.assertTrue(math.isclose(a,b,abs_tol=1e-12),(row,a,b))

    def test_future_model_abstains_without_context(self):
        import tempfile
        model={'algorithm':'tfidf_context_logistic','features':{'verify':[1,1],'account':[1,1]},'intercept':0,'warning_threshold':.6,'clear_threshold':.15,'context_version':1,'context_features':list(NAMES),'context_weights':[0]*28}
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'model.json'; path.write_text(json.dumps(model))
            rows=[{'text':'verify account','url':'https://shop.invalid/','page_context':c} for c in [None,dict(version=1,**dict.fromkeys(COUNTS,0))]]
            result=subprocess.run([str(ROOT/'ml/.runtime/php-8.4.26/sapi/cli/php'),str(ROOT/'ml/tests/php_predict.php'),str(path)],input=json.dumps(rows),text=True,capture_output=True,check=True)
            got=json.loads(result.stdout)
            self.assertTrue(got[0]['prediction']['insufficient_evidence']); self.assertFalse(got[1]['prediction']['insufficient_evidence'])

if __name__=='__main__': unittest.main()
