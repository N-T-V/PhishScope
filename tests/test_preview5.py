import unittest,copy,tempfile,json
from pathlib import Path
from unittest.mock import patch
import numpy as np
from mailevidence import v5,v5run as run,v5train as train
from mailevidence.engine import analyze_email

def sample(n='benign'):
    p=Path(__file__).resolve().parents[1]/'samples'/(n+'.eml')
    r=analyze_email(p.read_bytes(),p.name)
    r['classifier']=dict(margin=-2.,model='Linear SVM · '+run.SVM_HASH[:12],prediction='Legitimate pattern')
    return r

class PreviewTest(unittest.TestCase):
    def test_no_edits(self):
        r=sample(); orig=copy.deepcopy(r)
        v5.interpret(r)
        self.assertEqual(r,orig)
    def test_unavailable(self):
        with patch('mailevidence.v5.subprocess.run',side_effect=OSError()):
            self.assertEqual(v5.check(sample())['status'],'Inconclusive')
    def test_priority(self):
        self.assertEqual(v5.interpret(sample('suspicious'))['status'],'Priority review')
    def test_weak_signal_preserves_review(self):
        r=sample();r['classifier']['margin']=-.1
        a=dict(label='Lower',text='Legitimate',flag=False,uncertain=False)
        self.assertEqual(v5.interpret(r,a)['status'],'Manual review')
    def test_signal(self):
        a=dict(label='Alert',text='Fraud',flag=True,uncertain=False)
        self.assertEqual(v5.interpret(sample(),a)['status'],'Additional review suggested')
    def test_scan_gaps(self):
        r=sample();r['coverage']['scan_gaps']=['scanner']
        self.assertTrue(v5.interpret(r)['gaps'])
    def test_bad_encoder(self):
        with self.assertRaises(ValueError):run.features(sample(),[1,1,1])
    def test_training(self):
        x=np.random.default_rng(32).normal(size=(64,55));y=np.arange(64)%2
        h=json.loads(json.dumps(train.fit(x,y)))
        for name in ('benign','suspicious'):
            v=run.score(h,sample(name),lambda text:[.01,.01,.98])
            self.assertTrue(v['flag'])
        self.assertEqual(train.stats(y,x,h)['n'],64)
    def test_api(self):
        from fastapi.testclient import TestClient
        from mailevidence.api import create_app
        with tempfile.TemporaryDirectory() as tmp:
            app=create_app(Path(tmp))
            with TestClient(app) as c:
                self.assertEqual(c.post('/api/cases/never/preview5',json={}).status_code,404)
                with patch.object(app.state.store,'get',return_value=sample()),patch.object(v5,'check',return_value={'status':'Manual review'}):
                    self.assertEqual(c.post('/api/cases/demo/preview5',json={}).json()['status'],'Manual review')
