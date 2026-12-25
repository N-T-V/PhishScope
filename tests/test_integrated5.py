import tempfile,unittest,json
from pathlib import Path
from unittest.mock import patch
from mailevidence import service,review,reports,integrated5 as v
from mailevidence.storage import Store
from mailevidence.utils import utcnow
from mailevidence.engine import analyze_email

class FullTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.store=Store(Path(d.name))
        self.raw=b'From: lab@example.org\nTo: reader@example.org\nSubject: plan\n\nHere is the agenda for next week.'
        self.sig=dict(label='Lower model signal',text='Legitimate pattern',flag=False,uncertain=False)
    def report(self):
        r=analyze_email(self.raw,'case.eml')
        r['classifier']=dict(model='Linear SVM test',margin=-2,prediction='Legitimate pattern')
        return r
    def test_persist(self):
        r=self.report()
        self.sig['flag']=True
        old=r['risk']['score']
        with patch.object(v.worker5,'infer',return_value=self.sig) as m:
            self.store.save(r,self.raw)
            m.assert_called_once()
        x=self.store.get(r['id'])
        self.assertTrue(x['v5']['model_flag'])
        self.assertEqual(x['risk']['score'],old)
        self.assertEqual(review.queue(self.store)['rows'][0]['route'],'Manual review')
        self.assertIn('V5 assessment',reports.html_report(x).decode())
        self.assertEqual(reports.siem_event(x)['v5'],x['v5'])
        self.assertTrue(reports.pdf_report(x).startswith(b'%PDF'))
    def test_timeout(self):
        r=self.report()
        with patch.object(v.worker5,'infer',side_effect=TimeoutError()):self.store.save(r,self.raw)
        self.assertEqual(r['v5']['verdict'],'Inconclusive')
        self.assertTrue(all(self.store.verify(r['id']).values()))
    def test_priority(self):
        r=self.report()
        r['risk']['score']=80
        self.assertEqual(v.decide(r,self.sig)['verdict'],'Priority review')
    def test_av(self):
        r=self.report();r['findings']=[dict(code='clamav_match')]
        self.assertEqual(v.decide(r,None)['verdict'],'Priority review')
    def test_ocr(self):
        r=self.report();r['attachments']=[dict(extracted_text='Verify your account',qr_codes=['sample'])]
        self.assertEqual(v.decide(r,self.sig)['verdict'],'Manual review')
    def test_history(self):
        x=self.store.save(self.report(),self.raw)
        def put(tags):
            with self.store.connect() as db:db.execute("INSERT INTO audit(event,case_id,created,detail) VALUES('decision',?,?,?)",(x['id'],utcnow(),json.dumps(dict(label='phishing',tags=tags))))
        put([])
        self.assertTrue(v.historical(self.store,self.report()))
        self.assertFalse(v.historical(self.store,x))
        put(['simulation']);put([])
        self.assertFalse(v.historical(self.store,self.report()))
    def test_legacy(self):
        r=self.report()
        self.assertIsNone(review.assess(r)['v5_status'])
    def test_low(self):
        r=self.report()
        self.assertEqual(v.decide(r,self.sig)['verdict'],'No additional warning')
    def test_incomplete(self):
        r=self.report();r['coverage']['scan_gaps']=['missing']
        self.assertNotEqual(v.decide(r,self.sig)['verdict'],'No additional warning')
