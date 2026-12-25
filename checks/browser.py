from pathlib import Path
from playwright.sync_api import sync_playwright
import subprocess,os,tempfile,sys,time
with tempfile.TemporaryDirectory() as d,sync_playwright() as p:
 s=subprocess.Popen([sys.executable,'-m','mailevidence','--data-dir',d,'serve','--port','18975'],stderr=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
 try:
  b=p.chromium.launch(executable_path=os.getenv('BROWSER_PATH'))
  page=b.new_page(viewport={'width':1366,'height':870})
  page.set_default_timeout(4000)
  errors=[]
  page.on('pageerror',lambda e:errors.append(str(e)))
  time.sleep(2);assert s.poll() is None
  page.goto('http://127.0.0.1:18975/')
  page.locator('#upload-files').set_input_files(['samples/benign.eml','samples/suspicious.eml'])
  page.click('#analyze-button')
  page.wait_for_selector('#recent .case-link')
  page.screenshot(path=str(Path(d)/'dash.png'))
  page.click('#theme')
  page.locator('#recent .case-link').first.click()
  page.get_by_text('Case & evidence',exact=True).click()
  page.get_by_text('Verify local evidence SHA-256').click()
  page.get_by_text('Verified · Both',exact=False).wait_for()
  page.get_by_text('IOCs',exact=True).click()
  page.wait_for_selector('.batch')
  for tab in ['settings','activity','overview']:
   page.click('[data-page="'+tab+'"]')
   page.wait_for_timeout(240)
  page.screenshot(path=str(Path(d)/'light.png'))
  page.set_viewport_size({'width':390,'height':844})
  page.screenshot(path=str(Path(d)/'mobile.png'))
  print('mobile width',page.evaluate('document.body.scrollWidth'), 'errors',errors)
  assert not errors
 finally:
  s.terminate();s.wait()
