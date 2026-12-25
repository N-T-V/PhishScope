"""Run from project root using python -m tests.check_qr_ocr_live or redirected stdin."""
from email.message import EmailMessage
from io import BytesIO
import qrcode
from PIL import Image, ImageDraw, ImageFont
from mailevidence.engine import analyze_email

url = 'https://example.com/account-verification'
qr = qrcode.make(url).convert('RGB')
canvas = Image.new('RGB', (1200, 900), 'white')
draw = ImageDraw.Draw(canvas)
font = ImageFont.truetype('DejaVuSans-Bold.ttf', 42)
draw.text((80,40), 'URGENT ACCOUNT VERIFICATION', font=font, fill='black')
draw.text((80,120), 'Scan the QR code to verify your account', font=font, fill='black')
canvas.paste(qr, ((1200-qr.width)//2,260))
buf = BytesIO()
canvas.save(buf, 'PNG')
msg = EmailMessage()
msg['From'] = 'sender@example.com'
msg['To'] = 'analyst@example.org'
msg['Message-ID'] = '<image-test-001@example.com>'
msg['Subject'] = 'Controlled Image Analysis Test'
msg.set_content('Please review the attached image.')
msg.add_attachment(buf.getvalue(), maintype='image', subtype='png', filename='test.png')
result = analyze_email(msg.as_bytes(), filename='test.eml', deep=True)
a = result['attachments'][0]
print('QR:', a['qr_codes'])
print('OCR:', a['extracted_text'])
for key in ('qr','ocr'):
    t = a['tools'][key]
    print(key, t.get('status'), t.get('exit_code'), 'diagnostics:', t.get('diagnostics','none'))
assert a['qr_codes'] == [url], 'Unexpected QR output'
assert 'ACCOUNT' in a['extracted_text'].upper()
assert 'Estimating resolution' not in a['extracted_text']
assert any(x['url']==url for x in result['links'])
print('QR/OCR integration passed')
