#!/usr/bin/env python3
import sys, csv, json, re
PHONE_RE = re.compile(r'\\b\\d{10}\\b')
AADHAR_RE = re.compile(r'\\b\\d{12}\\b')
PASSPORT_RE = re.compile(r'\\b[A-PR-Za-pr-z]\\d{7}\\b')
EMAIL_RE = re.compile(r'[\\w\\.-]+@[\\w\\.-]+\\.\\w+')
IPV4_RE = re.compile(r'\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b')
UPI_RE = re.compile(r'[\\w.\\-]+@[\\w\\-]+')

def mask_phone(s): return s[:2]+'XXXXXX'+s[-2:]
def mask_aadhar(s): return s[:4]+'XXXX'+s[-4:]
def mask_passport(s): return s[0]+'XXXXXXX'
def mask_email(s):
    try:
        local,domain = s.split('@',1)
        return (local[:2]+'XXX' if len(local)>2 else local+'XXX')+'@'+domain
    except: return '[REDACTED_EMAIL]'
def mask_upi(s):
    if '@' in s:
        local,domain = s.split('@',1)
        return (local[:2]+'XX' if len(local)>2 else 'XX')+'@'+domain
    return '[REDACTED_UPI]'
def mask_ip(s):
    parts = s.split('.')
    if len(parts)==4:
        parts[-1] = 'XXX'
        return '.'.join(parts)
    return '[REDACTED_IP]'
def mask_name(s):
    parts = s.split()
    return ' '.join([p[0]+'X'*(len(p)-1) if len(p)>0 else p for p in parts])

def detect_and_redact(data):
    # scan values
    found = {'phone':[], 'aadhar':[], 'passport':[], 'email':[], 'ip':[], 'upi':[], 'device':[]}
    def scan(v):
        if not isinstance(v,str): return
        for m in PHONE_RE.findall(v): found['phone'].append(m)
        for m in AADHAR_RE.findall(v): found['aadhar'].append(m)
        for m in PASSPORT_RE.findall(v): found['passport'].append(m)
        for m in EMAIL_RE.findall(v): found['email'].append(m)
        for m in IPV4_RE.findall(v): found['ip'].append(m)
        for m in UPI_RE.findall(v):
            if '.' not in m.split('@',1)[1]:
                found['upi'].append(m)
        if 'device' in v.lower() or re.search(r'\\b[a-f0-9\\-]{8,}\\b', v, re.I):
            found['device'].append(v)
    def walk(o):
        if isinstance(o,dict):
            for k,v in o.items():
                if isinstance(v,(dict,list)):
                    walk(v)
                else:
                    scan(str(v) if v is not None else '')
        elif isinstance(o,list):
            for it in o: walk(it)
        else:
            scan(str(o))
    walk(data)
    # determine combinatorial B items: name, email, address, device/ip
    comb = 0
    has_name = False
    if (data.get('name') and isinstance(data.get('name'),str) and len(data.get('name').split())>=2) or (data.get('first_name') and data.get('last_name')):
        has_name = True; comb +=1
    if found['email']: comb +=1
    has_address = False
    if data.get('address') and data.get('pin_code') and isinstance(data.get('address'),str):
        has_address = True; comb +=1
    if found['ip'] or found['device'] or data.get('device_id'): comb +=1
    standalone = any([found['phone'], found['aadhar'], found['passport'], found['upi']])
    is_pii = standalone or (comb>=2)
    # redact copy
    red = dict(data)
    # redact common keys by pattern
    for k,v in list(red.items()):
        if isinstance(v,str):
            s = v
            s = PHONE_RE.sub(lambda m: mask_phone(m.group(0)), s)
            s = AADHAR_RE.sub(lambda m: mask_aadhar(m.group(0)), s)
            s = PASSPORT_RE.sub(lambda m: mask_passport(m.group(0)), s)
            s = IPV4_RE.sub(lambda m: mask_ip(m.group(0)), s)
            # emails
            s = EMAIL_RE.sub(lambda m: mask_email(m.group(0)), s)
            # upi-like
            s = UPI_RE.sub(lambda m: mask_upi(m.group(0)), s)
            red[k] = s
    # device redaction
    for k in list(red.keys()):
        if 'device' in k.lower() or k.lower()=='device_id':
            if red.get(k): red[k] = '[REDACTED_DEVICE]'
    if has_name:
        if red.get('name'): red['name'] = mask_name(red['name'])
        if red.get('first_name'): red['first_name'] = mask_name(red['first_name'])
        if red.get('last_name'): red['last_name'] = mask_name(red['last_name'])
    if has_address:
        red['address'] = '[REDACTED_PII_ADDRESS]'
    return red, is_pii

def main():
    infile = sys.argv[1]
    outfile = 'redacted_output_candidate_full_name.csv'
    with open(infile,encoding='utf-8') as fin, open(outfile,'w',newline='',encoding='utf-8') as fout:
        reader = csv.DictReader(fin)
        writer = csv.DictWriter(fout, fieldnames=['record_id','redacted_data_json','is_pii'])
        writer.writeheader()
        for r in reader:
            rid = r.get('record_id','')
            dj = r.get('Data_json') or r.get('data_json') or '{}'
            try:
                data = json.loads(dj)
            except:
                try:
                    data = eval(dj)
                except:
                    data = {}
            red, is_pii = detect_and_redact(data)
            writer.writerow({'record_id':rid,'redacted_data_json':json.dumps(red, ensure_ascii=False),'is_pii':str(is_pii)})
    print('Wrote', outfile)

if __name__=='__main__':
    main()
