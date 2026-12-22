"""Standalone delivery of a verified report. MCP exposes only the offline preview."""
import argparse,os,json,ssl,smtplib,hashlib,re
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path
from datetime import datetime,timedelta,time
from simplight_reports import check_document

def shift(at,times):
    if at.tzinfo or not times or len(set(times))!=len(times):raise ValueError('Local times only, no duplicates')
    if not all(re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d',t) for t in times):raise ValueError('HH:MM expected')
    bounds=sorted(datetime.combine(at.date()-timedelta(days=i),time.fromisoformat(t)) for i in range(3) for t in times)
    return [x for x in bounds if x<=at][-2:]

def native_file(cfg,a,b):
    """Select a single native export created in the post-shift window."""
    prefix=cfg['prefix']
    if not re.fullmatch(r'[\w.-]+',prefix) or cfg['extension']!='xlsx':raise ValueError('Native XLSX only')
    window=timedelta(minutes=cfg.get('window_minutes',30))
    if not timedelta(0)<window<=b-a:raise ValueError('Check generation window')
    matches=[]
    for p in Path(cfg['directory']).glob(f'Отчет_{prefix}_*.xlsx'):
        m=re.fullmatch(r'Отчет_'+re.escape(prefix)+r'_(\d{14})_-?\d+\.xlsx',p.name)
        if m and b<=datetime.strptime(m[1],'%Y%m%d%H%M%S')<b+window:matches.append(p)
    if len(matches)!=1:raise ValueError(f'Expected one shift export, found {len(matches)}')
    return matches[0]

def check_history(data,a,b,spec):
    import io,math
    from python_calamine import CalamineWorkbook
    step=spec['seconds'];labels=spec['labels']
    if type(step)!=int or step<1 or not isinstance(labels,list) or not 1<=len(labels)<=12:raise ValueError('Check history settings')
    with CalamineWorkbook.from_filelike(io.BytesIO(data)) as book:
        tab=book.get_sheet_by_index(0)
        if tab.height*tab.width>2000000:raise ValueError('Oversized sheet')
        cursor=a;header=False
        for row in tab.to_python():
            if row[0]=='Начало интервала':
                if row[1:1+len(labels)]!=labels:raise ValueError('Unexpected channels')
                header=True
            elif re.match(r'^\d{2}\.\d{2}\.\d{4}',str(row[0])):
                if not header or cursor>=b or row[0]!=cursor.strftime('%d.%m.%Y %H:%M:%S'):raise ValueError('Unexpected interval')
                if not all(math.isfinite(float(str(v).replace(',','.'))) for v in row[1:1+len(labels)]):raise ValueError('Invalid sample')
                cursor+=timedelta(seconds=step)
        if cursor!=b:raise ValueError('Incomplete period')

def deliver(filename,report,start,end,folder,recipient='test@example.invalid',sender='reports@example.invalid',transport=None,history=None):
    a,b=datetime.fromisoformat(start),datetime.fromisoformat(end)
    if a.tzinfo or b.tzinfo or a>=b or not report.strip():raise ValueError('Check local reporting period')
    for addr in (recipient,sender):
        if not re.fullmatch(r'[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}',addr,re.ASCII):raise ValueError('One mailbox required')
    p=Path(filename)
    if not p.is_file() or p.stat().st_size>25*1024**2:raise ValueError('Invalid attachment')
    data=p.read_bytes();check_document(data,p.suffix)
    if history is not None:check_history(data,a,b,history)
    mode='delivery' if transport else 'preview'
    key=hashlib.sha256(json.dumps([mode,report.strip().casefold(),a.isoformat(),b.isoformat(),recipient.casefold()]).encode()).hexdigest()
    digest=hashlib.sha256(data).hexdigest()
    root=Path(folder);root.mkdir(parents=True,exist_ok=True)
    done=root/(key+'.json');lock=root/(key+'.pending');eml=root/(key+'.eml')
    message=EmailMessage(policy=SMTP)
    message['From']=sender;message['To']=recipient
    message['Subject']=f'{report} за {a:%d.%m.%Y %H:%M} — {b:%d.%m.%Y %H:%M}'
    message['Message-ID']=f'<{key}@{sender.split("@")[1]}>'
    message.set_content(f'Отчёт «{report}» во вложении.\nНачало периода {a:%d.%m.%Y %H:%M}.\nКонец периода {b:%d.%m.%Y %H:%M}.')
    message.add_attachment(data,maintype='application',subtype='pdf' if p.suffix.lower()=='.pdf' else 'vnd.openxmlformats-officedocument.spreadsheetml.sheet',filename=p.name)
    try:lock.touch(exist_ok=False)
    except FileExistsError:raise RuntimeError('Pending delivery, check receipt before retry')
    if done.exists():
        lock.unlink()
        state=json.loads(done.read_text(encoding='utf8'))
        return dict(status='duplicate' if state['sha256']==digest else 'period_conflict',previous=state)
    try:
        if not transport:
            with eml.open('xb') as f:f.write(message.as_bytes())
        else:transport(message)
        state=dict(status='accepted_by_smtp' if transport else 'prepared',key=key,sha256=digest,attachment_bytes=len(data))
        if not transport:state['file']=str(eml.resolve())
        lock.write_text(json.dumps(state,ensure_ascii=False),encoding='utf8')
        lock.rename(done)
        return state
    except Exception:
        if not transport:lock.unlink(missing_ok=True)
        raise

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('config');parser.add_argument('--send',action='store_true')
    args=parser.parse_args();cfg=json.loads(Path(args.config).read_text(encoding='utf-8-sig'))
    a,b=shift(datetime.now(),cfg['times'])
    # Only select a file explicitly labelled with both time boundaries.
    ext=cfg['extension']
    if ext not in ('xlsx','pdf') or not re.fullmatch(r'[\w.-]+',cfg['prefix']):raise ValueError('File pattern')
    file=Path(cfg['directory'])/f"{cfg['prefix']}_{a:%Y%m%d_%H%M}_{b:%Y%m%d_%H%M}.{ext}"
    opts={}
    if 'native_history' in cfg:
        if not isinstance(cfg['native_history'],dict):raise ValueError('Check native_history')
        file=native_file(cfg,a,b)
        opts['history']=cfg['native_history']
    if not file.exists() or datetime.now().timestamp()-file.stat().st_mtime<30:raise SystemExit('No settled file for completed period')
    if args.send:
        if cfg.get('enabled') is not True:raise SystemExit('Sending is disabled')
        def send(message):
            with smtplib.SMTP_SSL(cfg['host'],cfg.get('port',465),context=ssl.create_default_context(),timeout=25) as client:
                client.login(os.environ['SIMP_SMTP_USER'],os.environ['SIMP_SMTP_PASSWORD'])
                if client.send_message(message):raise RuntimeError('SMTP recipient rejected')
        opts.update(transport=send,sender=cfg['sender'],recipient=cfg['recipient'])
    print(json.dumps(deliver(file,cfg['report'],a.isoformat(),b.isoformat(),cfg['outbox'],**opts)))
if __name__=='__main__':main()
