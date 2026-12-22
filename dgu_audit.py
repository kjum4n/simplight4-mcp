"""Compare archived run transitions with optional spreadsheet timestamps."""
import csv,re
from datetime import datetime,timedelta
from pathlib import Path
from report_archive import read_day

def audit(path:str,root:str,begin:str,end:str,excel:str='',csv_output:str='',max_gap_ms:int=2500,tolerance_ms:int=2000,
          units:list[dict]|None=None,sheet:int=0,start_header:str='Время пуска',stop_header:str='Время останова')->dict:
    """units — список {unit: номер, state_id: ID сигнала 0/1, hours_id: необязательный ID наработки, label: заголовок секции}. Переходы по суточным архивам YYYY/MM/DD/ID.db. Сверка с XLSX по машине, направлению и времени. Пробелы разрывают последовательность. Только новый CSV."""
    from simplight4 import Project
    p=Project(path)
    if not units:
        raise ValueError('Provide units with unit and state_id')
    if sheet<0 or not start_header or not stop_header or start_header==stop_header:
        raise ValueError('Check worksheet and headers')
    labels={}
    mapping={}
    seen=set()
    for spec in units:
        i=spec.get('unit')
        sid=spec.get('state_id')
        hid=spec.get('hours_id')
        label=spec.get('label',f'ДГУ {i}')
        if (set(spec)-{'unit','label','state_id','hours_id'} or type(i)!=int or i<=0 or i in mapping
            or type(sid)!=int or sid not in p.ids or sid in seen
            or (hid is not None and (type(hid)!=int or hid not in p.ids or hid==sid))
            or not isinstance(label,str) or not label.strip() or label.strip() in labels):
            raise ValueError('Expected unique units, state channels and section labels')
        seen.add(sid)
        labels[label.strip()]=i
        mapping[i]=(p.ids[sid],p.ids.get(hid))
    if seen.intersection(r['ID'] for _,r in mapping.values() if r):
        raise ValueError('A state channel cannot supply hours')
    a,b=map(datetime.fromisoformat,[begin,end])
    if a.tzinfo or b.tzinfo or not a<b<=a+timedelta(days=7) or not 1<=max_gap_ms<=60000 or not 0<=tolerance_ms<=30000:raise ValueError('Check local interval and thresholds')
    reports={};headers=set();bad=[];outside=0
    if excel:
        from python_calamine import CalamineWorkbook
        from simplight_reports import check_document
        import io
        if Path(excel).stat().st_size>25*1024**2:raise ValueError('Oversized XLSX')
        data=Path(excel).read_bytes()
        check_document(data,'.xlsx')
        with CalamineWorkbook.from_filelike(io.BytesIO(data)) as w:
            tab=w.get_sheet_by_index(sheet)
            if tab.width*tab.height>2000000:raise ValueError('Oversized sheet')
            unit=None
            cols=None
            for rn,row in enumerate(tab.to_python(),1):
                if not row:continue
                label=str(row[0]).strip()
                if re.fullmatch(r'ДГУ\s*\d+',label) and label not in labels:
                    label='ДГУ '+re.search(r'\d+',label)[0]
                if label in labels or re.fullmatch(r'ДГУ\s*\d+',label):
                    unit=labels.get(label)
                    cols=None
                    continue
                if not unit:continue
                if row[0]==start_header:
                    if row.count(start_header)!=1 or row.count(stop_header)!=1:
                        raise ValueError('Missing or duplicate event header')
                    headers.add(unit)
                    cols=[row.index(start_header),row.index(stop_header)]
                    continue
                if not cols:continue
                if isinstance(row[0],str) and label and not any(row[1:]) and not label[0].isdigit():
                    unit=None
                    continue
                for direction,j in zip(('пуск','останов'),cols):
                    if row[j] in (None,''):continue
                    try:dt=row[j] if isinstance(row[j],datetime) else datetime.strptime(str(row[j]),'%d.%m.%Y %H:%M:%S')
                    except ValueError:bad.append(rn);continue
                    if a<=dt<b:reports.setdefault((unit,direction),[]).append(dt)
                    else:outside+=1
        if not headers:raise ValueError('No matching sections')
    summary=[];events=[]
    for i,(state,hours) in mapping.items():
        nm=state['Name']
        stat=dict(unit=i,source=nm,state_id=state['ID'],hours_id=hours['ID'] if hours else None,starts=0,stops=0,gaps=0,unknown=0,missing=[],valid=0,matched=0,ambiguous=0)
        summary.append(stat)
        prev=None
        day=(a-timedelta(milliseconds=max_gap_ms)).date()
        while day<=(b-timedelta(microseconds=1)).date():
            folder=Path(root)/day.strftime('%Y/%m/%d')
            def get(ch):
                f=folder/(str(ch['ID'])+'.db')
                if not f.is_file():
                    stat['missing'].append(str(f))
                    return [],[]
                return read_day(f,day.isoformat())
            rows,markers=get(state);h,hm=get(hours) if hours else ([],[])
            from bisect import bisect_right
            ht=[x[0] for x in h];htm=[datetime.fromisoformat(x) for x in hm]
            for t,v in sorted(rows+[(datetime.fromisoformat(x),None) for x in markers],key=lambda x:x[0]):
                if t>=b:break
                if t<a-timedelta(milliseconds=max_gap_ms):continue
                if v not in (0,1):
                    if t>=a:stat['unknown']+=1
                    prev=None;continue
                if t>=a:
                    stat['valid']+=1
                    stat.setdefault('first_sample',t.isoformat())
                    stat['last_sample']=t.isoformat()
                if prev and (t<=prev[0] or (t-prev[0]).total_seconds()*1000>max_gap_ms):
                    if t>=a:stat['gaps']+=1
                    prev=None
                if prev and v!=prev[1] and t>=a:
                    direction='пуск' if v else 'останов'
                    stat['starts' if v else 'stops']+=1
                    idx=bisect_right(ht,t)-1
                    mi=bisect_right(htm,t)-1
                    value=h[idx][1] if idx>=0 and (t-ht[idx]).total_seconds()*1000<=max_gap_ms and (mi<0 or htm[mi]<ht[idx]) else None
                    stamp=''
                    if excel:
                        pool=reports.get((i,direction),[])
                        options=[x for x in pool if abs((x-t).total_seconds())*1000<=tolerance_ms]
                        if len(options)==1:
                            stamp=options[0].isoformat();pool.remove(options[0]);stat['matched']+=1
                        elif options:stat['ambiguous']+=1;stamp='несколько кандидатов'
                    events.append([i,nm,t.isoformat(timespec='milliseconds'),direction,value,stamp])
                prev=t,v
            day+=timedelta(days=1)
    events.sort(key=lambda e:e[2])
    if csv_output:
        f=Path(csv_output)
        if f.suffix.lower()!='.csv':raise ValueError('Use new CSV')
        with f.open('x',encoding='utf-8-sig',newline='') as out:
            writer=csv.writer(out,delimiter=';')
            writer.writerow(['Оборудование','Источник','Первый отсчёт после перехода','Событие','Последние моточасы до отсчёта','Метка XLSX'])
            for event in events:
                row=event.copy()
                if row[1].lstrip().startswith(('=', '+', '-', '@')):
                    row[1]="'"+row[1]
                writer.writerow(row)
    matches=sum(u['matched'] for u in summary)
    return dict(units=summary,count=len(events),examples=events[:25],missing_sections=sorted(set(mapping)-headers) if excel else [],unparsed_rows=bad[:20],unmatched_excel=sum(map(len,reports.values())),outside_window=outside,
                matched=matches if excel else None,unconfirmed_transitions=len(events)-matches if excel else None,
                coverage_warning=[u['unit'] for u in summary if not u['valid'] or u['missing'] or u['unknown'] or u['gaps']
                                  or (b-datetime.fromisoformat(u['last_sample'])).total_seconds()*1000>max_gap_ms
                                  or (datetime.fromisoformat(u['first_sample'])-a).total_seconds()*1000>max_gap_ms])
def register(app):
    app.tool(name='report_dgu_audit')(audit)
