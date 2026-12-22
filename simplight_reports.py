"""SIMP Light 4. Offline report and script tools. Never execute embedded code."""
import ntpath
from pathlib import Path, PureWindowsPath
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from hashlib import sha256
import io,json,re,xml.etree.ElementTree as ET,zipfile
from xml.sax.saxutils import quoteattr

T='Reports\\Templates\\'
G='Reports\\Generated\\'
def entries(p,suffix):
    for i,k in enumerate(p.files,2):
        if k.lower().endswith(suffix):yield k,i

def norm(s):return s.replace('/','\\').casefold()
def pick(p,report):
    key=norm(report).removesuffix('.fr3')
    files=[k for k,_ in entries(p,'.fr3') if k.startswith(T)]
    hits=[k for k in files if key in (norm(k[:-4]),norm(k[len(T):-4]))]
    if not hits:hits=[k for k in files if key==norm(PureWindowsPath(k).stem)]
    if len(hits)!=1:raise ValueError('Use one exact relative report path from report_catalog')
    return hits[0]
def raw(p,name):return p.read(p.files.index(name)+2)
def safe_xml(data):
    if b'<!DOCTYPE' in data.upper() or len(data)>16_000_000:raise ValueError('Unsupported XML')
    return ET.fromstring(data)
def comment_free(s,pas):
    token=r"""'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*.*?\*/"""
    if pas:token+=r'|\(\*.*?\*\)|\{.*?\}'
    return re.sub(token,lambda m:m[0] if m[0][0] in "'\"" else ' '+('\n'*m[0].count('\n')),s,flags=re.S)

def scripts(p):
    names=defaultdict(list)
    for r in p.rows:names[r['Name'].casefold()].append(r['ID'])
    result=[]
    for k,i in entries(p,('.cpp','.pas')):
        if not k.lower().startswith('internaltag\\script\\'):continue
        f=PureWindowsPath(k)
        if not f.stem.isdecimal():continue
        cid=int(f.stem);r=p.ids.get(cid,{})
        data=p.read(i)
        try:s=data.decode('utf-8-sig')
        except UnicodeError:s=data.decode('cp1251')
        code=comment_free(s,f.suffix.lower()=='.pas')
        lines=defaultdict(list)
        calls=[];times=[];warnings=[]
        for lno,line in enumerate(code.split('\n'),1):
            for m in re.finditer(r'''(?i)\b(readvalue|writevalue|savereporttofile|openreport|send\w*mail\w*)\s*\(\s*(?:'([^']*)'|"([^"]*)"|([^,\)]*))''',line):
                fun=m[1].lower();name=m[2] or m[3];arg=(m[4] or '').strip()
                if name and line[m.end():].lstrip().startswith('+'):
                    arg=line[m.start():].split('(',1)[1].split(',',1)[0].strip()
                    name=None
                if name is None and fun in ('savereporttofile','openreport') and arg:
                    z=re.findall(r"(?i)\b"+re.escape(arg)+r"\s*(?::\s*string\s*)?:?=\s*'([^']+)'",code)
                    if len(set(z))==1:name=z[0]
                if fun in ('readvalue','writevalue'):
                    ids=names.get((name or '').casefold(),[])
                    lines[fun].append(dict(line=lno,target=name,expression=arg,ids=ids))
                    if name and len(ids)!=1:warnings.append('Неоднозначная или отсутствующая ссылка '+name)
                else:
                    call=dict(line=lno,function=fun,target=name,expression=arg)
                    if name and fun in ('savereporttofile','openreport'):
                        try:
                            target=pick(p,name)[len(T):-4]
                            call['resolved']=target
                            if norm(target)!=norm(name):warnings.append('Проверить путь шаблона '+target)
                        except ValueError:warnings.append('Шаблон не найден однозначно '+name)
                    calls.append(call)
        for h,m,sec in re.findall(r'(?i)\bhour\s*=\s*(\d+)\D{1,28}?\bminute\s*=\s*(\d+)\D{1,28}?\bsecond\s*=\s*(\d+)',code):
            times.append(f'{int(h):02}:{int(m):02}:{int(sec):02}')
        if times:
            if len(set(times))!=len(times):warnings.append('Повтор условия времени')
            warnings.append('Проверка точной секунды может пропустить запуск')
            stated=set(re.findall(r'\b\d\d:\d\d\b',s))
            if stated and stated!={v[:5] for v in times}:warnings.append('Время в тексте и условиях различается')
        if calls and re.search(r'(?i)fileexists',code):warnings.append('Проверить повторное использование имени файла')
        if not r:warnings.append('Нет канала')
        elif not all(r.get(a) for a in ('Active','Enable','ScriptEnable')):warnings.append('Проверить флаги активности')
        result.append(dict(file=k,id=cid,name=r.get('Name'),language=f.suffix[1:],sha256=sha256(data).hexdigest(),
           flags={a:r.get(a) for a in ('Active','Enable','ScriptEnable','Virtual','UpdateRate')},
           reads=lines['readvalue'],writes=lines['writevalue'],reports=calls,conditions=times,warnings=sorted(set(warnings))))
    return result

def unpack_columns(ds):
    from simplight4 import Form
    data=bytes.fromhex(ds.get('PropData',''))
    r=Form.__new__(Form);r.data=data;r.pos=0;r.collections={}
    while r.pos<len(data):
        key=r.short()
        if key in ('_Channels','_Columns'):
            start=r.pos
            items=r.value()
            if r.pos!=len(data) or any(len(x)!=1 or not isinstance(x[0],str) for x in items):
                raise ValueError('Unknown report series layout')
            return data[:start],[x[0] for x in items]
        r.value()
    raise ValueError('Report has no supported columns')

def column(s):
    d=safe_xml(('<c'+s+'/>').encode()).attrib
    return int(d.get('ChannelID',d.get('ID'))),d
def read_report(p,k,tree=None):
    x=tree if tree is not None else safe_xml(raw(p,k))
    sl=k[:-4]+'.sl';problems=[];sources=[];pages=[];memos=[];edges=[]
    exporter=json.loads(raw(p,sl).decode('utf-8-sig')).get('exporter',{}).get('className') if sl in p.files else None
    if not exporter:problems.append('Не задан экспортёр')
    def channel(cid,hist=False):
        row=p.ids.get(cid,{})
        if not row:problems.append(f'Нет ID {cid}')
        elif hist and not row.get('Save'):problems.append('Архив выключен у '+row['Name'])
        return dict(id=cid,name=row.get('Name'),archive=row.get('Save'),period_ms=row.get('SaveRate'))
    for ds in x.iter():
        if ds.tag not in ('THistorySet','TChannelSet'):
            if 'PropData' in ds.attrib:problems.append('Неизвестный источник '+ds.tag)
            continue
        cols=[];limits={}
        for text in unpack_columns(ds)[1]:
            cid,d=column(text)
            cols.append(dict(**channel(cid,ds.tag=='THistorySet'),aggregation=d.get('Aggregator'),field=d.get('ChannelProperty')))
        for field in ('RangeBegin','RangeEnd','TimeInterval'):
            if field+'.Channel' in ds.attrib:
                cid=int(ds.get(field+'.Channel'));v=ds.get(field+'.Value')
                param=dict(channel=channel(cid) if cid!=-1 else None,stored=v)
                if field!='TimeInterval' and v:
                    param['stored_local']=(datetime(1899,12,30)+timedelta(days=float(v.replace(',','.')))).isoformat(timespec='seconds')
                limits[field]=param
        sources.append(dict(name=ds.get('Name'),alias=ds.get('UserName'),kind=ds.tag,columns=cols,parameters=limits))
    if not sources:problems.append('Нет распознанного набора данных')
    aliases={t[z] for t in sources for z in ('name','alias')}
    for page in x.iter('TfrxReportPage'):
        pn=page.get('Name');pages.append(pn)
        for node in page.iter():
            if node.tag=='TfrxSubreport':edges.append(dict(page=pn,name=node.get('Name'),target=node.get('Page')))
            if node.get('DataSetName') and node.get('DataSetName') not in aliases:problems.append('Нет источника '+node.get('DataSetName'))
            if node.tag=='TfrxMemoView':
                memos.append(dict(page=pn,name=node.get('Name'),text=node.get('Text',''),field=node.get('DataField')))
    for edge in edges:
        if edge['target'] not in pages:problems.append('Нет страницы '+str(edge['target']))
    for src in sources:
        if src['kind']=='THistorySet':
            for col in src['columns']:
                n=col['name']
                col['memos']=[m['name'] for m in memos if n and ('('+n+')' in m['text'] or '('+n+',' in m['text'])]
                col['report_script_lines']=[i for i,line in enumerate((x.get('ScriptText.Text') or '').splitlines(),1)
                                            if n and '('+n+')' in line]
                if n and not col['memos'] and not col['report_script_lines']:problems.append('Нет явной ссылки в Memo на '+n)
    return dict(report=k[len(T):-4],exporter=exporter,pages=pages,subreports=edges,sources=sources,memos=memos,
                script_language=x.get('ScriptLanguage'),script=x.get('ScriptText.Text'),issues=sorted(set(problems)))

def buttons(p):
    from simplight4 import Form
    out=[]
    for k,i in entries(p,'.msl'):
        try:f=Form(p.read(i))
        except ValueError as e:out.append(dict(form=k,error=str(e)));continue
        for o in f.objects:
            d=o['props']
            if d.get('Action')=='baGenerateReport':
                target=next((s.partition('=')[2] for s in d.get('ParameterMap.Strings',[]) if s.startswith('ReportName=')),None)
                out.append(dict(form=k,object=o['name'],report=target))
    return out
def inventory(p):
    docs=[read_report(p,k) for k,_ in entries(p,'.fr3') if k.startswith(T)]
    names=Counter()
    for k,i in entries(p,('.xlsx','.pdf')):
        if k.startswith(G):names[re.sub(r'_\d{14}_-?\d+(?=\.)','',k[len(G):])]+=1
    return dict(sha256=p.sha,templates=docs,buttons=buttons(p),scripts=scripts(p),generated=dict(names))


def pack(prefix,items):
    from simplight4 import encoded
    return (prefix+b'\1'+b''.join(b'\1'+encoded(6,t)+b'\0' for t in items)+b'\0').hex().upper()

def patched(data,tree,edits):
    # Change only selected attributes. Preserve FastReport entities and scripts.
    text=data.decode('utf-8-sig')
    for tag,name,attr,value in edits:
        found=[t for t in tree.iter(tag) if t.get('Name')==name]
        if len(found)!=1 or attr not in found[0].attrib:raise ValueError('Unknown or ambiguous component')
        old=found[0].get(attr)
        if value==old:continue
        matches=[m for m in re.finditer('<'+re.escape(tag)+r'\s[^>]*>',text)
                 if (' Name="'+name+'"') in m[0]]
        if len(matches)!=1:raise ValueError('Unsupported XML spelling')
        m=matches[0];v=quoteattr(value,{'\"':'&quot;','\n':'&#10;','\r':'&#13;'})
        part,n=re.subn(r'(\s'+re.escape(attr)+r'=)"[^"]*"',lambda x:x[1]+v,m[0])
        if n!=1:raise ValueError('Attribute not uniquely replaceable')
        text=text[:m.start()]+part+text[m.end():]
        found[0].set(attr,value)
    out=text.encode('utf-8-sig' if data.startswith(b'\xef\xbb\xbf') else 'utf-8')
    if ET.tostring(safe_xml(out))!=ET.tostring(tree):raise ValueError('Unexpected XML change')
    return out

def clone(src,k,dst,new_name,channel_map,memos,period,current_ids):
    if not re.fullmatch(r'[\w ()№.-]{1,90}',new_name) or new_name.endswith((' ','.')) or ntpath.isreserved(new_name):
        raise ValueError('Expected new report name without folders or extension')
    target=T+new_name
    if any(norm(f) in (norm(target+'.fr3'),norm(target+'.sl')) for f in dst.files):raise ValueError('Template already exists')
    data=raw(src,k);tree=safe_xml(data);edits=[];seen=set();refs={}
    ds=[e for e in tree.iter() if e.tag in ('THistorySet','TChannelSet')]
    if len(ds)!=1:raise ValueError('Only single-source templates are supported for cloning')
    d=ds[0];prefix,cols=unpack_columns(d)
    if current_ids:
        if d.tag!='TChannelSet' or channel_map or len(set(current_ids))!=len(current_ids):raise ValueError('Use distinct current channel IDs')
        cols=[' ID="'+str(dst.ids[c]['ID'])+'"' for c in current_ids]
    else:
        for i,t in enumerate(cols):
            cid,meta=column(t)
            if cid not in src.ids:raise ValueError('Source ID not found')
            target_id=channel_map.get(str(cid),cid)
            before=src.ids[cid];after=dst.ids[target_id]
            if before['ItemType']!=after['ItemType']:raise ValueError('Channel types differ')
            if d.tag=='THistorySet' and cid!=target_id and not after['Save']:raise ValueError('Archive disabled on new channel')
            refs[before['Name']]=after['Name']
            cols[i]=t.replace('ID="'+str(cid)+'"','ID="'+str(target_id)+'"')
            seen.add(str(cid))
        if set(channel_map)-seen:raise ValueError('Unused mapping')
    if len(set(cols))!=len(cols):raise ValueError('Duplicate column after remap')
    edits.append((d.tag,d.get('Name'),'PropData',pack(prefix,cols)))
    if period:
        if d.tag!='THistorySet' or set(period)-{'start_id','end_id','seconds','begin','end'}:raise ValueError('Unsupported period')
        for role,key,stamp in [('RangeBegin','start_id','begin'),('RangeEnd','end_id','end')]:
            if key in period or stamp in period:
                if key in period and stamp in period:raise ValueError('Choose fixed or dynamic boundary')
                cid=-1
                if key in period:
                    cid=period[key]
                    if type(cid)!=int or dst.ids[cid]['ItemType']!=7:raise ValueError('Expected DateTime channel')
                else:
                    dt=datetime.fromisoformat(period[stamp])
                    if dt.tzinfo or dt.year<1900:raise ValueError('Use local dates')
                    val=(dt-datetime(1899,12,30)).total_seconds()/86400
                    edits.append((d.tag,d.get('Name'),role+'.Value',format(val,'.11f').replace('.',',')))
                edits.append((d.tag,d.get('Name'),role+'.Channel',str(cid)))
        if 'seconds' in period:
            if type(period['seconds'])!=int or not 0<=period['seconds']<=2678400:raise ValueError('Invalid interval')
            edits.extend([(d.tag,d.get('Name'),'TimeInterval.Channel','-1'),(d.tag,d.get('Name'),'TimeInterval.Value',str(period['seconds']))])
    used=set()
    for m in tree.iter('TfrxMemoView'):
        key=m.get('Name');old=m.get('Text','')
        if key in memos:
            item=memos[key]
            if old!=item['before'] or not isinstance(item['after'],str):raise ValueError('Memo changed or bad text')
            new=item['after'];used.add(key)
        else:
            new=re.sub(r'\(([^(),"]+)(?=[,)])',lambda a:'('+refs.get(a[1],a[1]),old)
        if new!=old:edits.append((m.tag,key,'Text',new))
    if used!=set(memos):raise ValueError('Unused Memo name')
    out=patched(data,tree,edits)
    if d.tag=='THistorySet' and all(d.get(z+'.Channel')=='-1' for z in ('RangeBegin','RangeEnd')):
        if float(d.get('RangeBegin.Value').replace(',','.'))>=float(d.get('RangeEnd.Value').replace(',','.')):raise ValueError('Empty or reversed period')
    audit=read_report(dst,k,tree)
    if any('Нет ID' in w or 'Нет страницы' in w for w in audit['issues']):raise ValueError(audit['issues'])
    return {target+'.fr3':out,target+'.sl':raw(src,k[:-4]+'.sl')},audit['issues']

def trace(p,report):
    r=read_report(p,pick(p,report))
    writers=defaultdict(list)
    for s in scripts(p):
        for link in s['writes']:
            for cid in link['ids']:
                writers[cid].append(dict(script=s['name'],id=s['id'],line=link['line'],reads=[a['target'] or a['expression'] for a in s['reads']],flags=s['flags']))
    for source in r['sources']:
        for col in source['columns']:col['writers']=writers[col['id']]
        for param in source['parameters'].values():
            if param['channel']:param['writers']=writers[param['channel']['id']]
    r['buttons']=[b for b in buttons(p) if norm(b.get('report') or '')==norm(r['report'])]
    return r

def register(app):
    from simplight4 import Project,save_sources
    @app.tool()
    def report_catalog(path:str)->dict:
        """Шаблоны FastReport, кнопки, экспортёры и статистика готовых документов в SLZ."""
        d=inventory(Project(path))
        return dict(sha256=d['sha256'],buttons=d['buttons'],generated=d['generated'],
                    templates=[dict(name=r['report'],format=r['exporter'],pages=len(r['pages']),subreports=len(r['subreports']),
                       columns=sum(len(s['columns']) for s in r['sources']),issues=r['issues']) for r in d['templates']],
                    script_calls=[s for s in d['scripts'] if s['reports']])
    @app.tool()
    def report_trace(path:str,report:str,section:str='sources',offset:int=0,limit:int=30)->dict:
        """Анализ отчёта по пути из report_catalog. sources, columns, memos, subreports, pages, buttons, script. Индексы с нуля."""
        p=Project(path);r=trace(p,report)
        if section=='columns':rows=[c for s in r['sources'] for c in s['columns']]
        elif section=='sources':rows=[{k:v for k,v in s.items() if k!='columns'} for s in r['sources']]
        elif section in ('memos','subreports','pages','buttons'):rows=r[section]
        elif section=='script':rows=[r['script']]
        else:raise ValueError('Unsupported section')
        if offset<0 or not 1<=limit<=100:raise ValueError('Bad page')
        return dict(report=r['report'],sha256=p.sha,issues=r['issues'],total=len(rows),items=rows[offset:offset+limit])
    @app.tool()
    def clone_report_copy(path:str,sha256:str,report:str,new_name:str,output:str='',channel_map:dict[str,int]|None=None,
                          memos:dict|None=None,period:dict|None=None,current_ids:list[int]|None=None)->dict:
        """Создать пару FR3/SL в корне шаблонов новой SLZ. channel_map сопоставляет ID, memos — объекты с before и after. period задаёт begin/end ISO либо start_id/end_id и seconds. current_ids заменяет список TChannelSet. Без output только проверка."""
        p=Project(path)
        if p.sha!=sha256:raise ValueError('Source changed')
        files,issues=clone(p,pick(p,report),p,new_name,channel_map or {},memos or {},period or {},current_ids)
        result=dict(files=list(files),issues=issues)
        if output:result.update(save_sources(p,files,output))
        return result
    @app.tool()
    def script_search(path:str,query:str='',relation:str='all',offset:int=0,limit:int=25)->dict:
        """Статические ссылки в PAS/CPP. relation — all, reads, writes, reports, warnings. Вызовы с вычисляемыми именами имеют expression вместо target."""
        p=Project(path);items=scripts(p)
        if relation not in ('all','reads','writes','reports','warnings') or offset<0 or not 1<=limit<=80:raise ValueError('Invalid filter')
        rows=[]
        for s in items:
            v=s if relation=='all' else s[relation]
            if v and query.casefold() in json.dumps(v,ensure_ascii=False).casefold():
                rows.append(dict(id=s['id'],name=s['name'],language=s['language'],reads=len(s['reads']),writes=len(s['writes']),warnings=s['warnings'],reports=s['reports']))
        return dict(sha256=p.sha,total=len(rows),items=rows[offset:offset+limit])
    @app.tool()
    def script_inspect(path:str,channel_id:int,source:bool=False)->dict:
        """Показать зависимости, номера строк, условия времени и по запросу текст скрипта. Код не исполняется."""
        p=Project(path);s,=[s for s in scripts(p) if s['id']==channel_id]
        if source:s['source']=raw(p,s['file']).decode('utf-8-sig')
        return dict(project_sha256=p.sha,**s)
    @app.tool()
    def patch_script_copy(path:str,sha256:str,channel_id:int,script_sha256:str,before:str,after:str,output:str='')->dict:
        """Заменить один уникальный фрагмент PAS/CPP на копии без выполнения. Сохраняет BOM. Требуется компиляция в редакторе."""
        p=Project(path);s,=[s for s in scripts(p) if s['id']==channel_id]
        if p.sha!=sha256 or script_sha256!=s['sha256']:raise ValueError('Source changed')
        data=raw(p,s['file']);a=before.encode()
        data.decode('utf-8-sig')
        if not a or data.count(a)!=1 or before==after or '\x00' in after:raise ValueError('Expected a unique changed fragment')
        updated=data.replace(a,after.encode())
        result=dict(file=s['file'],compiled=False,new_sha256=globals()['sha256'](updated).hexdigest())
        if output:result.update(save_sources(p,{s['file']:updated},output))
        return result


    @app.tool()
    def report_exports(path:str,query:str='',check_files:bool=False)->dict:
        """История выгрузок в SLZ. Проверяет частоту, размеры и при check_files читает первый лист каждого XLSX через python-calamine."""
        p=Project(path);groups=defaultdict(list);bad=[]
        for k,i in entries(p,('.xlsx','.pdf')):
            if not k.startswith(G) or query.casefold() not in k.casefold():continue
            m=re.fullmatch(r'(.+)_(\d{14})_-?\d+\.(xlsx|pdf)',k[len(G):],re.I)
            title,stamp=(m[1]+'.'+m[3],m[2]) if m else (k[len(G):],'')
            groups[title].append(stamp)
            if check_files:
                data=p.read(i)
                try:check_document(data,PureWindowsPath(k).suffix)
                except Exception as exc:bad.append(dict(name=k,size=len(data),reason=str(exc)[:100]))
        result=[]
        for name,stamps in sorted(groups.items()):
            freq=Counter(s[:12] for s in stamps if s)
            result.append(dict(name=name,count=len(stamps),first=min(stamps),last=max(stamps),
                               max_per_minute=max(freq.values(),default=0),minutes_with_multiple=sum(n>1 for n in freq.values())))
        return dict(files=sum(map(len,groups.values())),groups=result,checked=check_files,failed=len(bad),examples=bad[:30])
    @app.tool()
    def report_grid(path:str,filename:str,sheet:int=0,offset:int=0,limit:int=15)->dict:
        """Прочитать готовый XLSX из Reports/Generated. Полное имя файла, индексы с нуля. Формулы не исполняются."""
        from python_calamine import CalamineWorkbook
        p=Project(path)
        if PureWindowsPath(filename).name!=filename or not filename.lower().endswith('.xlsx') or min(offset,sheet)<0 or not 1<=limit<=50:raise ValueError('Invalid selection')
        data=raw(p,G+filename)
        check_document(data,'.xlsx')
        with CalamineWorkbook.from_filelike(io.BytesIO(data)) as b:
            grid=b.get_sheet_by_index(sheet)
            if grid.width>512 or grid.width*grid.height>2000000:raise ValueError('Oversized sheet')
            return dict(sheet_names=b.sheet_names,start=grid.start,height=grid.height,width=grid.width,
                        rows=grid.to_python()[offset:offset+limit],sha256=sha256(data).hexdigest())
    @app.tool()
    def report_mail_preview(filename:str,report:str,period_start:str,period_end:str,folder:str)->dict:
        """Подготовить EML для example.invalid с проверкой вложения и защитой от повторов. Только локально, без отправки."""
        from report_delivery import deliver
        return deliver(filename,report,period_start,period_end,folder)
    @app.tool()
    def report_shift(at:str,times:list[str]|None=None)->dict:
        """Границы последней завершённой смены. Локальное время ISO, по умолчанию смены в 08:00 и 20:00."""
        from report_delivery import shift
        a,b=shift(datetime.fromisoformat(at),times or ['08:00','20:00'])
        return dict(begin=a.isoformat(),end=b.isoformat())

    @app.tool()
    def report_button_copy(path:str,sha256:str,form:str,report:str,name:str,label:str,left:int,top:int,
                           width:int=260,height:int=48,output:str='',expand_height:bool=False)->dict:
        """Добавить кнопку baGenerateReport для существующего отчёта. Пустой output — проверка."""
        from simplight4 import Form,form_index,rebuild,encoded,replace_form
        import struct,hashlib
        p=Project(path);k=pick(p,report);idx=form_index(p,form);f=Form(p.read(idx))
        if p.sha!=sha256 or not label.strip() or len(label)>100 or not re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,48}',name) or any(o['name'].casefold()==name.casefold() for o in f.objects):
            raise ValueError('Check SHA, label and unique component name')
        data=Path(__file__).with_name('report_button.bin').read_bytes()
        if hashlib.sha256(data).hexdigest()!='c22329dc5ab855e361e861da5e0ef7134e6c23e0d8e83a2501651ee675e8d30b':
            raise ValueError('Button template changed')
        src=Form.__new__(Form);src.data=data;src.pos=0;src.collections={};src.ranges={};src.objects=[]
        src.component(None)
        root=f.objects[0];props=root['props'];changes=[]
        if min(left,top)<0 or width<50 or height<20 or left+width>props['ClientWidth'] or top+height>32767:
            raise ValueError('Check geometry')
        if top+height>props['ClientHeight']:
            if not expand_height or props.get('AutoSize') or props.get('FullScreen'):raise ValueError('Not enough space')
            delta=top+height-props['ClientHeight']
            for key in ('Height','ClientHeight'):
                a,b=root['spans'][key];props[key]+=delta;changes.append((a,b,encoded(f.data[a],props[key])))
        _,_,ns,ne,_=src.ranges[0];ed=[(ns,ne,encoded(6,name)[1:])]
        link='ReportName='+k[len(T):-4]
        for key,val in {'Left':left,'Top':top,'Width':width,'Height':height,'ReleasedText':label,
                        'Text':[label,src.objects[0]['props']['PressedText']],'ParameterMap.Strings':[link]}.items():
            a,b=src.objects[0]['spans'][key]
            data2=b'\1'+b''.join(encoded(20,x) for x in val)+b'\0' if isinstance(val,list) else encoded(data[a],val)
            ed.append((a,b,data2))
        body=rebuild(f.data,changes)[:-1]+rebuild(data,ed)+b'\0'
        body=body[:18]+struct.pack('<I',len(body)-22)+body[22:]
        obj=Form(body).objects[-1];d=obj['props']
        if obj['name']!=name or d['Action']!='baGenerateReport' or d['ParameterMap.Strings']!=[link] or d['Tag']!=-1:
            raise ValueError('Report button validation failed')
        return replace_form(p,idx,body,f.objects+[obj],output,dict(object=name,report=link))


    @app.tool()
    def create_history_report_copy(path:str,sha256:str,new_name:str,title:str,channel_ids:list[int],
                                   begin:str,end:str,seconds:int,output:str='',labels:list[str]|None=None,
                                   start_id:int|None=None,end_id:int|None=None)->dict:
        """Новый FR3 с историей и экспортом XLSX. Первое значение интервала. Локальные даты ISO, шаг в секундах, до 12 столбцов. Границы можно связать с датами в каналах."""
        import copy,hashlib
        p=Project(path);a=datetime.fromisoformat(begin);b=datetime.fromisoformat(end)
        if sha256!=p.sha or a.tzinfo or b.tzinfo or a.year<1900 or a>=b or seconds<1 or (b-a).total_seconds()/seconds>100000:
            raise ValueError('SHA, interval or time range invalid')
        if not re.fullmatch(r'[\w ()№.-]{1,90}',new_name) or new_name.endswith((' ','.')) or ntpath.isreserved(new_name):raise ValueError('Invalid file name')
        if not 1<=len(channel_ids)<=12 or len(set(channel_ids))!=len(channel_ids):raise ValueError('Expected 1–12 distinct columns')
        rows=[p.ids[i] for i in channel_ids]
        if any(not r['Save'] or not r['Active'] or not r['Enable'] or re.search(r'["\[\]\r\n(),]',r['Name']) for r in rows):raise ValueError('Expected archived channels with plain names')
        labels=labels or [r['Name'] for r in rows]
        if len(rows)!=len(labels) or any(not v.strip() or re.search(r'[\[\]\r\n]',v) or len(v)>120 for v in labels+[title]):raise ValueError('Check titles')
        data=Path(__file__).with_name('report_history.fr3.bin').read_bytes()
        if hashlib.sha256(data).hexdigest()!='47f711895ee2b2a331f238ae304d5c47c40905b7be13a99f977ab7814dfed010':raise ValueError('Template changed')
        tree=safe_xml(data);ds=tree.find('.//THistorySet');pref,cols=unpack_columns(ds)
        ds.set('PropData',pack(pref,[cols[0].replace('ChannelID="1"',f'ChannelID="{i}"') for i in channel_ids]))
        for role,dt,link in [('RangeBegin',a,start_id),('RangeEnd',b,end_id)]:
            if link is not None:
                if p.ids[link]['ItemType']!=7:raise ValueError('DateTime required')
                ds.set(role+'.Channel',str(link))
            ds.set(role+'.Value',format((dt-datetime(1899,12,30)).total_seconds()/86400,'.11f').replace('.',','))
        ds.set('TimeInterval.Value',str(seconds))
        page=tree.find('.//TfrxReportPage');width=max(720,180+len(rows)*150)
        page.set('PaperWidth',str(round(width/3.77952756+20,3)).replace('.',','))
        for band in page:band.set('Width',str(width))
        head=page.find('TfrxReportTitle')
        head[0].set('Text',title);head[0].set('Width',str(width-175));head[1].set('Left',str(width-170));head[1].set('Width','170')
        for kind in ['TfrxPageHeader','TfrxMasterData']:
            band=page.find(kind);header=kind=='TfrxPageHeader';model=band[1];band.remove(model)
            band[0].set('Width','180')
            if header:band[0].set('Text','Начало интервала')
            cw=(width-180)/len(rows)
            for j,r in enumerate(rows):
                cell=copy.deepcopy(model)
                cell.set('Name',('Caption' if header else 'Reading')+str(j+1))
                cell.set('Width',str(round(cw,6)).replace('.',','))
                cell.set('Left',str(round(180+j*cw,6)).replace('.',','))
                field='['+ds.get('UserName')+'."('+r['Name']+', Первое значение).ФорматированноеЗначение"]'
                cell.set('Text',labels[j] if header else field);band.append(cell)
        name=T+new_name
        if any(norm(f) in [norm(name+'.fr3'),norm(name+'.sl')] for f in p.files):raise ValueError('Template exists')
        content=b'<?xml version="1.0" encoding="utf-8" standalone="no"?>\r\n'+ET.tostring(tree,encoding='utf8',xml_declaration=False)
        template=read_report(p,name+'.fr3',safe_xml(content))
        problems=[w for w in template['issues'] if w!='Не задан экспортёр']
        if problems:raise ValueError(problems)
        changes={name+'.fr3':content,name+'.sl':b'{"exporter":{"className":"TslXLSXExport"}}\n'}
        result=dict(report=new_name,files=list(changes),columns=len(rows),aggregation='caFirstValue')
        if output:result.update(save_sources(p,changes,output))
        return result


def check_document(data,extension):
    if not data or len(data)>25*1024*1024:raise ValueError('Empty file or over 25 MiB')
    if extension.lower()=='.pdf':
        if not data.startswith(b'%PDF-') or b'%%EOF' not in data[-2048:]:raise ValueError('Bad PDF envelope')
    elif extension.lower()=='.xlsx':
        from python_calamine import CalamineWorkbook
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if sum(i.file_size for i in z.infolist())>100*1024**2 or 'xl/workbook.xml' not in z.namelist() or z.testzip():raise ValueError('Invalid workbook')
        with CalamineWorkbook.from_filelike(io.BytesIO(data)) as b:
            tab=b.get_sheet_by_index(0)
            if not tab.height or not tab.width:raise ValueError('No rows')
    else:raise ValueError('Expected .xlsx or .pdf')
