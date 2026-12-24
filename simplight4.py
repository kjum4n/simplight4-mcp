"""Offline SIMP Light 4 MCP. Python 3.11+, pip install mcp."""
import json, zlib, struct, hashlib, math
from pathlib import Path
from mcp.server.mcpserver import MCPServer

app=MCPServer("simplight4")

def unpack(data):
    stream=zlib.decompressobj()
    result=stream.decompress(data,64*1024**2)
    if not stream.eof or stream.unused_data:
        raise ValueError("Unexpected compressed stream or size")
    return result

class Project:
    def __init__(self,path):
        f=Path(path)
        if f.suffix.lower()!='.slz' or f.stat().st_size>512*1024**2:
            raise ValueError("Expected SLZ up to 512 MiB")
        self.data=f.read_bytes()
        self.sha=hashlib.sha256(self.data).hexdigest()
        self.blocks=[]
        p=0
        while p<len(self.data):
            n=struct.unpack_from('<I',self.data,p)[0]
            self.blocks.append((p,p+4+n))
            p+=4+n
        self.header=self.read(0).decode('cp1251').splitlines()
        self.files=self.read(1).decode('cp1251').splitlines()
        if p!=len(self.data) or len(self.files)!=len(self.blocks)-2 or int(self.header[1])!=len(self.files):
            raise ValueError("Invalid SLZ index")
        self.index=self.files.index('Passport.slpz')+2
        raw=unpack(self.read(self.index))
        if not raw.startswith(b'SIMP_PASSPORT\x03'):
            raise ValueError("Unsupported passport version")
        self.prefix=raw[:18+struct.unpack_from('<I',raw,14)[0]]
        self.body=raw[len(self.prefix):].decode('utf8')
        self.rows=json.loads(self.body)['passports']
        self.ids={r['ID']:r for r in self.rows}
        if len(self.ids)!=len(self.rows):
            raise ValueError("Duplicate channel IDs")

    def read(self,i):
        a,b=self.blocks[i]
        return unpack(self.data[a+4:b])

@app.tool()
def inspect_slz(path:str)->dict:
    """Сводка SLZ и SHA256 для проверки перед правкой."""
    p=Project(path)
    return dict(name=p.header[3],date=p.header[0],files=len(p.files),channels=len(p.rows),
                groups=len(set(r.get('Group') for r in p.rows)),sha256=p.sha)

@app.tool()
def search_channels(path:str,query:str='',offset:int=0,limit:int=30)->dict:
    """Поиск по ID, имени, группе, тегу, серверу и формулам."""
    keys='ID Name VName Group OPCServer OPCTag Math MathOut'.split()
    rows=[{k:r.get(k) for k in keys} for r in Project(path).rows
          if any(query.casefold() in str(r.get(k,'')).casefold() for k in keys)]
    return dict(total=len(rows),items=rows[offset:offset+min(100,max(1,limit))])

@app.tool()
def channel(path:str,channel_id:int)->dict:
    """Полный паспорт канала по ID."""
    return Project(path).ids[channel_id]

@app.tool()
def list_files(path:str,query:str='',offset:int=0)->dict:
    """Список файлов проекта с фильтром по части пути."""
    files=[s for s in Project(path).files if query.casefold() in s.casefold()]
    return dict(total=len(files),items=files[offset:offset+100])

@app.tool()
def compare_channels(path:str,other:str,offset:int=0)->dict:
    """Сопоставить две версии по ID и перечислить изменённые поля."""
    a,b=Project(path).ids,Project(other).ids
    changes=[]
    for i in sorted(a.keys()|b.keys()):
        if i not in a or i not in b or a[i]!=b[i]:
            changes.append(dict(ID=i,Name=(b.get(i) or a[i])['Name'],
                fields='added' if i not in a else 'removed' if i not in b else
                sorted(k for k in a[i].keys()|b[i].keys() if a[i].get(k)!=b[i].get(k))))
    return dict(total=len(changes),items=changes[offset:offset+100])

@app.tool()
def edit_copy(path:str,sha256:str,channel_id:int,changes:dict,output:str='')->dict:
    """Предпросмотр изменений. Для записи укажите новый путь .slz. ID и имена сохраняются. Не проверяет технологическую логику."""
    p=Project(path)
    if p.sha!=sha256:
        raise ValueError("Source changed")
    row=p.ids[channel_id]
    allowed='VName OPCTag OPCServer Math MathOut HighScale LowScale HighAlarm LowAlarm UpdateRate SaveRate ValFormat Save Active Inversion'.split()
    diff={}
    for k,v in changes.items():
        if k not in allowed or k not in row:
            raise ValueError(k)
        old=row[k]
        if type(old) in (int,float):
            if type(v) not in (int,float) or not math.isfinite(v):
                raise ValueError(k)
            if k in ('UpdateRate','SaveRate') and (type(v)!=int or v<=0):
                raise ValueError(k)
        elif type(v)!=type(old) or type(v) not in (str,bool):
            raise ValueError(k)
        if old!=v:
            diff[k]=[old,v]
    if not diff:
        raise ValueError("No changes")
    result=dict(ID=channel_id,changes=diff)
    if not output:
        return result
    dest=Path(output)
    if dest.suffix.lower()!='.slz':
        raise ValueError("Expected new .slz")
    # Preserve original JSON outside the selected scalar values.
    decoder=json.JSONDecoder()
    s=p.body
    pos=s.index('[')+1
    for item in p.rows:
        while s[pos] in ' \t\r\n,':
            pos+=1
        obj,end=decoder.raw_decode(s,pos)
        if obj!=item:
            raise ValueError("Unexpected structure")
        if item is row:
            break
        pos=end
    import re
    segment=s[pos:end]
    for k in diff:
        matches=list(re.finditer('"'+k+'"\\s*:\\s*',segment))
        if len(matches)!=1:
            raise ValueError(k)
        start=matches[0].end()
        value,stop=decoder.raw_decode(segment,start)
        if value!=row[k]:
            raise ValueError(k)
        segment=segment[:start]+json.dumps(changes[k],ensure_ascii=False)+segment[stop:]
        row[k]=changes[k]
    raw=p.prefix+(s[:pos]+segment+s[end:]).encode('utf8')
    packed=zlib.compress(zlib.compress(raw))
    a,b=p.blocks[p.index]
    data=p.data[:a]+struct.pack('<I',len(packed))+packed+p.data[b:]
    with dest.open('xb') as out:
        out.write(data)
    q=Project(dest)
    if q.rows!=p.rows or q.prefix!=p.prefix or q.data!=data:
        raise ValueError("Verification failed")
    return dict(**result,output=str(dest.resolve()),sha256=q.sha)

class Form:
    """Read binary Delphi components, retaining byte ranges for scalar edits."""
    def __init__(self,data):
        self.data=data
        self.pos=0
        self.objects=[]
        self.collections={}
        self.ranges={}
        if self.take(18)!=b'\xff\n\x00TSLMNEMOFORM\x000\x10' or self.uint()!=len(data)-22 or self.take(4)!=b'TPF0':
            raise ValueError('Unknown MSL header')
        self.component(None)
        if self.pos!=len(data):
            raise ValueError('Trailing bytes')
    def take(self,n):
        start=self.pos
        self.pos+=n
        if self.pos>len(self.data):
            raise ValueError(f'Truncated MSL at {start}')
        return self.data[start:self.pos]
    def byte(self):
        return self.take(1)[0]
    def uint(self):
        return int.from_bytes(self.take(4),'little')
    def short(self):
        return self.take(self.byte()).decode('cp1251',errors='surrogateescape')
    def value(self):
        t=self.byte()
        if t in (2,3,4,19):
            return int.from_bytes(self.take({2:1,3:2,4:4,19:8}[t]),'little',signed=True)
        if t in (6,7):
            return self.short()
        if t in (8,9):
            return t==9
        if t in (0,13):
            return None
        if t in (12,18,20):
            return self.take(self.uint()*(2 if t==18 else 1)).decode({12:'cp1251',18:'utf-16le',20:'utf8'}[t],errors='replace')
        if t==10:
            n=self.uint()
            self.take(n)
            return {'binary_bytes':n}
        if t==11:
            result=[]
            while (v:=self.short()):
                result.append(v)
            return result
        if t in (5,15,16,17,21):
            return {'type':t,'raw':self.take({5:10,15:4,16:8,17:8,21:8}[t]).hex()}
        if t in (1,14):
            items=[]
            while self.data[self.pos]:
                if t==1:
                    items.append(self.value())
                else:
                    if self.data[self.pos] in (2,3,4):
                        self.value()
                    if self.byte()!=1:
                        raise ValueError('Invalid collection')
                    entry,spans=self.properties()
                    self.collections[id(entry)]=spans
                    items.append(entry)
            self.byte()
            return items
        raise ValueError(f'Unsupported value {t} at {self.pos-1}')
    def properties(self):
        values,spans={},{}
        while (key:=self.short()):
            start=self.pos
            if key in ('DataViewZHorz','DataViewZVert') and key in values:
                if values[key]!=self.value():
                    raise ValueError('Inconsistent plot Z order')
                continue
            if key in values:
                raise ValueError(f'Duplicate {key}')
            values[key]=self.value()
            spans[key]=(start,self.pos)
        return values,spans
    def component(self,parent):
        start=self.pos
        if self.data[self.pos]&240==240:
            if self.byte()&2:
                self.value()
        class_start=self.pos
        kind=self.short()
        name_start=self.pos
        name=self.short()
        name_end=self.pos
        values,spans=self.properties()
        i=len(self.objects)
        self.objects.append(dict(index=i,parent=parent,kind=kind,name=name,props=values,spans=spans))
        while self.data[self.pos]:
            self.component(i)
        self.byte()
        self.ranges[i]=(start,class_start,name_start,name_end,self.pos)

def form_index(p,form):
    matches=[i+2 for i,s in enumerate(p.files) if s.lower().endswith('.msl')
             and form.replace('/','\\').casefold() in (s.casefold(),s.split('\\')[-1].casefold())]
    if len(matches)!=1:
        raise ValueError('Use unique MSL file name from list_forms')
    return matches[0]

def summary(o):
    props=o['props']
    return dict(index=o['index'],parent=o['parent'],kind=o['kind'],name=o['name'],
                **{k:props[k] for k in ('Alias','Text','NormText','Caption','Left','Top','Width','Height','Tag') if k in props})

@app.tool()
def list_forms(path:str)->dict:
    """Мнемосхемы в SLZ, число компонентов с корневой формой и SHA256 проекта."""
    p=Project(path)
    result=[]
    for i,name in enumerate(p.files):
        if name.lower().endswith('.msl'):
            f=Form(p.read(i+2))
            result.append(dict(file=name,count=len(f.objects),alias=f.objects[0]['props'].get('Alias')))
    return dict(sha256=p.sha,forms=result)

@app.tool()
def search_form(path:str,form:str,query:str='',offset:int=0,limit:int=30)->dict:
    """Поиск по имени, классу, тексту, псевдониму, координатам или Tag. Индекс действует внутри схемы."""
    p=Project(path)
    rows=[summary(o) for o in Form(p.read(form_index(p,form))).objects]
    rows=[r for r in rows if any(query.casefold() in str(v).casefold() for v in r.values())]
    return dict(total=len(rows),items=rows[max(0,offset):max(0,offset)+min(100,max(1,limit))])

def select_object(f,index):
    if not 0<=index<len(f.objects):
        raise ValueError('Invalid component index')
    return f.objects[index]

@app.tool()
def form_object(path:str,form:str,index:int)->dict:
    """Свойства компонента и привязки ChannelLinks. Для бинарных данных выводится размер."""
    p=Project(path)
    o=select_object(Form(p.read(form_index(p,form))),index)
    return {k:v for k,v in o.items() if k!='spans'}

def encoded(t,v):
    if t in (2,3,4,19) and type(v)==int:
        for tag,n in [(2,1),(3,2),(4,4),(19,8)]:
            if n>={2:1,3:2,4:4,19:8}[t] and -(1<<(8*n-1))<=v<(1<<(8*n-1)):
                return bytes([tag])+v.to_bytes(n,'little',signed=True)
    if t in (6,12,18,20) and type(v)==str and len(v)<=4096 and '\0' not in v:
        b=v.encode({6:'cp1251',12:'cp1251',18:'utf-16le',20:'utf8'}[t])
        n=len(b)//2 if t==18 else len(b)
        return bytes([t])+n.to_bytes(1 if t==6 else 4,'little')+b
    raise ValueError('Unsupported value or type')

@app.tool()
def edit_form_copy(path:str,sha256:str,form:str,index:int,name:str,changes:dict,output:str='')->dict:
    """Правка одного объекта на копии SLZ. Без output — предпросмотр. Label меняет совпадающие Text и NormText статической надписи. Также доступны Hint, Left, Top, Width, Height, Font.Height. Нужны точные index и name из search_form."""
    p=Project(path)
    if sha256!=p.sha:
        raise ValueError('Source changed')
    block=form_index(p,form)
    data=p.read(block)
    f=Form(data)
    o=select_object(f,index)
    if index==0 or not name or name!=o['name']:
        raise ValueError('Select a named child component')
    props=o['props']
    delta=dict(changes)
    if set(delta)-{'Label','Hint','Left','Top','Width','Height','Font.Height'}:
        raise ValueError('Unsupported property')
    if 'Label' in delta:
        if (o['kind']!='TslSimpleText' or props.get('Tag',-1) not in (-1,0)
            or not props.get('ShowText') or not props.get('Text') or props['Text']!=props.get('NormText')):
            raise ValueError('Expected static TslSimpleText with matching Text and NormText')
        delta['Text']=delta['NormText']=delta.pop('Label')
    patches=[]
    diff={}
    for key,v in delta.items():
        if key not in props:
            raise ValueError('Missing property '+key)
        if any(link.get('PropertyName')==key and link.get('ChannelID',-1)!=-1 for link in props.get('ChannelLinks',[])):
            raise ValueError('Channel-linked property '+key)
        if key in ('Left','Top','Width','Height','Font.Height'):
            lo,hi={'Left':(-32768,32767),'Top':(-32768,32767),'Font.Height':(-512,512)}.get(key,(1,32767))
            if type(v)!=int or not lo<=v<=hi or (key=='Font.Height' and not v):
                raise ValueError('Invalid dimension')
        elif type(v)!=str:
            raise ValueError('Expected string')
        if props[key]==v:
            continue
        a,b=o['spans'][key]
        patches.append((a,b,encoded(data[a],v)))
        diff[key]=[props[key],v]
        props[key]=v
    if 'Text' in diff and 'TxtProp' in props:
        items=props['TxtProp']
        a,b=o['spans']['TxtProp']
        if (data[a]!=1 or not isinstance(items,list) or not items
                or items[0]!=diff['Text'][0] or data[a+1] not in (6,12,18,20)):
            raise ValueError('Ambiguous TxtProp text')
        f.pos=a+1
        if f.value()!=items[0] or f.pos>=b:
            raise ValueError('Invalid TxtProp')
        patches.append((a+1,f.pos,encoded(data[a+1],props['Text'])))
        diff['TxtProp[0]']=[items[0],props['Text']]
        items[0]=props['Text']
    if not patches:
        raise ValueError('No changes')
    for a,b,replacement in sorted(patches,reverse=True):
        data=data[:a]+replacement+data[b:]
    data=data[:18]+struct.pack('<I',len(data)-22)+data[22:]
    check=Form(data)
    for obj in f.objects+check.objects:
        del obj['spans']
    if check.objects!=f.objects:
        raise ValueError('Unexpected component changes')
    result=dict(form=p.files[block-2],index=index,name=name,changes=diff)
    if not output:
        return result
    dest=Path(output)
    if dest.suffix.lower()!='.slz':
        raise ValueError('Use a new SLZ path')
    packed=zlib.compress(data)
    a,b=p.blocks[block]
    archive=p.data[:a]+struct.pack('<I',len(packed))+packed+p.data[b:]
    with dest.open('xb') as out:
        out.write(archive)
    q=Project(dest)
    if q.data!=archive or q.read(block)!=data or q.rows!=p.rows or q.files!=p.files:
        raise ValueError('Archive verification failed')
    return dict(**result,output=str(dest.resolve()),sha256=q.sha)

DISPLAY_TYPES=('TslSimpleText','TslSimplePanel','TslLogicalIndicator')

def object_channel(p,o):
    v=o['props']
    tag=v.get('Tag')
    ch=p.ids.get(tag)
    return dict(index=o['index'],name=o['name'],kind=o['kind'],alias=v.get('Alias'),
                channel_id=tag,channel=ch.get('Name') if ch else None,group=ch.get('Group') if ch else None,
                property_links=[x for x in v.get('ChannelLinks',[]) if x.get('ChannelID',-1)!=-1])

def require_display(p,o,target):
    props=o['props']
    if o['kind'] not in DISPLAY_TYPES or (o['kind']!='TslLogicalIndicator' and not props.get('ShowVal')):
        raise ValueError('Select an indicator or existing value display')
    old=p.ids.get(props.get('Tag'))
    if type(target)!=int or target not in p.ids or not old:
        raise ValueError('Use a bound template and existing channel ID')
    if old['ItemType']!=p.ids[target]['ItemType']:
        raise ValueError('Channel type mismatch')
    if any(k.startswith('On') and props[k] for k in props):
        raise ValueError('Event handlers require separate review')

def rebuild(data,patches):
    stop=len(data)
    for a,b,raw in sorted(patches,reverse=True):
        if not 0<=a<=b<=stop:
            raise ValueError('Overlapping changes')
        data=data[:a]+raw+data[b:]
        stop=a
    return data

def replace_form(p,idx,data,expected,output,result):
    data=data[:18]+struct.pack('<I',len(data)-22)+data[22:]
    f=Form(data)
    def values(rows):
        return [{k:v for k,v in o.items() if k!='spans'} for o in rows]
    if values(f.objects)!=values(expected):
        raise ValueError('Unexpected change to form')
    if not output:
        return result
    dest=Path(output)
    if dest.suffix.lower()!='.slz':
        raise ValueError('Specify new .slz')
    a,b=p.blocks[idx]
    packed=zlib.compress(data)
    archive=p.data[:a]+struct.pack('<I',len(packed))+packed+p.data[b:]
    with dest.open('xb') as out:
        out.write(archive)
    q=Project(dest)
    if q.data!=archive or q.read(idx)!=data or q.rows!=p.rows or q.files!=p.files:
        raise ValueError('Output verification failed')
    return dict(**result,output=str(dest.resolve()),sha256=q.sha)

@app.tool()
def display_bindings(path:str,form:str,query:str='',offset:int=0)->dict:
    """Основной канал по Tag и отдельные динамические свойства индикаторов, панелей и текстов."""
    p=Project(path)
    f=Form(p.read(form_index(p,form)))
    items=[object_channel(p,o) for o in f.objects if o['kind'] in DISPLAY_TYPES]
    items=[item for item in items if query.casefold() in str(item).casefold()]
    return dict(total=len(items),items=items[max(0,offset):max(0,offset)+50])

@app.tool()
def bind_display_copy(path:str,sha256:str,form:str,index:int,name:str,channel_id:int,output:str='')->dict:
    """Сменить основной канал существующего поля значения или индикатора на канал того же ItemType. Сохраняет формат, шкалу и ChannelLinks. Без output — просмотр."""
    p=Project(path)
    if p.sha!=sha256:
        raise ValueError('Source changed')
    idx=form_index(p,form)
    data=p.read(idx)
    f=Form(data)
    o=select_object(f,index)
    if not name or o['name']!=name or o['props'].get('Tag')==channel_id:
        raise ValueError('Wrong object or no change')
    require_display(p,o,channel_id)
    previous=object_channel(p,o)
    a,b=o['spans']['Tag']
    data=rebuild(data,[(a,b,encoded(data[a],channel_id))])
    o['props']['Tag']=channel_id
    return replace_form(p,idx,data,f.objects,output,dict(before=previous,after=object_channel(p,o)))

@app.tool()
def create_objects_copy(path:str,sha256:str,form:str,objects:list[dict],output:str='')->dict:
    """Создать на схеме до 50 новых объектов на основе образцов. Каждый словарь содержит template (индекс образца), name (уникальный латинский идентификатор), left, top, width, height, label для статической панели/надписи либо channel_id для поля значения/индикатора. Необязательно template_form и alias. Наследует оформление и шкалу. Без output — предпросмотр."""
    import copy,re
    p=Project(path)
    if p.sha!=sha256 or not 1<=len(objects)<=50:
        raise ValueError('Check source SHA256 and object count')
    idx=form_index(p,form)
    data=p.read(idx)
    f=Form(data)
    frames={idx:f}
    root=f.objects[0]['props']
    names={o['name'].casefold() for o in f.objects}
    aliases={str(o['props'].get('Alias','')).casefold() for o in f.objects}
    parts,added=[],[]
    for spec in objects:
        if set(spec)-set('template template_form name alias left top width height label channel_id'.split()):
            raise ValueError('Unexpected object key')
        j=form_index(p,spec['template_form']) if 'template_form' in spec else idx
        if j not in frames:
            frames[j]=Form(p.read(j))
        src=frames[j]
        i=spec['template']
        if type(i)!=int:
            raise ValueError('Expected template index')
        o=copy.deepcopy(select_object(src,i))
        v=o['props']
        start,cls,ns,ne,end=src.ranges[i]
        if (o['kind'] not in DISPLAY_TYPES or o['parent']!=0 or start!=cls
                or any(x['parent']==i for x in src.objects) or object_channel(p,o)['property_links']
                or any(k.startswith('On') and v[k] for k in v)):
            raise ValueError('Use a top-level leaf display without event handlers or property bindings')
        name=spec['name']
        alias=spec.get('alias',name)
        if (not re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,62}',name) or name.casefold() in names
                or not isinstance(alias,str) or not alias.strip() or len(alias)>80 or alias.casefold() in aliases):
            raise ValueError('Invalid or duplicate name or alias')
        names.add(name.casefold())
        aliases.add(alias.casefold())
        o['name']=name
        o['index']=len(f.objects)+len(added)
        patches=[(ns-start,ne-start,bytes([len(name)])+name.encode('ascii'))]
        fields={k:spec[k.lower()] for k in ['Left','Top','Width','Height']}
        if any(type(x)!=int for x in fields.values()):
            raise ValueError('Expected integer coordinates')
        for pos,dim in [('Left','Width'),('Top','Height')]:
            if fields[pos]<0 or fields[dim]<=0 or fields[pos]+fields[dim]>root.get('Client'+dim,root[dim]):
                raise ValueError('Outside form')
        fields['Alias']=alias
        if 'channel_id' in spec and 'label' not in spec:
            require_display(p,o,spec['channel_id'])
            fields['Tag']=spec['channel_id']
        elif ('label' in spec and 'channel_id' not in spec and o['kind']!='TslLogicalIndicator'
              and v.get('Tag')==-1 and v.get('ShowText') and not v.get('ShowVal')
              and v.get('Text') and v['Text']==v.get('NormText') and v.get('TxtProp')
              and v['TxtProp'][0]==v['Text']):
            label=spec['label']
            if not isinstance(label,str) or not label.strip():
                raise ValueError('Expected nonempty label')
            fields['Text']=fields['NormText']=label
            a,b=o['spans']['TxtProp']
            src.pos=a+1
            if src.data[a]!=1 or src.value()!=v['Text'] or src.pos>=b:
                raise ValueError('Unsupported text list')
            patches.append((a+1-start,src.pos-start,encoded(src.data[a+1],label)))
            v['TxtProp'][0]=label
        else:
            raise ValueError('Specify label for static text or channel_id for value display')
        for k,val in fields.items():
            if k not in o['spans']:
                raise ValueError('Template lacks '+k)
            a,b=o['spans'][k]
            patches.append((a-start,b-start,encoded(src.data[a],val)))
            v[k]=val
        parts.append(rebuild(src.data[start:end],patches))
        added.append(o)
    data=data[:-1]+b''.join(parts)+data[-1:]
    return replace_form(p,idx,data,f.objects+added,output,dict(created=[object_channel(p,x) for x in added]))

@app.tool()
def create_internal_channel_copy(path:str,sha256:str,name:str,group:str,template_id:int,
                                 initial:float=0,unit:str='',low:float=0,high:float=10000,
                                 decimals:int=2,output:str='',channel_id:int=0)->dict:
    """Новый внутренний числовой канал по образцу InternalItem (ItemType 5, Double). Без скрипта, архивации, команд и оповещений. Группа верхнего уровня. Без output — предпросмотр. Можно передать полученный channel_id для записи."""
    import re,secrets
    import xml.etree.ElementTree as ET
    p=Project(path)
    if p.sha!=sha256:
        raise ValueError('Source changed')
    for text in (name,group):
        if not re.fullmatch(r'[\w][\w .-]{0,62}',text) or text!=text.strip() or text.endswith('.'):
            raise ValueError('Invalid name or group')
    if len(unit)>32 or not unit.isprintable() or not 0<=decimals<=8:
        raise ValueError('Invalid unit or decimal count')
    if not all(math.isfinite(n) for n in (initial,low,high)) or not low<high or not low<=initial<=high:
        raise ValueError('Check scale and initial value')
    template=p.ids[template_id]
    if not (template['Virtual'] and template['OPCServer']=='InternalItem' and template['ItemType']==5):
        raise ValueError('Expected virtual Double template')
    xi=p.files.index('InternalTag\\VirtualChannels.xml')+2
    xml=p.read(xi)
    root=ET.fromstring(xml)
    if root.tag!='VirtualChannelsConfiguration' or root.get('Version')!='1':
        raise ValueError('Unsupported virtual tag format')
    tags=list(root.iter('Tag'))
    if not any(t.get('ID')==str(template_id) and t.get('ValueType')=='5' for t in tags):
        raise ValueError('Missing template tag')
    occupied=set(p.ids)|{r['HardwareID'] for r in p.rows}|{int(t.attrib['ID']) for t in tags}
    occupied.update(int(m[1]) for f in p.files if (m:=re.search(r'\\(\d+)\.cpp$',f,re.I)))
    if any(t.get('Name','').casefold()==name.casefold() for t in tags) or any(
        r['Name'].casefold()==name.casefold() or r['OPCTag'].casefold()==('InternalItem.'+name).casefold() for r in p.rows):
        raise ValueError('Duplicate channel name')
    if not channel_id:
        channel_id=secrets.randbelow(2147483646)+1
        while channel_id in occupied:
            channel_id=secrets.randbelow(2147483646)+1
    if not 0<channel_id<2147483647 or channel_id in occupied:
        raise ValueError('Duplicate or invalid ID')
    row=dict(template)
    row.update(ID=channel_id,HardwareID=channel_id,Name=name,Group=group,OPCTag='InternalItem.'+name,
               Active=True,Enable=True,Virtual=True,OPCServer='InternalItem',ItemType=5,
               InitValueEnable=True,InitValueNumeric=initial,InitValueString='',VName=unit,
               LowScale=low,HighScale=high,LowAlarm=low,HighAlarm=high,ValFormat=decimals,
               ScriptEnable=False,Math='',MathOut='',Access=1,ModbusAddr=-1,ModbusReadOnly=True,
               Control=False,Save=False,HDA=False,REvent=False,SendByMail=False,SendByTelegram=False,
               SendPushes=False,USound=False,DSound=False,DAOn=False,DAOff=False,Inversion=False,
               SSaDB=False,ADDSpace=False,EventGroupID=0,ValShow=True)
    info=dict(channel_id=channel_id,name=name,group=group,initial=initial,unit=unit,item_type=5)
    tag=f'<Tag ID="{channel_id}" ValueType="5" Name="{name}" NodeType="16"/>'.encode()
    groups=[g for g in root.findall('Group') if g.get('Name','').casefold()==group.casefold()]
    if groups:
        if len(groups)!=1 or groups[0].get('Name')!=group:
            raise ValueError('Use unique exact group name')
        # Insert only at the top level, preserving all original XML bytes.
        from xml.parsers import expat
        parser=expat.ParserCreate()
        depth=0
        positions=[]
        def start(key,attrs):
            nonlocal depth
            if depth==1 and key=='Group' and attrs.get('Name')==group:
                positions.append(parser.CurrentByteIndex)
            depth+=1
        def end(key):
            nonlocal depth
            depth-=1
        parser.StartElementHandler=start
        parser.EndElementHandler=end
        parser.Parse(xml,True)
        pos=xml.index(b'>',positions[0])
        if xml[pos-1:pos]==b'/':
            xml=xml[:pos-1]+b'>'+tag+b'</Group>'+xml[pos+1:]
        else:
            xml=xml[:pos+1]+tag+xml[pos+1:]
    else:
        pos=xml.index(b'>',xml.index(b'<VirtualChannelsConfiguration'))+1
        xml=xml[:pos]+f'<Group Name="{group}" NodeType="4">'.encode()+tag+b'</Group>'+xml[pos:]
    body=p.body
    endpos=body.rfind(']')
    body=body[:endpos]+','+json.dumps(row,ensure_ascii=False,separators=(',',':'),allow_nan=False)+body[endpos:]
    if json.loads(body)['passports']!=p.rows+[row]:
        raise ValueError('Passport check failed')
    def verify_xml(data):
        matches=[(g.get('Name'),t.get('Name'),t.get('ValueType')) for g in ET.fromstring(data).findall('Group')
                 for t in g.findall('Tag') if t.get('ID')==str(channel_id)]
        if matches!=[(group,name,'5')]:
            raise ValueError('Virtual tag check failed')
    verify_xml(xml)
    if not output:
        return info
    dest=Path(output)
    if dest.suffix.lower()!='.slz':
        raise ValueError('Expected new SLZ')
    patches=[]
    for idx,raw in [(p.index,zlib.compress(p.prefix+body.encode('utf8'))),(xi,xml)]:
        packed=zlib.compress(raw)
        patches.append((*p.blocks[idx],struct.pack('<I',len(packed))+packed))
    archive=rebuild(p.data,patches)
    with dest.open('xb') as out:
        out.write(archive)
    q=Project(dest)
    verify_xml(q.read(xi))
    if q.data!=archive or q.files!=p.files or q.rows!=p.rows+[row] or q.prefix!=p.prefix:
        raise ValueError('Output validation failed')
    return dict(**info,output=str(dest.resolve()),sha256=q.sha)


def modbus_points(p):
    from xml.etree import ElementTree as ET
    root=ET.fromstring(p.read(p.files.index('UserSetting\\ModBus.xml')+2))
    if root.tag!='Config' or root.get('Version')!='2':
        raise ValueError('Expected ModBus.xml version 2')
    used={r['OPCTag'].casefold():r['ID'] for r in p.rows if r['OPCServer']=='ModBus'}
    for node in root.findall('Driver/*'):
        for dev in node:
            if not dev.tag.startswith('Device'):
                continue
            for tag in dev.iter():
                if not tag.tag.startswith('Tag') or not tag.get('ID') or not tag.get('Address'):
                    continue
                yield dict(node=node.get('Caption'),device=dev.get('Caption'),station=dev.get('DeviceNumber'),
                           tag=tag.get('Caption'),guid=tag.get('ID'),address=tag.get('Address'),
                           internal_type=tag.get('ModbusInternalType'),value_type=tag.get('ValueType'),
                           byte_order=tag.get('ByteOrder'),access=tag.get('Access'),
                           channel_id=used.get(tag.get('ID').casefold()))

@app.tool()
def modbus_catalog(path:str,query:str='',unused_only:bool=True,offset:int=0)->dict:
    """Найти регистры устройств в ModBus.xml, по умолчанию без созданного канала. Адреса и типы как в проекте."""
    p=Project(path)
    rows=[r for r in modbus_points(p) if (not unused_only or r['channel_id'] is None)
          and query.casefold() in ' '.join(map(str,r.values())).casefold()]
    return dict(total=len(rows),items=rows[max(offset,0):max(offset,0)+50],sha256=p.sha)

@app.tool()
def create_hardware_copy(path:str,sha256:str,channels:list[dict],output:str='')->dict:
    """Создать каналы чтения в копии SLZ по шаблонам проекта. Поля name, group, template_id, protocol (modbus, opc_da или opc_ua). Modbus требует guid свободного тега modbus_catalog того же типа, OPC UA требует server (URL) и item_id (NodeId), OPC DA требует server (ProgID как у образца) и item_id. Дополнительно hardware_id, channel_id, low, high, unit, decimals, divisor (положительный, по умолчанию 1). Формулы и управление образца не переносятся. Без output — просмотр. Доступность OPC не проверяется."""
    import re,secrets
    p=Project(path)
    if p.sha!=sha256 or not 1<=len(channels)<=100:
        raise ValueError('Check source SHA256 and count')
    names={r['Name'].casefold() for r in p.rows}
    used={(r['OPCServer'].casefold(),r['OPCTag'].casefold()) for r in p.rows}
    ids={r[k] for r in p.rows for k in ('ID','HardwareID')}
    ids.update(int(m[1]) for fn in p.files if (m:=re.search(r'\\(\d+)\.cpp$',fn,re.I)))
    from xml.etree import ElementTree as ET
    if 'InternalTag\\VirtualChannels.xml' in p.files:
        ids.update(int(t.attrib['ID']) for t in ET.fromstring(p.read(p.files.index('InternalTag\\VirtualChannels.xml')+2)).iter('Tag'))
    def reserve(value):
        if value is None:
            value=secrets.randbelow(2147483646)+1
            while value in ids:
                value=secrets.randbelow(2147483646)+1
        if type(value)!=int or not 0<value<2147483647 or value in ids:
            raise ValueError('Duplicate or invalid ID')
        ids.add(value)
        return value
    def valid(s,n):
        return isinstance(s,str) and 0<len(s)<=n and s.isprintable() and s==s.strip()
    points=None
    rows=[]
    for c in channels:
        protocol=c['protocol']
        keys=set('name group template_id protocol hardware_id channel_id low high unit decimals divisor'.split())
        if set(c)-keys-({'guid'} if protocol=='modbus' else {'server','item_id'}):
            raise ValueError('Unexpected channel parameters')
        name,group=c['name'],c['group']
        if not valid(name,128) or not valid(group,128) or name.casefold() in names or '/' in name or '\\' in name:
            raise ValueError('Invalid or duplicate channel name or group')
        names.add(name.casefold())
        r=dict(p.ids[c['template_id']])
        if r['Virtual'] or r['Control'] or r['Access']!=1:
            raise ValueError('Use a read-only hardware template')
        if protocol=='modbus':
            if r['OPCServer']!='ModBus':
                raise ValueError('Expected ModBus template')
            if points is None:
                points=list(modbus_points(p))
            def find(guid):
                matches=[pt for pt in points if pt['guid'].casefold()==guid.casefold()]
                if len(matches)!=1:
                    raise ValueError('Expected unique Modbus tag')
                return matches[0]
            point=find(c['guid'])
            old=find(r['OPCTag'])
            if point['access']!='1' or any(old[k]!=point[k] for k in ('value_type','internal_type')):
                raise ValueError('Use matching register type and read access')
            tag=point['guid']
        elif protocol=='opc_ua':
            server,=[x for x in ua_config(p)['servers'] if x['url']==c['server']]
            variable,=[v for v in ua_vars(server) if v['nodeId']==c['item_id']]
            if (server.get('hardwareIDMethod')!='ServerURL_NodeId' or variable.get('valueType')!='ns=0;i=11'
                    or r['ItemType']!=5 or not (variable.get('userAccessLevel',0)&1)):
                raise ValueError('Expected readable UA Double and compatible template')
            r['OPCServer']=server['url']
            tag=variable['nodeId']
        elif protocol=='opc_da':
            if (c['server']!=r['OPCServer'] or not re.fullmatch(r'[A-Za-z][\w.-]*\.[\w.-]+',c['server'])
                    or not valid(c['item_id'],1024)):
                raise ValueError('Check template ProgID and OPC ItemID')
            tag=c['item_id']
        else:
            raise ValueError('Unknown protocol')
        key=(r['OPCServer'].casefold(),tag.casefold())
        if key in used:
            raise ValueError('Hardware tag already assigned')
        used.add(key)
        low,high=c.get('low',r['LowScale']),c.get('high',r['HighScale'])
        divisor=c.get('divisor',1)
        unit,dec=c.get('unit',''),c.get('decimals',r['ValFormat'])
        if (not all(type(x) in (float,int) and math.isfinite(x) for x in (low,high,divisor))
                or low>=high or divisor<=0 or type(dec)!=int or not 0<=dec<=8
                or not isinstance(unit,str) or len(unit)>32 or not unit.isprintable()):
            raise ValueError('Invalid scale, divisor or format')
        # SIMP Light 4 RU converts the signed CRC32 of the ANSI tag to a positive ID.
        hw=abs(struct.unpack('<i',struct.pack('<I',zlib.crc32(((r['OPCServer']+';') if protocol=='opc_ua' else '').encode('cp1251')+tag.encode('cp1251'))))[0])
        if c.get('hardware_id',hw)!=hw:
            raise ValueError('HardwareID does not match the source tag')
        reserve(hw)
        r.update(Name=name,Group=group,ID=reserve(c.get('channel_id')),HardwareID=hw,
                 OPCTag=tag,Active=True,Enable=True,Control=False,Access=1,Virtual=False,Save=False,HDA=False,
                 HighScale=high,LowScale=low,HighAlarm=high,LowAlarm=low,VName=unit,ValFormat=dec,
                 Math='' if divisor==1 else 'val/'+str(divisor),MathOut='',Inversion=False,
                 InitValueEnable=False,InitValueString='',InitValueNumeric=0,ModbusAddr=-1,ModbusReadOnly=True,
                 ADDSpace=False,ScriptEnable=False,DAOn=False,DAOff=False,REvent=False,USound=False,
                 DSound=False,SSaDB=False,SendByMail=False,SendByTelegram=False,SendPushes=False,
                 EventGroupID=0,ValShow=True)
        rows.append(r)
    info=dict(created=[{k:r[k] for k in ('Name','Group','ID','HardwareID','OPCServer','OPCTag','ItemType','Math')} for r in rows])
    if not output:
        return info
    dest=Path(output)
    if dest.suffix.lower()!='.slz':
        raise ValueError('Specify a new SLZ')
    pos=p.body.rfind(']')
    body=p.body[:pos]+''.join(','+json.dumps(r,ensure_ascii=False,separators=(',',':'),allow_nan=False) for r in rows)+p.body[pos:]
    if json.loads(body)['passports']!=p.rows+rows:
        raise ValueError('Unexpected passport structure')
    packed=zlib.compress(zlib.compress(p.prefix+body.encode('utf8')))
    a,b=p.blocks[p.index]
    data=p.data[:a]+struct.pack('<I',len(packed))+packed+p.data[b:]
    with dest.open('xb') as stream:
        stream.write(data)
    q=Project(dest)
    if q.data!=data or q.rows!=p.rows+rows or q.prefix!=p.prefix or q.files!=p.files:
        raise ValueError('Verification failed')
    return dict(**info,output=str(dest.resolve()),sha256=q.sha)


UA_FILE='UserSetting\\opcUA.json'
MB_FILE='UserSetting\\ModBus.xml'

def save_sources(p,changes,output):
    def block(raw):
        compressed=zlib.compress(raw)
        return struct.pack('<I',len(compressed))+compressed
    files=p.files.copy()
    patches=[]
    added=[]
    for name,raw in changes.items():
        matches=[i for i,x in enumerate(p.files) if x.casefold()==name.casefold()]
        if matches:
            if len(matches)!=1 or name!=p.files[matches[0]]:
                raise ValueError('Conflicting source file names')
            patches.append((*p.blocks[matches[0]+2],block(raw)))
        else:
            files.append(name)
            added.append(block(raw))
    if added:
        header=p.read(0).split(b'\r\n')
        if header[1]!=str(len(p.files)).encode() or not p.read(1).endswith(b'\r\n'):
            raise ValueError('Unsupported SLZ index layout')
        header[1]=str(len(files)).encode()
        index=p.read(1)+b''.join((n+'\r\n').encode('cp1251') for n in files[len(p.files):])
        patches.extend([(*p.blocks[0],block(b'\r\n'.join(header))),(*p.blocks[1],block(index))])
    data=rebuild(p.data,patches)+b''.join(added)
    dest=Path(output)
    if dest.suffix.lower()!='.slz':
        raise ValueError('Expected new SLZ')
    with dest.open('xb') as stream:
        stream.write(data)
    q=Project(dest)
    if q.data!=data or q.files!=files or q.rows!=p.rows or any(q.read(files.index(k)+2)!=v for k,v in changes.items()):
        raise ValueError('Verification failed')
    return dict(output=str(dest.resolve()),sha256=q.sha)

def ua_config(p):
    return json.loads(p.read(p.files.index(UA_FILE)+2)) if UA_FILE in p.files else {'servers':[]}

def ua_vars(server):
    for child in server.get('children',[]):
        if child.get('nodeClass')=='Variable':
            yield child
        yield from ua_vars(child)

def source_name(s):
    if not isinstance(s,str) or not 0<len(s)<=80 or not s.isprintable() or s!=s.strip():
        raise ValueError('Invalid source name')
    return s

@app.tool()
def add_ua_connection_copy(path:str,sha256:str,display_name:str,url:str,variables:list[dict],output:str='',allow_remote_anonymous:bool=False)->dict:
    """Добавить OPC UA (opc.tcp, анонимный, без шифрования). По умолчанию локально. Для внешнего адреса только с явным выбором анонимного режима allow_remote_anonymous=true. variables: name и node_id вида ns=2;s=Lab.Value, тип Double, чтение. Сетевых запросов нет. Без output — просмотр."""
    import re
    from urllib.parse import urlsplit
    p=Project(path)
    u=urlsplit(url)
    if (sha256!=p.sha or u.scheme!='opc.tcp' or not u.hostname or (not allow_remote_anonymous and u.hostname not in ('127.0.0.1','localhost','::1'))
            or not u.port or u.username is not None or u.query or u.fragment or not url.isascii()
            or not url.isprintable() or ' ' in url or not 1<=len(variables)<=500):
        raise ValueError('Check hash, local test endpoint and variable count')
    config=ua_config(p)
    source_name(display_name)
    if any(x['url'].rstrip('/').casefold()==url.rstrip('/').casefold() or
           x['displayName'].casefold()==display_name.casefold() for x in config['servers']):
        raise ValueError('Duplicate endpoint or name')
    children=[]
    for item in variables:
        name=source_name(item['name'])
        node=item['node_id']
        if (set(item)!={'name','node_id'} or not re.fullmatch(r'ns=\d{1,5};(?:s=.{1,240}|i=\d{1,10})',node)
                or not node.isprintable() or int(node[3:node.index(';')])>65535
                or (node.split(';',1)[1].startswith('i=') and int(node.split(';i=')[1])>4294967295)
                or any(x['nodeId']==node or x['displayName'].casefold()==name.casefold() for x in children)):
            raise ValueError('Invalid or duplicate UA variable')
        node.encode('cp1251')
        children.append(dict(displayName=name,nodeClass='Variable',nodeId=node,accessLevel=1,userAccessLevel=1,valueType='ns=0;i=11'))
    config['servers'].append(dict(displayName=display_name,nodeClass='Server',authMethod='Anonymous',
        securityPolicy='None',securityMode='None',hardwareIDMethod='ServerURL_NodeId',url=url,
        username='0|',password='0|',children=children))
    result=dict(server=display_name,url=url,variables=variables,security_mode='None',authentication='Anonymous',network_checked=False)
    if output:
        result.update(save_sources(p,{UA_FILE:(json.dumps(config,ensure_ascii=False,indent='\t')+'\n').encode()},output))
    return result

@app.tool()
def add_modbus_tcp_copy(path:str,sha256:str,node:str,device:str,ip:str,port:int,station:int,
                        registers:list[dict],output:str='')->dict:
    """Создать узел TCP и устройство или дополнить существующие по точным именам и адресу. registers: name, address (адрес из ModBus.xml без смещения), interval_ms (необязательно). Только чтение Word, ModbusInternalType 3. Без output — просмотр."""
    import ipaddress,uuid,re
    from xml.etree import ElementTree as ET
    p=Project(path)
    if p.sha!=sha256 or not 1<=station<=247 or not 1<=port<=65535 or not 1<=len(registers)<=500:
        raise ValueError('Check hash, port, station or count')
    ip=str(ipaddress.IPv4Address(ip))
    source_name(node)
    source_name(device)
    data=p.read(p.files.index(MB_FILE)+2)
    root=ET.fromstring(data)
    driver=root.find('Driver')
    if root.get('Version')!='2' or driver is None:
        raise ValueError('Expected ModBus.xml v2')
    counter=max([int(m[1]) for e in root.iter() if (m:=re.search(r'(\d+)$',e.tag))]+[0])
    def element(parent,kind,**attrs):
        nonlocal counter
        counter+=1
        return ET.SubElement(parent,kind+str(counter),attrs)
    def guid():
        return '{'+str(uuid.uuid4()).upper()+'}'
    nodes=[x for x in driver if x.get('Caption','').casefold()==node.casefold() or (x.get('IP'),x.get('Port'))==(ip,str(port))]
    if nodes:
        n,=nodes
        if [n.get(k) for k in ('Caption','NodeType','IP','Port','DriverMode')]!=[node,'0',ip,str(port),'0']:
            raise ValueError('Node name or endpoint conflict')
    else:
        n=element(driver,'Node',Caption=node,Comment='',NodeType='0',IP=ip,Port=str(port),DriverMode='0')
    devices=[x for x in n if x.get('DeviceNumber')==str(station) or x.get('Caption','').casefold()==device.casefold()]
    if devices:
        dev,=devices
        if (dev.get('Caption'),dev.get('DeviceNumber'),dev.get('NodeType'))!=(device,str(station),'3'):
            raise ValueError('Device or station conflict')
    else:
        dev=element(n,'Device',Caption=device,Comment='',NodeType='3',Registers='108',RepeatTimeoutCount='3',
                    ReworkTimeout='10000',AnswerTimeoutInterval='1000',UseWriteSingleCoil='0',
                    UseWriteSingleRegister='0',OptimizerMode='1',DeviceNumber=str(station),ContainsSystemTags='-1')
        sysgroup=element(dev,'SystemGroup',Caption='Системные теги',NodeType='7')
        for caption,vt,access in [('Активность','501','3'),('Состояние','502','1')]:
            element(sysgroup,'SystemTag',Caption=caption,NodeType='8',ValueType=vt,ID=guid(),Access=access)
    points=[]
    for item in registers:
        name=source_name(item['name'])
        addr=item['address']
        interval=item.get('interval_ms',1000)
        if (set(item)-{'name','address','interval_ms'} or type(addr)!=int or not 0<=addr<=65535
                or type(interval)!=int or not 100<=interval<=600000):
            raise ValueError('Check register or interval')
        for x in dev.iter():
            if x.get('Caption','').casefold()==name.casefold():
                raise ValueError('Duplicate register name')
            if x.get('ModbusInternalType')=='3' and x.get('Address') is not None:
                start=int(x.get('Address'))
                size={'18':1,'2':1,'19':2,'3':2,'4':2,'5':4,'20':4}.get(x.get('ValueType'),4)
                if start<=addr<start+size:
                    raise ValueError('Register overlap')
        ident=guid()
        element(dev,'Tag',Caption=name,Comment='',NodeType='5',Address=str(addr),ModbusInternalType='3',
                Interval=str(interval),ValueType='18',ID=ident,ByteOrder='0',Access='1')
        points.append(dict(name=name,address=addr,guid=ident))
    result=dict(node=node,device=device,station=station,registers=points)
    if output:
        new=data[:data.index(b'<Config')]+ET.tostring(root,encoding='utf-8')+b'\r\n'
        ET.fromstring(new)
        result.update(save_sources(p,{MB_FILE:new},output))
    return result

def _extended80(x):
    # Delphi TWriter vaExtended (little endian x87)
    if type(x) not in (int,float) or not math.isfinite(x):
        raise ValueError('Expected a finite number')
    if not x:return b'\x05'+bytes(10)
    m,e=math.frexp(abs(x))
    return b'\x05'+struct.pack('<QH',int(m*2**64),e+16382+(32768 if x<0 else 0))

def _control_record(src,idx,spec,row):
    o=src.objects[idx]
    a,cls,ns,ne,b=src.ranges[idx]
    v=o['props']
    if (cls!=a or any(c['parent']==idx for c in src.objects) or any(k.startswith('On') for k in v)
        or any(l['ChannelID']!=-1 for l in v['ChannelLinks'])):
        raise ValueError('Unsafe template')
    name=spec['name']
    patches=[(ns-a,ne-a,bytes([len(name)])+name.encode('ascii'))]
    def setprop(key,value):
        i,j=o['spans'][key]
        if type(value)==bool:raw=bytes([8+int(value)])
        elif isinstance(value,bytes):raw=value
        else:raw=encoded(src.data[i],value)
        patches.append((i-a,j-a,raw))
    for key in ['Left','Top','Width','Height']:
        setprop(key,spec[key.lower()])
    setprop('Tag',row['ID'])
    setprop('Alias',name)
    setprop('Hint',row['Name'])
    if spec['kind']=='button':
        text=spec['label']
        val=spec['value']
        if not isinstance(text,str) or not text.strip() or len(text)>100:
            raise ValueError('Invalid caption')
        if (type(val) not in (float,int) or not row['LowScale']<=val<=row['HighScale']
                or (row['OPCServer']=='ModBus' and not float(val).is_integer())):
            raise ValueError('Check preset value against channel limits')
        if v['Action']!='baWriteChannelValue':raise ValueError('Not a write button')
        for key in ('ReleasedText','PressedText'):setprop(key,text)
        setprop('Text',b'\x01'+encoded(20,text)*2+b'\x00')
        setprop('WriteValue',_extended80(val))
        setprop('WriteConfirmation',True)
        setprop('Autosize',False)
        setprop('ReleasedColor',encoded(4,0xeac28a))
        setprop('ClearPaint',False)
    else:
        setprop('ScaleMax',_extended80(row['HighScale']))
        setprop('ScaleMin',_extended80(row['LowScale']))
        setprop('OffsetValue',_extended80(1 if row['ValFormat']==0 else 0.01))
        setprop('ShowButton',True)
        setprop('ShowMsg',True)
        setprop('ConfirmText','Записать значение в '+row['Name']+'?')
    return rebuild(src.data[a:b],patches)

@app.tool()
def create_controls_copy(path:str,sha256:str,form:str,controls:list[dict],output:str='')->dict:
    """Кнопки записи и числовые задатчики на копии. Каждый объект: kind (button/input), name, channel_id, left, top, width, height. Для button также label и value. Только каналы с разрешённой записью. Без output — предпросмотр."""
    import re
    p=Project(path)
    if p.sha!=sha256 or not 1<=len(controls)<=50:raise ValueError('Check hash and count')
    idx=form_index(p,form)
    data=p.read(idx)
    f=Form(data)
    root=f.objects[0]['props']
    names={s.casefold() for o in f.objects for s in (o['name'],o['props'].get('Alias',''))}
    raw_templates=Path(__file__).with_name('controls.msl.bin').read_bytes()
    if hashlib.sha256(raw_templates).hexdigest()!='b7dcfcaab0f96c7f6237fc061e32dfdd566fa46485ec97c8bef7684df2254ca3':
        raise ValueError('Unexpected control templates')
    templates=Form(raw_templates)
    result=[];parts=[]
    for item in controls:
        kind=item['kind']
        if kind not in ('button','input') or set(item)!=set('name kind channel_id left top width height'.split())|({'label','value'} if kind=='button' else set()):
            raise ValueError('Unexpected fields')
        name=item['name'];row=p.ids[item['channel_id']]
        if not re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,62}',name) or name.casefold() in names:
            raise ValueError('Duplicate or invalid name')
        names.add(name.casefold())
        if row['Access']!=3 or not row['Active'] or not row['Enable'] or row['ItemType'] not in (2,3,4,5,17,18,19) or row['MathOut'] or row['Math']:
            raise ValueError('Expected active read/write numeric channel without conversion')
        for axis,size in [('left','width'),('top','height')]:
            pos,n=item[axis],item[size]
            if type(pos)!=int or type(n)!=int or min(pos,n-1)<0 or pos+n>root['Client'+size.title()]:
                raise ValueError('Outside form')
        parts.append(_control_record(templates,1 if kind=='button' else 2,item,row))
        result.append(dict(name=name,kind=kind,channel=row['Name'],channel_id=row['ID']))
    raw=data[:-1]+b''.join(parts)+b'\0'
    raw=raw[:18]+struct.pack('<I',len(raw)-22)+raw[22:]
    check=Form(raw)
    added=check.objects[len(f.objects):]
    if len(added)!=len(result):raise ValueError('Invalid number of controls')
    for o,r in zip(added,result):
        if o['name']!=r['name'] or o['props']['Tag']!=r['channel_id'] or o['kind']!=('TslDigitalEdit' if r['kind']=='input' else 'TlcMultiFunctionalButton'):
            raise ValueError('Invalid control')
    return replace_form(p,idx,raw,f.objects+added,output,dict(created=result))



@app.tool()
def configure_archive_copy(path:str,sha256:str,channel_ids:list[int],enabled:bool=True,
                           period_ms:int=1000,good_only:bool=True,strategy:int=0,output:str='')->dict:
    """Архив каналов на копии. Save, SaveRate (мс), SaveOnlyOnGoodQuality, SaveStrategy (код SIMP 0 или 1). Без output только проверка."""
    p=Project(path)
    if p.sha!=sha256 or not channel_ids or len(set(channel_ids))!=len(channel_ids):
        raise ValueError('Check SHA and unique channel IDs')
    if strategy not in (0,1) or not 1000<=period_ms<=86400000:
        raise ValueError('Invalid strategy or period')
    changes=[]
    for cid in channel_ids:
        row=p.ids[cid]
        update=dict(Save=enabled)
        if enabled:
            update.update(SaveRate=period_ms,SaveOnlyOnGoodQuality=good_only,SaveStrategy=strategy)
        before={k:row[k] for k in update}
        changes.append(dict(id=cid,name=row['Name'],before=before,after=update))
        row.update(update)
    result=dict(changes=changes)
    if output:
        body=json.loads(p.body)
        body['passports']=p.rows
        raw=p.prefix+json.dumps(body,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
        result.update(save_sources(p,{p.files[p.index-2]:zlib.compress(raw)},output))
    return result

def _plot(name,rows,left,top,width,height,seconds,maximum,colors,order):
    data=Path(__file__).with_name('trend.msl.bin').read_bytes()
    if hashlib.sha256(data).hexdigest()!='ce7c5d824e3da7848290670f75c44eeccd138607d0c7d1f71b7b202109384fb5':
        raise ValueError('Wrong trend template')
    src=Form(data)
    obj=src.objects[1]
    start,_,ns,ne,end=src.ranges[1]
    patches=[(ns,ne,encoded(6,name)[1:])]
    def change(spans,key,val):
        a,b=spans[key]
        patches.append((a,b,_extended80(val) if data[a]==5 else encoded(data[a],val)))
    for k,v in dict(Left=left,Top=top,Width=width,Height=height,ChannelCountProperty=len(rows),
                    Alias=name,TabOrder=order).items():
        change(obj['spans'],k,v)
    for axis,span in [('XAxisManager',seconds/86400),('YAxisManager',maximum)]:
        item=obj['props'][axis][0]
        spans=src.collections[id(item)]
        change(spans,'Span',span)
        change(spans,'DesiredIncrement',span/6 if axis[0]=='X' else span/5)
        if axis[0]=='X':change(spans,'DateTimeFormat','hh:nn:ss')
    change(obj['spans'],'BaseYAxis.Span',maximum)
    change(obj['spans'],'BaseYAxis.DesiredIncrement',maximum/5)
    a,b=obj['spans']['ChannelManager']
    # Native second pen includes an explicit colour, unlike the default red pen.
    pens=obj['props']['ChannelManager']
    pos=src.collections[id(pens[1])]
    header=b'\x01\x04Name'
    first=pos['Name'][0]-len(header)
    last=src.collections[id(pens[2])]['Name'][0]-len(header)
    if not all(data.startswith(header,i) for i in (first,last)):
        raise ValueError('Unexpected pen encoding')
    parts=[]
    for row,color in zip(rows,colors):
        edits=[]
        for k,x in dict(Tag=row['ID'],Name=row['Name'],TitleText=row['Name'],Color=color).items():
            u,v=pos[k]
            edits.append((u-first,v-first,encoded(4 if k=='Color' else data[u],x)))
        parts.append(rebuild(data[first:last],edits))
    patches.append((a,b,b'\x0e'+b''.join(parts)+b'\0'))
    return rebuild(data[start:end],[(a-start,b-start,x) for a,b,x in patches])

@app.tool()
def create_trend_copy(path:str,sha256:str,form:str,name:str,channel_ids:list[int],
                      left:int,top:int,width:int,height:int,output:str='',seconds:int=300,
                      maximum:float=100,colors:list[str]|None=None,expand_height:bool=False)->dict:
    """Добавить Тренд (Pro) на копию MSL внутри SLZ. 1–8 числовых каналов, окно 30–86400 с, шкала 0..maximum, цвета #RRGGBB. expand_height разрешает увеличить высоту формы."""
    import re
    p=Project(path)
    idx=form_index(p,form)
    f=Form(p.read(idx))
    if p.sha!=sha256 or not re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,47}',name) or any(o['name'].casefold()==name.casefold() for o in f.objects):
        raise ValueError('Check SHA and unique component name')
    if not 1<=len(channel_ids)<=8 or len(set(channel_ids))!=len(channel_ids):
        raise ValueError('Expected 1 to 8 distinct channel IDs')
    rows=[p.ids[c] for c in channel_ids]
    if any(r['ItemType'] not in (2,3,4,5,17,18,19) or not r['Name'] or len(r['Name'].encode('cp1251'))>255 for r in rows):
        raise ValueError('Use named numeric channels')
    if colors is None:
        colors=['#D12D31','#135FC6','#00804A','#843DBB','#DB6900','#008898','#683D27','#303040'][:len(rows)]
    if len(colors)!=len(rows) or any(not re.fullmatch('#[0-9a-fA-F]{6}',c) for c in colors):
        raise ValueError('One #RRGGBB colour per channel')
    palette=[int.from_bytes(bytes.fromhex(c[1:]),'little') for c in colors]
    root=f.objects[0]
    props=root['props']
    if (min(left,top)<0 or width<360 or height<180 or left+width>props['ClientWidth']
        or top+height>32767 or not 30<=seconds<=86400 or not 0<maximum<=1e12):
        raise ValueError('Invalid geometry, X or Y range')
    patches=[]
    if top+height>props['ClientHeight']:
        if not expand_height or props.get('AutoSize') or props.get('FullScreen'):
            raise ValueError('Not enough vertical space')
        delta=top+height-props['ClientHeight']
        for key in ('Height','ClientHeight'):
            a,b=root['spans'][key]
            props[key]+=delta
            patches.append((a,b,encoded(f.data[a],props[key])))
    record=_plot(name,rows,left,top,width,height,seconds,maximum,palette,
                 1+max((o['props'].get('TabOrder',-1) for o in f.objects),default=-1))
    raw=rebuild(f.data,patches)[:-1]+record+b'\0'
    raw=raw[:18]+struct.pack('<I',len(raw)-22)+raw[22:]
    added=Form(raw).objects[-1]
    lines=added['props']['ChannelManager']
    if added['kind']!='TslPlot' or added['name']!=name or [(l['Tag'],l['Name'],l['Color']) for l in lines]!=[(r['ID'],r['Name'],c) for r,c in zip(rows,palette)]:
        raise ValueError('Trend verification failed')
    result=dict(name=name,channels=channel_ids,colors=colors,seconds=seconds,maximum=maximum,
                not_archived=[r['ID'] for r in rows if not r['Save']])
    return replace_form(p,idx,raw,f.objects+[added],output,result)

@app.tool()
def trend_bindings(path:str,form:str)->dict:
    """Линии Тренд (Pro), ID, имена, привязки и параметры архивирования каналов на мнемосхеме."""
    p=Project(path)
    f=Form(p.read(form_index(p,form)))
    plots=[]
    for obj in f.objects:
        if obj['kind']!='TslPlot':
            continue
        props=obj['props']
        pens=[]
        for pen in props.get('ChannelManager',[]):
            cid=pen.get('Tag')
            row=p.ids.get(cid,{})
            pens.append(dict(id=cid,pen=pen.get('Name'),channel=row.get('Name'),
                resolved=bool(row),name_match=bool(row) and pen.get('Name')==row.get('Name'),
                archive={key:row.get(key) for key in ('Save','SaveRate','SaveStrategy','SaveOnlyOnGoodQuality')}))
        plots.append(dict(index=obj['index'],name=obj['name'],lines=pens))
    return dict(sha256=p.sha,plots=plots)

if __name__=='__main__':
    from simplight_reports import register as register_reports
    from report_archive import register as register_archive
    from dgu_audit import register as register_dgu
    register_dgu(app)
    register_archive(app)
    register_reports(app)
    import sys
    if sys.platform=="win32":
        from simplight_win import register
        register(app)
    from simplight_audit import register as register_audit
    register_audit(app)
    from simplight_extra import register as register_extra
    register_extra(app)
    from simplight_ops import register as register_ops
    register_ops(app)
    app.run(transport='stdio')
