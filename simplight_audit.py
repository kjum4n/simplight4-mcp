"""Offline diagnostics. No execution of project scripts or network access."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
from pathlib import Path, PureWindowsPath
import json
import re
import struct

from simplight4 import Project, Form, encoded, rebuild, save_sources, form_index
import simplight_reports as reports


def digest(data):
    return sha256(data).hexdigest()


def page(items, offset=0, limit=50):
    if offset < 0 or not 1 <= limit <= 200:
        raise ValueError("offset >= 0, limit 1..200")
    return dict(total=len(items), offset=offset, items=items[offset:offset+limit])


def capacity(p, tag_limit):
    if tag_limit < 0:
        raise ValueError("Provide a positive tag limit or zero for unknown")
    total = len(p.rows)
    virtual = sum(bool(r.get("Virtual")) for r in p.rows)
    return dict(total=total, virtual=virtual, physical=total-virtual,
                limit=tag_limit or None, free=tag_limit-total if tag_limit else None,
                status=("unknown" if not tag_limit else "exceeded" if total > tag_limit else
                        "full" if total == tag_limit else "within"),
                basis="All passport entries. Installed key and runtime behaviour are not checked.")


def license_budget(path: str, tag_limit: int, reserve: int = 0) -> dict:
    """Посчитать аппаратные и виртуальные каналы, превышение заданного лимита и необходимый резерв."""
    if tag_limit <= 0 or not 0 <= reserve <= tag_limit:
        raise ValueError("Invalid limit or reserve")
    p = Project(path)
    return dict(sha256=p.sha, **capacity(p, tag_limit), reserve=reserve,
                reserve_met=len(p.rows)+reserve<=tag_limit,
                available_after_reserve=tag_limit-len(p.rows)-reserve,
                utilization_pct=round(100*len(p.rows)/tag_limit, 2),
                reduce_by=max(0, len(p.rows)+reserve-tag_limit),
                largest_groups=Counter(r.get("Group","") for r in p.rows).most_common(20))


def archive(p, days, bytes_per_point):
    if not 1 <= days <= 3650 or not 1 <= bytes_per_point <= 65536:
        raise ValueError("Check estimate parameters")
    counts = Counter()
    samples = 0
    groups = Counter()
    for r in p.rows:
        if not r.get("Save"):
            continue
        ms = r.get("SaveRate")
        if r.get("SaveStrategy") != 0:
            counts["event_or_other"] += 1
        elif not isinstance(ms, (int,float)) or ms <= 0:
            counts["unknown_rate"] += 1
        else:
            counts["periodic"] += 1
            rate = 86400000 / ms
            samples += rate
            groups[r.get("Group","")] += rate
    return dict(saved=sum(counts.values()), modes=dict(counts), periodic_points_per_day=round(samples),
                periodic_estimate_MiB=round(samples*days*bytes_per_point/2**20, 2),
                days=days, assumed_bytes_per_point=bytes_per_point,
                top_groups_points_per_day=groups.most_common(12),
                excludes="Events, non-periodic strategies, quality gaps, indexes and file overhead")


def archive_budget(path: str, days: int = 30, bytes_per_point: int = 16) -> dict:
    """Оценить объём периодического архива. Размер точки задаётся явно, событийные каналы считаются отдельно."""
    p = Project(path)
    return dict(sha256=p.sha, **archive(p,days,bytes_per_point))


CALL = re.compile(r"""'(?:(?:'')|[^'])*'|"(?:\\.|[^"\\])*"|\b(readvalue|writevalue|getquality|setvirtualchannelquality|logtag)\s*\(\s*""", re.I)
ARG = re.compile(r"""(?:'((?:''|[^'])*)'|"((?:\\.|[^"\\])*)")\s*[,)]""")


def references(code, pascal=True):
    code = reports.comment_free(code, pascal)
    for m in CALL.finditer(code):
        if m[1]:
            a = ARG.match(code,m.end())
            name = None if not a else (a[1] or a[2] or "").replace("''","'")
            yield m[1].lower(), name, code.count("\n",0,m.start())+1


def reachable(edges, seeds):
    seen = set(seeds)
    queue = deque(seen)
    while queue:
        for node in edges.get(queue.popleft(), ()):
            if node not in seen:
                seen.add(node)
                queue.append(node)
    return seen


def bounds(d):
    return tuple(int(d.get(k,0)) for k in ("Left","Top","Width","Height"))


def layout(form, f, minimum):
    x,y,w,h = bounds(f.objects[0]["props"])
    root = f.objects[0]["props"]
    w,h = root.get("ClientWidth",w),root.get("ClientHeight",h)
    rects = []
    for o in f.objects[1:]:
        d = o["props"]
        if not any(s in o["kind"] for s in ("Text","Panel","Indicator","Edit","Button")):
            continue
        x,y,b,c = bounds(d)
        if b <= 0 or c <= 0:
            continue
        if w and h and (x < 0 or y < 0 or x+b > w or y+c > h):
            yield dict(form=form,kind="outside",index=o["index"],box=[x,y,b,c])
        rects.append((x,y,x+b,y+c,o["index"]))
    active = []
    for x,y,r,b,i in sorted(rects):
        active = [a for a in active if a[2]>x]
        for l,t,u,v,j in active:
            dx,dy = min(u,r)-x,min(v,b)-max(t,y)
            if dx>=minimum and dy>=minimum:
                contained = (l<=x and t<=y and u>=r and v>=b) or (l==x and t>=y and u<=r and v<=b)
                yield dict(form=form, kind="layer" if contained else "overlap",
                           indices=[j,i], intersection=[dx,dy])
        active.append((x,y,r,b,i))


def layout_audit(path: str, form: str = "", minimum: int = 3, layers: bool = False,
                 offset: int = 0, limit: int = 50) -> dict:
    """Выход за границы и возможные наложения в пикселях. Вложенные слои по умолчанию пропускаются."""
    p = Project(path)
    if minimum < 1:
        raise ValueError("minimum must be positive")
    forms = [form_index(p,form)] if form else [i for k,i in reports.entries(p,(".msl",))]
    found = [x for i in forms for x in layout(p.files[i-2],Form(p.read(i)),minimum)
             if layers or x["kind"]!="layer"]
    return dict(sha256=p.sha, forms=len(forms), counts=dict(Counter(x["kind"] for x in found)),
                review_only=True, **page(found,offset,limit))


def is_control(o):
    return any(k in o["kind"] for k in ("Button","Edit")) or o["props"].get("Action")=="baWriteChannelValue"


class Audit:
    def __init__(self,p):
        self.p = p
        self.errors, self.dynamic, self.gaps, self.nav, self.layouts = [], [], [], [], []
        self.used, self.forms, self.targets, self.owners = set(),set(),set(),set()
        self.edges, self.scripts, self.controls = defaultdict(set),{},{}
        self.routes, self.settings = {},{}
        self.writes = set()
        self.stats = Counter()
        names = defaultdict(list)
        for r in p.rows:
            names[r["Name"].casefold()].append(r["ID"])
        for key, ids in names.items():
            if len(ids)>1:
                self.errors.append(dict(kind="duplicate_name",ids=ids))
        for i,k in enumerate(p.files,2):
            ext = PureWindowsPath(k).suffix.lower()
            if k.lower().startswith("usersetting\\") and ext in (".json",".ini",".xml"):
                self.settings[k] = digest(p.read(i))
            if ext not in (".pas",".cpp",".msl",".fr3"):
                continue
            try:
                data = p.read(i)
                if ext==".msl":
                    self.form(k,Form(data))
                elif ext==".fr3":
                    self.report(k,data)
                else:
                    self.script(k,data,names)
            except Exception as exc:
                self.errors.append(dict(kind="unparsed",file=k,error=type(exc).__name__))
        for src,dst,idx in self.nav:
            if dst.casefold() not in self.forms:
                self.errors.append(dict(kind="missing_form",form=src,target=dst,index=idx))
        self.hw = {r["ID"] for r in p.rows if not r["Virtual"]}
        reverse = defaultdict(set)
        for src,targets in self.edges.items():
            for dst in targets:
                reverse[dst].add(src)
        self.influence = reachable(reverse,self.hw)
        for key,(cid,signature) in self.controls.items():
            if cid in self.influence:
                self.routes[key] = (cid,signature)

    def binding(self,cid,where,history=False):
        if cid not in self.p.ids:
            self.errors.append(dict(kind="missing_channel",id=cid,source=where))
            return
        self.used.add(cid)
        if history and not self.p.ids[cid].get("Save"):
            self.gaps.append(dict(id=cid,source=where))

    def script(self,k,data,names):
        cid = int(PureWindowsPath(k).stem)
        self.binding(cid,k)
        self.owners.add(cid)
        self.stats["scripts"]+=1
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = data.decode("cp1251")
        sources, writes = {cid}, set()
        for op,name,line in references(text,k.lower().endswith(".pas")):
            if name is None:
                self.dynamic.append(dict(script=cid,operation=op,line=line))
                continue
            ids = names.get(name.casefold(),[])
            if len(ids)!=1:
                self.errors.append(dict(kind="unresolved_script_reference",script=cid,line=line,operation=op))
                continue
            dst=ids[0]
            self.used.add(dst)
            if op=="writevalue":
                writes.add(dst)
                self.writes.add((cid,dst))
            if op in ("readvalue","getquality"):
                sources.add(dst)
        for src in sources:
            self.edges[src].update(writes)
        self.scripts[k]=(cid,digest(data),writes)

    def report(self,k,data):
        self.stats["reports"]+=1
        root = reports.safe_xml(data)
        if re.search(rb"\bwritevalue\s*\(",data,re.I):
            self.errors.append(dict(kind="review_report_script",file=k))
        for ds in root.iter("THistorySet"):
            for col in reports.unpack_columns(ds)[1]:
                for cid in re.findall(r'ChannelID="(-?\d+)"',col):
                    self.binding(int(cid),k,True)
                    self.stats["report_refs"]+=1

    def form(self,k,f):
        name = PureWindowsPath(k).stem
        self.forms.add(name.casefold())
        self.stats["forms"]+=1
        self.stats["objects"]+=len(f.objects)-1
        for issue in layout(k,f,3):
            if issue["kind"]!="layer":
                self.layouts.append(issue)
        for o in f.objects[1:]:
            d=o["props"]
            idx=o["index"]
            where=f"{name}#{idx}"
            cid=d.get("Tag")
            if cid not in (None,-1,0) or cid in self.p.ids:
                self.binding(cid,where,bool(d.get("ShowTrendOnDblClick")))
                self.stats["bindings"]+=1
                if d.get("ShowTrendOnDblClick"):
                    self.stats["double_click_trends"]+=1
            for link in d.get("ChannelLinks",[]):
                if link.get("ChannelID",-1)!=-1:
                    self.binding(link["ChannelID"],where)
            for pen in d.get("ChannelManager",[]):
                tag=pen.get("Tag")
                self.binding(tag,where,True)
                self.stats["plot_lines"]+=1
                if tag in self.p.ids and pen.get("Name")!=self.p.ids[tag]["Name"]:
                    self.errors.append(dict(kind="pen_name",source=where,id=tag))
            for event in d.get("Table.Channels",[]):
                if event.get("ID") not in self.p.ids:
                    self.errors.append(dict(kind="missing_log_source",source=where,id=event.get("ID")))
            if d.get("Action")=="baOpenMnemo":
                dest=[v.split("=",1)[1] for v in d.get("ParameterMap.Strings",[]) if v.startswith("MnemoFileName=")]
                if not dest:
                    self.errors.append(dict(kind="missing_navigation_target",source=where))
                for target in dest:
                    self.nav.append((name,target,idx))
                    self.targets.add(target.casefold())
            if is_control(o) and cid in self.p.ids:
                sig={a:v for a,v in d.items() if a.startswith(("Action","Write","Parameter","ChannelLinks","Tag","Value","Confirm","User"))}
                self.controls[(k,o["name"],o["kind"])]=(cid,digest(repr(sig).encode()))

    def candidates(self):
        return [dict(id=i,name=r["Name"],archived=r.get("Save",False),group=r.get("Group",""))
                for i,r in self.p.ids.items() if r["Virtual"] and i not in self.used]

    def summary(self):
        return dict(sha256=self.p.sha,counts=dict(self.stats),errors=len(self.errors),
                    dynamic_references=len(self.dynamic),archive_warnings=len(self.gaps),
                    layout_candidates=len(self.layouts),virtual_candidates=len(self.candidates()),
                    direct_hardware_scripts=len({a for a,b in self.writes if b in self.hw}),
                    potential_hardware_controls=len(self.routes),navigation_edges=len(self.nav),
                    review_required=bool(self.errors or self.dynamic or self.gaps or self.layouts))


def differences(a,b):
    events=[]
    def add(kind,**kw):
        events.append(dict(kind=kind,**kw))
    for src,dst in sorted(b.writes-a.writes):
        if dst in b.influence:
            add("new_write_path",script=src,target=dst)
    for src,dst in sorted(a.writes-b.writes):
        if dst in a.influence:
            add("removed_write_path",script=src,target=dst)
    for k in sorted(a.routes.keys()|b.routes.keys()):
        if a.routes.get(k)!=b.routes.get(k):
            add("control_changed",form=k[0],component=k[1],
                old=a.routes.get(k,(None,))[0],new=b.routes.get(k,(None,))[0])
    for k in sorted(a.scripts.keys()|b.scripts.keys()):
        if a.scripts.get(k)==b.scripts.get(k):
            continue
        if any(k in s.scripts and (s.scripts[k][0] in s.influence or s.scripts[k][2]&s.influence)
               for s in (a,b)):
            add("upstream_script_changed",file=k)
    for cid in sorted(a.influence | b.influence):
        x,y=a.p.ids.get(cid,{}),b.p.ids.get(cid,{})
        keys=sorted(k for k in x.keys()|y.keys() if x.get(k)!=y.get(k))
        if keys:
            add("channel_changed",id=cid,fields=keys)
    for k in sorted(a.settings.keys()|b.settings.keys()):
        if a.settings.get(k)!=b.settings.get(k):
            add("settings_changed",file=k)
    return events


def write_audit(path: str, baseline: str = "", offset: int = 0, limit: int = 50) -> dict:
    """Статические пути записи из скриптов и элементов. С baseline возвращает изменения, включая косвенные."""
    b=Audit(Project(path))
    a=Audit(Project(baseline)) if baseline else None
    if a:
        items=differences(a,b)
    else:
        items=[dict(kind="script",script=src,target=dst,direct=dst in b.hw)
               for src,dst in sorted(b.writes) if dst in b.influence]
        items += [dict(kind="control",form=k[0],component=k[1],target=v[0],direct=v[0] in b.hw)
                  for k,v in sorted(b.routes.items())]
    direct=lambda obj: {(s,t) for s,t in obj.writes if t in obj.hw}
    return dict(current=b.summary(),baseline=a.summary() if a else None,
                direct_script_pairs=len(direct(b)),
                added_direct_pairs=len(direct(b)-direct(a)) if a else None,
                removed_direct_pairs=len(direct(a)-direct(b)) if a else None,
                categories=dict(Counter(x["kind"] for x in items)),**page(items,offset,limit),
                scope="Potential static dependencies, including disabled scripts. Dynamic calls and external code need review.")


def project_audit(path: str, tag_limit: int = 0, baseline: str = "", output: str = "") -> dict:
    """Комплексная проверка SLZ, необязательное сравнение с исходником. Полный отчёт только в новый локальный JSON."""
    a=Audit(Project(path))
    budget=capacity(a.p,tag_limit)
    result=dict(**a.summary(),capacity=budget,archive=archive(a.p,30,16))
    changes=[]
    if baseline:
        old=Audit(Project(baseline))
        changes=differences(old,a)
        result.update(baseline=old.summary(),write_related_changes=len(changes))
        result["review_required"] |= old.summary()["review_required"] or bool(changes)
    result["review_required"] |= budget["status"] in ("exceeded","unknown")
    result["scope"]="Static review only. No hardware or license query. Candidates can be intentional."
    sections=dict(errors=a.errors,dynamic=a.dynamic,archive_gaps=a.gaps,layout=a.layouts,
                  navigation=a.nav,no_inbound=sorted(a.forms-a.targets),
                  virtual_review=a.candidates(),changes=changes)
    result["examples"]={k:v[:4] for k,v in sections.items()}
    if output:
        dest=Path(output)
        if dest.suffix.lower()!=".json":
            raise ValueError("Expected new JSON path")
        with dest.open("x",encoding="utf-8") as out:
            json.dump(dict(summary=result,details=sections),out,ensure_ascii=False,indent=2)
        result["output"]=str(dest.resolve())
    return result


def channel_review(path: str, section: str = "virtual", offset: int = 0, limit: int = 50) -> dict:
    """virtual — кандидаты без явных ссылок, dynamic — динамические вызовы, errors — ссылки, archive — пробелы. Без удаления."""
    a=Audit(Project(path))
    items={"virtual":a.candidates(),"dynamic":a.dynamic,"errors":a.errors,"archive":a.gaps}
    if section not in items:
        raise ValueError("Unknown section")
    return dict(sha256=a.p.sha,section=section,**page(items[section],offset,limit),
                caution="Event lists, expressions, dynamic references and external clients may use these channels.")


def navigation_audit(path: str, start: str = "") -> dict:
    """Граф переходов baOpenMnemo. start — имя файла .msl для проверки достижимости по кнопкам."""
    a=Audit(Project(path))
    graph=defaultdict(set)
    for src,dst,_ in a.nav:
        graph[src.casefold()].add(dst.casefold())
    missing=None
    if start:
        root=PureWindowsPath(a.p.files[form_index(a.p,start)-2]).stem.casefold()
        missing=sorted(a.forms-reachable(graph,{root}))
    return dict(sha256=a.p.sha,edges=a.nav,unreachable_from_start=missing,
                no_inbound=sorted(a.forms-a.targets),errors=a.errors,
                caution="Manual opening, autorun and scripts are not button links.")


def style_copy(path: str, sha256: str, form: str, indices: list[int],
               changes: dict, output: str = "") -> dict:
    """Пакетное оформление текстовых полей без изменения команд. Без output только просмотр, иначе новый SLZ."""
    p=Project(path)
    if p.sha!=sha256 or not indices or len(indices)!=len(set(indices)) or not changes:
        raise ValueError("Check source SHA, unique indices and style")
    if any(type(i)!=int or i<1 for i in indices):
        raise ValueError("Expected positive object indices")
    for k,v in changes.items():
        if k=="Font.Height" and type(v) is int and -100<=v<=-6:
            continue
        if k=="Font.Name" and isinstance(v,str) and v.isprintable() and 1<=len(v)<=64:
            continue
        raise ValueError("Only Font.Name and Font.Height (-100..-6)")
    i=form_index(p,form)
    key=p.files[i-2]
    f=Form(p.read(i))
    patches=[]
    for idx in indices:
        if idx>=len(f.objects):
            raise ValueError("Index out of range")
        obj=f.objects[idx]
        if obj["kind"] not in ("TslSimpleText","TslSimplePanel"):
            raise ValueError("Only text and panel components")
        props=obj["props"]
        for k,v in changes.items():
            if k not in obj["spans"] or any(x.get("PropertyName")==k and x.get("ChannelID",-1)!=-1 for x in props.get("ChannelLinks",[])):
                raise ValueError("Missing or dynamically bound property")
            if props[k]!=v:
                x,y=obj["spans"][k]
                patches.append((x,y,encoded(f.data[x],v)))
                props[k]=v
    if not patches:
        raise ValueError("No changes")
    data=rebuild(f.data,patches)
    data=data[:18]+struct.pack("<I",len(data)-22)+data[22:]
    check=Form(data)
    for obj in f.objects+check.objects:
        obj.pop("spans",None)
    if check.objects!=f.objects:
        raise ValueError("Unexpected component changes")
    result=dict(source_sha256=p.sha,form=key,indices=indices,properties=len(patches),preview=not output)
    if output:
        result.update(save_sources(p,{key:data},output))
    return result


def read_log(path):
    f=Path(path)
    if f.suffix.lower() not in (".txt",".log",".tsv",".csv") or f.stat().st_size>32*1024**2:
        raise ValueError("Expected a text log up to 32 MiB")
    raw=f.read_bytes()
    if raw.startswith((b"\xff\xfe",b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig")


def monitor_log_audit(path: str) -> dict:
    """Разбор временных отметок тестового наблюдателя Monitor.exe. Отделяет явную остановку от выхода без отметки."""
    runs=[]
    run=None
    for line in read_log(path).splitlines():
        pid=re.match(r"(\S+)\s+pid\s+(\d+)",line,re.I)
        if pid:
            run=dict(pid=int(pid[2]),start=pid[1],stop_requested=False,access_violation=False,exit_code=None)
            runs.append(run)
        if run is None:
            continue
        if re.search(r"requested stop|stop requested",line,re.I):
            run["stop_requested"]=True
        if re.search(r"EAccessViolation|Access violation|0xc0000005|\bAV tid\b",line,re.I):
            run["access_violation"]=True
        if "EOperationCancelled" in line:
            run["operation_cancelled"]=True
        exit_match=re.search(r"\bexit (-?\d+) (?:elapsed|seconds) ([\d.]+)",line)
        if exit_match:
            run.update(exit_code=int(exit_match[1]),seconds=round(float(exit_match[2]),3))
    return dict(runs=runs,without_stop_marker=sum(r["exit_code"] is not None and not r["stop_requested"] for r in runs),
                note="No stop marker does not establish a crash or licensing cause.")


def modbus_trace_audit(path: str) -> dict:
    """Разбор TSV имитатора без подключения. Формат time phase endpoint unit function pdu_hex. Значения записи не выводятся."""
    counts=Counter()
    targets=Counter()
    ignored=0
    for line in read_log(path).splitlines():
        fields=line.split()
        if len(fields)!=6:
            ignored+=1
            continue
        _,phase,dev,unit,fc,raw=fields
        try:
            pdu=bytes.fromhex(raw)
            code=int(fc)
            if len(pdu)<5 or pdu[0]!=code or not 0<=int(unit)<=255:
                raise ValueError()
        except ValueError:
            ignored+=1
            continue
        if code in (1,2,3,4):
            kind="read"
        elif code in (5,6,15,16,22,23):
            kind="write"
            start=5 if code==23 else 1
            if len(pdu)<start+2:
                ignored+=1
                continue
            targets[(phase,dev,unit,code,int.from_bytes(pdu[start:start+2],"big"))]+=1
        else:
            kind="other"
        counts[kind]+=1
    return dict(counts=dict(counts),ignored_lines=ignored,write_targets=[
        dict(phase=p,endpoint=d,unit=u,function=f,address=a,count=n)
        for (p,d,u,f,a),n in targets.most_common(200)],distinct_targets=len(targets))


def alarm_sequence_audit(path: str) -> dict:
    """Проверить тестовый CSV time_s,condition,state,delay_s. Состояния normal, pending, active, bad."""
    import csv
    import math
    import io
    rows=csv.DictReader(io.StringIO(read_log(path)))
    if not {"time_s","condition","state","delay_s"}<=set(rows.fieldnames or []):
        raise ValueError("Missing CSV columns")
    last={}
    pending={}
    active=set()
    triggered=set()
    cleared=set()
    issues=[]
    for line,r in enumerate(rows,2):
        key=r["condition"]
        t,delay=float(r["time_s"]),float(r["delay_s"])
        s=r["state"]
        if not key or not math.isfinite(t) or not math.isfinite(delay) or delay<0 or t<last.get(key,0) or s not in ("normal","pending","active","bad"):
            raise ValueError(f"Invalid event at line {line}")
        last[key]=t
        if s=="pending":
            if key in active:
                issues.append(dict(line=line,kind="pending_while_active"))
            pending.setdefault(key,t)
        elif s=="active":
            if key not in active:
                if delay and key not in pending:
                    issues.append(dict(line=line,kind="missing_pending"))
                elif t-pending.get(key,t)+1e-6<delay:
                    issues.append(dict(line=line,kind="early"))
                triggered.add(key)
                active.add(key)
            pending.pop(key,None)
        else:
            pending.pop(key,None)
            if s=="normal" and key in active:
                cleared.add(key)
                active.remove(key)
    return dict(conditions=len(last),triggered=len(triggered),cleared=len(cleared),
                not_triggered=sorted(last.keys()-triggered),still_active=sorted(active),
                pending=sorted(pending),issues=page(issues))


TOOLS=(project_audit,license_budget,archive_budget,write_audit,channel_review,navigation_audit,
       layout_audit,style_copy,monitor_log_audit,modbus_trace_audit,alarm_sequence_audit)


def register(app):
    for tool in TOOLS:
        app.tool()(tool)
