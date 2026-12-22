"""Strict reader for verified numeric daily archives from SIMP Light 4.7.9."""
from pathlib import Path
from datetime import date,datetime,timedelta
import struct,math,csv
def read_day(file,day):
    path=Path(file);day=date.fromisoformat(day)
    if path.suffix.lower()!='.db' or not path.stem.isdecimal() or path.stat().st_size>64*1024**2:
        raise ValueError('Expected numeric channel DB up to 64 MiB')
    if all(p.isdecimal() for p in path.parts[-4:-1]) and len(path.parts)>=4:
        y,m,d=map(int,path.parts[-4:-1])
        if day!=date(y,m,d):raise ValueError('Folder date differs')
    data=path.read_bytes()
    if len(data)<882 or data[:8].hex()!='2e2238c8c90e0002':raise ValueError('Unsupported archive header')
    hours=[]
    for hour in range(24):
        offset,lo,hi,avg,n=struct.unpack_from('<QdddI',data,17+36*hour)
        if not offset and n:raise ValueError('Missing hour offset')
        if offset:hours.append((hour,offset,n))
    if (hours and hours[0][1]!=882) or (not hours and len(data)!=882):raise ValueError('Unrecognised archive layout')
    rows=[];markers=[]
    for i,(hour,pos,n) in enumerate(hours):
        end=hours[i+1][1] if i+1<len(hours) else len(data)
        if not pos<=end<=len(data):raise ValueError('Invalid hour index')
        before=len(rows)
        while pos<end:
            if pos+6>end:raise ValueError('Truncated time')
            m,s,ms,q=struct.unpack_from('<BBHH',data,pos)
            stamp=datetime.combine(day,datetime.min.time()).replace(hour=hour,minute=m,second=s,microsecond=ms*1000)
            if q==256:
                markers.append(stamp.isoformat(timespec='milliseconds'));pos+=7
            elif q==2 and pos+14<=end:
                v=struct.unpack_from('<d',data,pos+6)[0]
                if not math.isfinite(v) or rows and rows[-1][0]>stamp:raise ValueError('Bad numeric sequence')
                rows.append((stamp,v));pos+=14
            else:raise ValueError(f'Unverified record type or length at {pos}')
        if pos!=end or len(rows)-before!=n:raise ValueError('Partial or inconsistent archive')
    return rows,markers

def register(app):
    @app.tool()
    def report_archive(file:str,day:str,period_ms:int=1000,begin:str='',end:str='',offset:int=0,limit:int=25,csv_output:str='')->dict:
        """Суточная числовая БД 4.7.9, дата YYYY-MM-DD, местный интервал [begin,end). Диагностика пауз более 1,5 периода, выборка и новый CSV."""
        if min(period_ms,limit)<1 or limit>500 or offset<0:raise ValueError('Invalid period or page')
        rows,markers=read_day(file,day)
        a=datetime.fromisoformat(begin) if begin else datetime.min
        b=datetime.fromisoformat(end) if end else datetime.max
        if a>=b:raise ValueError('Invalid range')
        rows=[(t,v) for t,v in rows if a<=t<b]
        gaps=[];samples=[];last=None;cid=int(Path(file).stem)
        for t,v in rows:
            when=t.isoformat(timespec='milliseconds')
            if last is not None:
                dt=round((t-last).total_seconds()*1000)
                if dt>period_ms*1.5:gaps.append(dict(start=last.isoformat(timespec='milliseconds'),end=when,ms=dt))
            samples.append((when,cid,len(gaps)+1,v));last=t
        if csv_output:
            if Path(csv_output).suffix.lower()!='.csv':raise ValueError('Expected CSV')
            with open(csv_output,'x',encoding='utf-8-sig',newline='') as stream:
                w=csv.writer(stream,delimiter=';');w.writerow(['time','channel_id','segment','value']);w.writerows(samples)
        return dict(id=cid,total=len(rows),gap_count=len(gaps),gaps=gaps[:100],day_markers=markers[:100],
                    fields=['local_time','channel_id','segment','value'],rows=samples[offset:offset+limit])
    @app.tool()
    def report_intervals(directory:str,channel_ids:list[int],begin:str,end:str,seconds:int)->dict:
        """Независимый расчёт первого, последнего, минимума, максимума, среднего и числа значений по интервалам одного дня. Пропуски остаются пустыми."""
        a=datetime.fromisoformat(begin);b=datetime.fromisoformat(end)
        if a.tzinfo or b.tzinfo or not a<b or (b-timedelta(microseconds=1)).date()!=a.date() or seconds<1 or not 1<=len(channel_ids)<=12 or len(set(channel_ids))!=len(channel_ids):
            raise ValueError('One local date and 1–12 distinct IDs required')
        n=math.ceil((b-a).total_seconds()/seconds)
        if n*len(channel_ids)>500:raise ValueError('Select at most 500 interval/channel combinations')
        result=[]
        for cid in channel_ids:
            rows,_=read_day(Path(directory)/f'{cid}.db',a.date().isoformat())
            buckets=[[] for _ in range(n)]
            for t,v in rows:
                if a<=t<b:buckets[(t-a)//timedelta(seconds=seconds)].append(v)
            for i,values in enumerate(buckets):
                x=a+timedelta(seconds=seconds*i)
                result.append(dict(channel=cid,begin=x.isoformat(),end=min(b,x+timedelta(seconds=seconds)).isoformat(),
                                   count=len(values),first=values[0] if values else None,last=values[-1] if values else None,
                                   minimum=min(values,default=None),maximum=max(values,default=None),
                                   mean=math.fsum(values)/len(values) if values else None))
        return dict(rows=result)


    @app.tool()
    def report_counter(root:str,channel_ids:list[int],begin:str,end:str,max_gap_ms:int,edge_ms:int=1000)->dict:
        """Прирост накопительных счётчиков. Каталоги YYYY/MM/DD/ID.db, до 7 суток. Первая точка в пределах допуска после каждой границы. При пропусках, маркерах или снижении нет итога."""
        a,b=map(datetime.fromisoformat,(begin,end))
        if (a.tzinfo or b.tzinfo or not a<b<=a+timedelta(days=7) or not 0<=edge_ms<=max_gap_ms<=86400000
            or edge_ms>=(b-a).total_seconds()*1000 or not 1<=len(channel_ids)<=12 or len(set(channel_ids))!=len(channel_ids)):
            raise ValueError('Check range, tolerances and channels')
        deadline=b+timedelta(milliseconds=edge_ms)
        result=[]
        for cid in channel_ids:
            row=dict(channel=cid,delta=None,issues=[],samples=0,drops=0,max_gap_ms=0)
            result.append(row)
            day=a.date()
            prev=None
            while day<=deadline.date():
                path=Path(root)/day.strftime('%Y/%m/%d')/f'{cid}.db'
                if not path.exists():
                    if not prev or prev[0]<b:row['issues'].append('missing '+day.isoformat())
                else:
                    values,markers=read_day(path,day.isoformat())
                    for stamp,value in values:
                        if stamp<a:continue
                        if stamp>deadline:break
                        if prev:
                            gap=round((stamp-prev[0]).total_seconds()*1000)
                            row['max_gap_ms']=max(gap,row['max_gap_ms'])
                            if gap==0 and value!=prev[1] and 'ambiguous' not in row['issues']:row['issues'].append('ambiguous')
                            if value<prev[1]:
                                row['drops']+=1
                                row.setdefault('first_drop',stamp.isoformat())
                        else:
                            row.update(first=value,first_at=stamp.isoformat())
                            if stamp>a+timedelta(milliseconds=edge_ms):row['issues'].append('late_start')
                        prev=stamp,value
                        row['samples']+=1
                        if stamp>=b:break
                    stop=prev[0] if prev and prev[0]>=b else deadline
                    if any(a<=datetime.fromisoformat(t)<=stop for t in markers):row['issues'].append('marker')
                    if prev and prev[0]>=b:break
                day+=timedelta(days=1)
            if not prev or prev[0]<b:row['issues'].append('no_end')
            else:row.update(last=prev[1],last_at=prev[0].isoformat())
            if row['drops']:row['issues'].append('decrease')
            if row['max_gap_ms']>max_gap_ms:row['issues'].append('gap')
            if not row['issues']:row['delta']=row['last']-row['first']
        return dict(rows=result)
