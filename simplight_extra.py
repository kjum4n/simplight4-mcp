"""Offline diagnostics and copy-only changes for SIMP Light 4."""
import configparser
import csv
import io
import math
import os
import re
import struct
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path, PureWindowsPath

import simplight_audit as audit
import simplight_reports as reports
from simplight4 import Project, Form, encoded, rebuild, save_sources, form_index


def decode(data):
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        return data.decode('utf-16')
    try:
        return data.decode('utf-8-sig')
    except UnicodeDecodeError:
        return data.decode('cp1251')


def timestamp(s):
    if isinstance(s, datetime):
        return s
    s = str(s).strip()
    if re.match(r'^\d\d\.\d\d\.\d{4}', s):
        s = s[6:10]+'-'+s[3:5]+'-'+s[:2]+s[10:]
    s = re.sub(r'([T ])(\d):', r'\g<1>0\2:', s)
    t = datetime.fromisoformat(s)
    if t.tzinfo:
        raise ValueError('Use local timestamps without offset')
    return t


def number(s):
    x = float(str(s).replace(',', '.').replace('\xa0', '').replace(' ', ''))
    if not math.isfinite(x):
        raise ValueError('Non-finite number')
    return x


METRICS = ('PrivateMiB VirtualMiB WorkingMiB GDI USER FreeLow2GMiB LargestFreeMiB FreeBlocks '
           'ReservedMiB CommittedMiB MappedMiB ImagesMiB Handles Threads AvailableMiB CommitFreeMiB '
           'LogBytes DebugChars DebugTextMiB LargestPrivateRegionMiB').split()


def monitor_memory_audit(csv_path: str, offset: int = 0, limit: int = 20) -> dict:
    """CSV SIMP-space/diag. Дельты, пики, рост в минуту и крупнейший скачок по сеансам. Причину утечки не устанавливает."""
    path = Path(csv_path)
    if path.stat().st_size > 64*1024**2:
        raise ValueError('CSV exceeds 64 MiB')
    text = decode(path.read_bytes())
    reader = csv.DictReader(io.StringIO(text), delimiter=';' if ';' in text.partition('\n')[0] else ',')
    if not {'LocalTime', 'Process', 'PID'} <= set(reader.fieldnames or []) or not set(METRICS).intersection(reader.fieldnames):
        raise ValueError('Expected LocalTime, Process, PID and diagnostic metrics')
    groups = defaultdict(list)
    skipped = invalid = 0
    for row in reader:
        try:
            t = timestamp(row['LocalTime'])
            pid = int(row['PID'])
        except (TypeError, ValueError):
            skipped += 1
            continue
        vals = {}
        for k in METRICS:
            if row.get(k):
                try:
                    x = number(row[k])
                    if x < 0:
                        raise ValueError()
                    vals[k] = x
                except ValueError:
                    invalid += 1
        groups[row['Process'], pid, row.get('Started')].append((t, vals))
    sessions = []
    for (name, pid, start), rows in groups.items():
        rows.sort(key=lambda r: r[0])
        metrics = {}
        for k in METRICS:
            points = [(t, v[k]) for t, v in rows if k in v]
            if not points:
                continue
            a, b = points[0], points[-1]
            minutes = (b[0]-a[0]).total_seconds()/60
            delta = b[1]-a[1]
            jump, when = max(((y[1]-x[1], y[0]) for x, y in zip(points, points[1:])), default=(0, None))
            metrics[k] = dict(samples=len(points), first=a[1], last=b[1], delta=round(delta, 4),
                              minimum=min(v for _, v in points), peak=max(v for _, v in points),
                              per_minute=round(delta/minutes, 4) if minutes else None,
                              largest_rise=round(max(0, jump), 4), rise_at=str(when) if jump > 0 else None)
        sessions.append(dict(process=name, pid=pid, started=start, samples=len(rows),
                             begin=str(rows[0][0]), end=str(rows[-1][0]), metrics=metrics))
    return dict(skipped_rows=skipped, invalid_samples=invalid, **audit.page(sessions, offset, limit))


def debug_log_audit(path: str, csv_path: str = '') -> dict:
    """Проверить Monitor.DebugInfo в SLZ и динамику отладочного текста по CSV без вывода содержимого логов."""
    p = Project(path)
    flags = []
    for i, name in enumerate(p.files, 2):
        if name.replace('/', '\\').casefold() == 'usersetting\\setting.ini':
            ini = configparser.ConfigParser(interpolation=None, strict=False)
            try:
                ini.read_string(decode(p.read(i)))
                section = next((s for s in ini.sections() if s.casefold() == 'monitor'), 'Monitor')
                flags.append(ini.getboolean(section, 'DebugInfo', fallback=None))
            except (ValueError, configparser.Error):
                flags.append(None)
    result = dict(sha256=p.sha, debug_enabled=flags[0] if len(flags) == 1 else None, settings_files=len(flags))
    if csv_path:
        info = monitor_memory_audit(csv_path, limit=200)
        for row in info['items']:
            row['metrics'] = {k: v for k, v in row['metrics'].items() if k in ('DebugChars','DebugTextMiB','LogBytes')}
            row['growing'] = [k for k, v in row['metrics'].items() if v['delta'] > 0]
        result['diagnostics'] = info
    return result


def deployment_audit(path: str, directory: str, offset: int = 0, limit: int = 50) -> dict:
    """Сверить SLZ с распакованной папкой по относительным путям и байтам. Дополнительные файлы могут быть штатными."""
    p = Project(path)
    root = Path(directory)
    if not root.is_dir():
        raise ValueError('Expected existing project directory')
    found = {}
    issues = []

    def fail(exc):
        raise exc

    for base, dirs, files in os.walk(root, onerror=fail):
        for name in dirs[:] + files:
            f = Path(base)/name
            rel = str(PureWindowsPath(f.relative_to(root)))
            if f.is_symlink() or os.path.isjunction(f):
                issues.append(dict(file=rel, kind='link_skipped'))
                if name in dirs:
                    dirs.remove(name)
            elif name in files:
                if rel.casefold() in found:
                    raise ValueError('Ambiguous file names')
                found[rel.casefold()] = (rel, f)
    same = 0
    for i, name in enumerate(p.files, 2):
        item = found.pop(str(PureWindowsPath(name)).casefold(), None)
        if item is None:
            issues.append(dict(file=name, kind='missing'))
        else:
            data = p.read(i)
            f = item[1]
            if f.stat().st_size != len(data) or data != f.read_bytes():
                issues.append(dict(file=name, kind='changed'))
            else:
                same += 1
    issues.extend(dict(file=name, kind='extra') for name, _ in sorted(found.values()))
    return dict(sha256=p.sha, identical=same, categories=dict(Counter(i['kind'] for i in issues)),
                **audit.page(issues, offset, limit))


def script_performance_audit(path: str, offset: int = 0, limit: int = 50) -> dict:
    """Эвристика по коду и периоду канала. Не измеряет время исполнения и не учитывает ветвление."""
    p = Project(path)
    rows = []
    for i, name in enumerate(p.files, 2):
        ext = PureWindowsPath(name).suffix.lower()
        if ext not in ('.pas', '.cpp'):
            continue
        stem = PureWindowsPath(name).stem
        r = p.ids.get(int(stem), {}) if stem.isdecimal() else {}
        code = reports.comment_free(decode(p.read(i)), ext == '.pas')
        code = re.sub(r"""'(?:''|[^'])*'|"(?:\\.|[^"\\])*" """.strip(), ' ', code)
        counts = Counter(x.lower() for x in re.findall(
            r'\b(?:for|while|repeat|sleep|CreateObject|CreateOleObject|LoadFromFile|SaveToFile|'
            r'WriteValue|ReadValue|ShowMessage|\w*(?:History|Report|Mail|Archive|SQL|FileStream)\w*)\b', code, re.I))
        ms = r.get('UpdateRate')
        enabled = all(r.get(k) for k in ('Active', 'Enable', 'ScriptEnable'))
        rows.append(dict(file=name, enabled=enabled, period_ms=ms, operations=dict(counts),
                         estimated_calls_per_minute=round(60000/ms, 3) if enabled and ms and ms > 0 else None))
    rows.sort(key=lambda x: (bool(x['operations']), x['estimated_calls_per_minute'] or 0), reverse=True)
    return audit.page(rows, offset, limit)


def release_check(path: str, tag_limit: int, baseline: str = '', reserve: int = 0) -> dict:
    """Статическая проверка копии перед испытанием. Лимит, ссылки, архив, компоновка, отладка, изменения путей записи."""
    current = audit.Audit(Project(path))
    budget = audit.license_budget(path, tag_limit, reserve)
    debug = debug_log_audit(path)
    if current.p.sha != budget['sha256'] or debug['sha256'] != current.p.sha:
        raise ValueError('Source changed')
    old = audit.Audit(Project(baseline)) if baseline else None
    changes = audit.differences(old, current) if old else []
    summary = current.summary()
    return dict(summary=summary, budget=budget, debug=debug, baseline=old.p.sha if old else None,
                changes=dict(Counter(c['kind'] for c in changes)) if old else None,
                review_required=bool(summary['review_required'] or not budget['reserve_met'] or
                                     debug['debug_enabled'] is not False or not old or changes),
                scope='Static inspection only. No runtime or equipment test.')


def patch_form(f, changes):
    patches = []
    for i, values in changes.items():
        obj = f.objects[i]
        for key, v in values.items():
            if type(v) is not int or not -32768 <= v <= 32767:
                raise ValueError('Invalid coordinate')
            if key in obj['spans']:
                a, b = obj['spans'][key]
                patches.append((a, b, encoded(f.data[a], v)))
            elif i == 0 and key == 'MonitorIndex':
                pos = f.ranges[1][0]-1 if len(f.objects)>1 else f.ranges[0][-1]-2
                patches.append((pos, pos, bytes([len(key)])+key.encode()+encoded(2, v)))
            else:
                raise ValueError('No stored property '+key)
            obj['props'][key] = v
    data = rebuild(f.data, patches)
    data = data[:18]+struct.pack('<I', len(data)-22)+data[22:]
    def state(form):
        return [{k:v for k,v in obj.items() if k != 'spans'} for obj in form.objects]
    if state(Form(data)) != state(f):
        raise ValueError('Form verification failed')
    return data


def monitor_layout(path: str, placements: list[dict], sha256: str = '', output: str = '') -> dict:
    """Размещение форм. Пример [{"form":"Lab.msl","monitor":1,"left":0,"top":0}]. Индекс SIMP, не номер Windows. Без output только просмотр."""
    p = Project(path)
    if output and sha256 != p.sha:
        raise ValueError('Source changed')
    edits, preview = {}, []
    for entry in placements:
        if set(entry)-{'form','monitor','left','top'} or not 1 <= entry['monitor'] <= 32:
            raise ValueError('Check placement keys and monitor index')
        idx = form_index(p, entry['form'])
        name = p.files[idx-2]
        if name in edits:
            raise ValueError('Repeated form')
        f = Form(p.read(idx))
        props = f.objects[0]['props']
        new = {'MonitorIndex':entry['monitor']}
        new.update({k.title():entry[k] for k in ('left','top') if k in entry})
        preview.append(dict(form=name, before={k:props.get(k) for k in new}, after=new))
        edits[name] = patch_form(f, {0:new})
    result = dict(source_sha256=p.sha, placements=preview)
    if output and edits:
        result.update(save_sources(p, edits, output))
    return result


def indicator_alignment(path: str, form: str, pairs: list[list[int]] | None = None,
                        sha256: str = '', output: str = '', offset: int = 0, limit: int = 50) -> dict:
    """Найти смещение соседних полей по вертикали. Правка только явных пар [индекс подписи, индекс значения], с SHA и новым output."""
    p = Project(path)
    if output and (not pairs or sha256 != p.sha):
        raise ValueError('Explicit pairs and matching SHA required')
    idx = form_index(p, form)
    f = Form(p.read(idx))
    def candidates(value):
        return {o['index']:o for o in f.objects if o['kind']=='TslSimpleText'
                and bool(o['props'].get('ShowVal')) == value
                and all(type(o['props'].get(k)) is int for k in ('Left','Top','Width','Height'))}
    labels, fields = candidates(False), candidates(True)
    def nearby():
        by_parent = defaultdict(list)
        for j, o in fields.items():
            by_parent[o['parent']].append(j)
        for i, label in labels.items():
            a = label['props']
            for j in by_parent[label['parent']]:
                b = fields[j]['props']
                gap = b['Left']-a['Left']-a['Width']
                if -2 <= gap <= 8 and abs(a['Top']-b['Top']) <= 8:
                    yield i, j
    edits, rows = {}, []
    for i, j in (nearby() if pairs is None else pairs):
        if i not in labels or j not in fields or labels[i]['parent'] != fields[j]['parent']:
            raise ValueError('Expected sibling text label and value')
        a, b = labels[i]['props'], fields[j]['props']
        y = a['Top']+(a['Height']-b['Height'])//2
        if y == b['Top']:
            continue
        rows.append(dict(label=i, value=j, before=b['Top'], after=y))
        if pairs is not None:
            if j in edits or abs(y-b['Top']) > 32 or y < 0:
                raise ValueError('Repeated field or excessive displacement')
            edits[j] = {'Top':y}
    result = dict(source_sha256=p.sha, **audit.page(rows, offset, limit))
    if output and edits:
        result.update(save_sources(p, {p.files[idx-2]:patch_form(f, edits)}, output))
    return result


def report_rolling(path: str, sha256: str, new_name: str, channel_ids: list[int], hours: int = 12,
                   seconds: int = 3600, at: str = '', full_hours: bool = True, output: str = '',
                   labels: list[str] | None = None) -> dict:
    """Создать копию с отчётом за последние N часов на момент вызова MCP. Границы фиксируются в FR3. at — местное время ISO."""
    if not 1 <= hours <= 24*93 or seconds < 1 or hours*3600 % seconds:
        raise ValueError('Use 1–2232 hours and a step dividing the period')
    end = timestamp(at) if at else datetime.now().replace(microsecond=0)
    if full_hours:
        end = end.replace(minute=0, second=0, microsecond=0)
    begin = end-timedelta(hours=hours)
    result = reports.create_history_report_copy(path, sha256, new_name, new_name, channel_ids,
                                                begin.isoformat(), end.isoformat(), seconds, output, labels)
    result.update(begin=begin.isoformat(), end=end.isoformat(), intervals=hours*3600//seconds,
                  fixed_at_generation=True)
    return result


def report_validation(path: str, checks: list[dict], tolerance: float = 0.01,
                      offset: int = 0, limit: int = 50) -> dict:
    """Проверить XLSX. checks: [{sheet, first_row, last_row, time_col, step_seconds, value_cols, total_row}]. Нумерация от 1, время и итоги необязательны."""
    from python_calamine import CalamineWorkbook
    if not checks or tolerance < 0 or Path(path).stat().st_size > 25*1024**2:
        raise ValueError('Check workbook size, rules and tolerance')
    data = Path(path).read_bytes()
    reports.check_document(data, '.xlsx')
    issues, zeros = [], []
    with CalamineWorkbook.from_filelike(io.BytesIO(data)) as book:
        names = book.sheet_names
        for rule in checks:
            sheet = rule['sheet']
            if sheet not in names:
                issues.append(dict(sheet=sheet, kind='missing_sheet'))
                continue
            tab = book.get_sheet_by_name(sheet)
            if tab.end and (tab.end[0]+1)*(tab.end[1]+1)>2000000:
                raise ValueError('Sheet too large')
            rows = tab.to_python(skip_empty_area=False)
            first, last = rule['first_row'], rule['last_row']
            cols, tc, total = rule['value_cols'], rule.get('time_col'), rule.get('total_row')
            if (not cols or not 1 <= first <= last <= 100000 or min(cols)<1 or
                (tc is not None and (tc<1 or rule['step_seconds']<=0)) or
                (total is not None and total<=last) or (last-first+1)*len(cols)>500000):
                raise ValueError('Invalid range')
            def cell(r, c):
                return rows[r-1][c-1] if r<=len(rows) and c<=len(rows[r-1]) else None
            def issue(r, c, kind):
                issues.append(dict(sheet=sheet, row=r, column=c, kind=kind))
            prev = None
            sums, counts = Counter(), Counter()
            for r in range(first, last+1):
                if tc:
                    try:
                        raw = cell(r, tc)
                        parts = re.split(r'\s+[—–-]\s+', raw) if isinstance(raw,str) else [raw]
                        t = timestamp(parts[0])
                        step = timedelta(seconds=rule['step_seconds'])
                        if prev and t-prev != step:
                            issue(r, tc, 'time_gap_or_duplicate')
                        prev = t
                        if len(parts)>1 and timestamp(parts[1])-t != step:
                            issue(r, tc, 'interval_length')
                    except ValueError:
                        issue(r, tc, 'invalid_time')
                        prev = None
                for c in cols:
                    x = cell(r,c)
                    try:
                        sums[c] += number(x)
                        counts[c] += 1
                    except ValueError:
                        issue(r, c, 'empty' if x in (None,'') else 'not_numeric')
            for c in cols:
                if counts[c] != last-first+1:
                    continue
                if all(number(cell(r,c)) == 0 for r in range(first,last+1)):
                    zeros.append(dict(sheet=sheet, column=c, first_row=first, last_row=last))
                if total:
                    try:
                        if abs(sums[c]-number(cell(total,c))) > tolerance+1e-9:
                            issue(total,c,'total_mismatch')
                    except ValueError:
                        issue(total,c,'invalid_total')
    return dict(sheets=names, all_zero_ranges=zeros, categories=dict(Counter(i['kind'] for i in issues)),
                **audit.page(issues,offset,limit))


TOOLS = (monitor_memory_audit, debug_log_audit, deployment_audit, script_performance_audit,
         release_check, monitor_layout, indicator_alignment, report_rolling, report_validation)


def register(app):
    for fn in TOOLS:
        app.tool()(fn)
