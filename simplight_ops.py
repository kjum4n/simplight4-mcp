"""Offline, copy-only maintenance and report checks. No registry writes or device access."""
from collections import Counter
from datetime import datetime, timedelta
import configparser
import hashlib
import io
import json
import math
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import stat
import struct
import tempfile
from xml.etree import ElementTree as ET
import zipfile

from simplight4 import Project
from simplight_audit import page
from simplight_extra import number
from simplight_reports import check_document
from report_archive import read_day


def _plain(p):
    st = p.lstat()
    if (stat.S_ISLNK(st.st_mode) or getattr(st, 'st_file_attributes', 0) & 1024
            or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode))):
        raise ValueError('Links and special files are not supported')
    return p


def _root(path):
    p = Path(path).absolute()
    if not path or not p.is_dir() or p == p.parent or '..' in p.parts:
        raise ValueError('Expected an existing non-root directory')
    for parent in [p, *p.parents]:
        _plain(parent)
    return p.resolve()


def _sha(p):
    with _plain(p).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def _key(s):
    p = PureWindowsPath(s)
    if not p.parts or p.anchor or '..' in p.parts or ':' in s or any(
            t.endswith((' ', '.')) or re.fullmatch(r'(?i)(CON|AUX|NUL|PRN|COM[1-9]|LPT[1-9])', t.split('.')[0]) for t in p.parts):
        raise ValueError('Invalid relative path')
    return p.as_posix()


def _files(root, skip=()):
    def fail(e):
        raise e
    for base, dirs, names in os.walk(root, onerror=fail):
        if Path(base) == root:
            dirs[:] = [d for d in dirs if d.lower() not in skip]
        for d in dirs:
            _plain(Path(base)/d)
        for name in names:
            p = _plain(Path(base)/name)
            yield _key(p.relative_to(root).as_posix()), p


def _config(n):
    return n == 'passport.slpz' or n.startswith(('forms/', 'internaltag/', 'usersetting/', 'reports/templates/'))


def project_fingerprint(directory: str, candidates: list[str], offset: int = 0, limit: int = 50) -> dict:
    """Compare installed configuration with 1..12 SLZ files. Attribute version-specific files, ignoring runtime history."""
    root = _root(directory)
    if not 1 <= len(candidates) <= 12 or not (root/'Passport.slpz').is_file():
        raise ValueError('Select a project and 1..12 SLZ candidates')
    local = {}
    for n, p in _files(root, ('backup', 'data', 'monitor', 'library', 'licence', 'webclient')):
        k = n.lower()
        if _config(k):
            if k in local:
                raise ValueError('Duplicate configuration path')
            local[k] = _sha(p)
    refs, scores = [], []
    for path in candidates:
        proj = Project(path)
        ref = {}
        for i, name in enumerate(proj.files, 2):
            k = _key(name).lower()
            if _config(k):
                if k in ref:
                    raise ValueError('Duplicate SLZ path')
                ref[k] = hashlib.sha256(proj.read(i)).hexdigest()
        refs.append(ref)
        missing = len(ref.keys() - local.keys())
        extra = len(local.keys() - ref.keys())
        changed = sum(ref[k] != local[k] for k in ref.keys() & local.keys())
        scores.append(dict(index=len(refs)-1, name=Path(path).name, sha256=proj.sha,
                           channels=len(proj.rows), missing=missing, extra=extra, changed=changed,
                           exact=not (missing or extra or changed)))
    diffs = []
    unique = Counter()
    for k in sorted(set(local).union(*refs)):
        owners = [i for i, r in enumerate(refs) if k in local and local[k] == r.get(k)]
        if len(owners) != len(refs):
            diffs.append(dict(file=k, present=k in local, matches=owners))
            if len(owners) == 1:
                unique[owners[0]] += 1
    return dict(candidates=scores, unique_matches={str(i):n for i,n in unique.items()}, mixed_evidence=len(unique)>1,
                **page(diffs, offset, limit))


def public_settings_audit(directory: str, project: str = '') -> dict:
    """Read shared SIMP INI files. Flag missing or external recent forms separately from runtime paths. No setting values returned."""
    root = _root(directory)
    ref = _root(project) if project else None
    findings, checked = [], []
    for f in sorted(root.iterdir()):
        if f.suffix.lower() != '.ini':
            continue
        _plain(f)
        if f.stat().st_size > 2**20:
            raise ValueError('INI too large')
        raw = f.read_bytes()
        parser = configparser.RawConfigParser(strict=False)
        try:
            try:
                text = raw.decode('utf-16' if raw.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig')
            except UnicodeError:
                text = raw.decode('cp1251')
            parser.read_string(text)
        except (configparser.Error, UnicodeError):
            findings.append(dict(file=f.name, issue='invalid_ini'))
            continue
        checked.append(f.name)
        for section in parser.sections():
            for key, val in parser.items(section):
                recent = section.lower() in ('reopen','recent','recentfiles','mru')
                val = val.strip('" ')
                if not (recent or key.endswith(('folder','path','directory'))) or not val:
                    continue
                p = Path(val)
                if val.startswith(('\\\\','//')) or not p.is_absolute():
                    issue = 'not_probed'
                elif ref and not p.resolve().is_relative_to(ref):
                    issue = 'outside_project'
                elif not p.exists():
                    issue = 'missing'
                else:
                    continue
                findings.append(dict(file=f.name, key=key, recent=recent, issue=issue))
    return dict(checked=checked, total=len(findings), issues=findings[:200])


def _snapshot(root):
    return {n: _sha(p) for n, p in _files(root)}


def _copy(root, destination, expected, patches=None):
    dest = Path(destination).absolute()
    parent = _root(str(dest.parent))
    dest = parent/dest.name
    if not destination or dest.exists() or dest.is_symlink() or dest.resolve().is_relative_to(root):
        raise ValueError('Use a new directory outside the source')
    if shutil.disk_usage(parent).free < sum((root/n).stat().st_size for n in expected):
        raise ValueError('Insufficient free space')
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        stage = Path(tmp)/'stage'
        shutil.copytree(root, stage, symlinks=True)
        if _snapshot(stage) != expected:
            raise ValueError('Copy mismatch')
        final = expected.copy()
        for n, data in (patches or {}).items():
            target = stage/n
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                target.unlink()
            with target.open('xb') as stream:
                stream.write(data)
            final[n] = hashlib.sha256(data).hexdigest()
        if _snapshot(stage) != final or _snapshot(root) != expected:
            raise ValueError('Source changed or verification failed')
        if dest.exists() or dest.is_symlink():
            raise FileExistsError(dest)
        stage.rename(dest)
    return dict(directory=str(dest), files=len(final), verified=True)


def archive_backup(data_directory: str, destination: str = '', confirm: bool = False) -> dict:
    """Preview or copy a stopped Data tree to a new folder and verify SHA-256. Never overwrites a backup."""
    root = _root(data_directory)
    if not (root/'Tags').is_dir():
        raise ValueError('Expected Data with Tags')
    if not confirm:
        sizes = [p.stat().st_size for _, p in _files(root)]
        return dict(preview=True, files=len(sizes), bytes=sum(sizes))
    return _copy(root, destination, _snapshot(root))


def safe_deploy(directory: str, patch_zip: str, destination: str = '', plan_sha256: str = '') -> dict:
    """Preview a report patch ZIP (manifest.json + files/). Repeat with returned plan hash to stage a verified sibling copy. Rollback keeps original intact."""
    root = _root(directory)
    if not (root/'Passport.slpz').is_file() or not destination:
        raise ValueError('Specify source project and a new destination')
    dest = Path(destination).absolute()
    if dest.exists() or dest.resolve().is_relative_to(root):
        raise ValueError('New destination outside project required')
    if Path(patch_zip).stat().st_size > 32*1024**2:
        raise ValueError('Patch too large')
    raw = Path(patch_zip).read_bytes()
    source = _snapshot(root)
    patch = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        if sum(i.file_size for i in z.infolist()) > 64*1024**2 or len(set(z.namelist())) != len(z.namelist()):
            raise ValueError('Invalid package')
        items = json.loads(z.read('manifest.json'))
        if not isinstance(items, list) or not 1 <= len(items) <= 128:
            raise ValueError('Expected 1..128 manifest entries')
        for row in items:
            n = _key(row['path'])
            if not re.fullmatch(r'(?:Forms/[^/]+\.msl|Reports/Templates/(?:[^/]+/)*[^/]+\.(?:fr3|sl)|InternalTag/Script/\d+\.(?:pas|cpp))', n):
                raise ValueError('Unsupported patch target')
            if n.lower() in {x.lower() for x in patch} or any(
                    x.lower()==n.lower() and x!=n for x in source):
                raise ValueError('Duplicate or ambiguous path')
            old = row.get('old')
            if not isinstance(old, list) or row.get('add') is not (n not in source) or (n in source and source[n] not in old):
                raise ValueError('Base mismatch: '+n)
            data = z.read('files/'+n)
            if hashlib.sha256(data).hexdigest() != row['sha']:
                raise ValueError('Patch checksum mismatch: '+n)
            patch[n] = data
    plan = hashlib.sha256(json.dumps([str(root), str(dest), source, hashlib.sha256(raw).hexdigest()],
                                     sort_keys=True).encode()).hexdigest()
    if not plan_sha256:
        return dict(preview=True, targets=list(patch), plan_sha256=plan)
    if plan_sha256 != plan:
        raise ValueError('Stale preview')
    return _copy(root, destination, source, patch)



def _range(begin, end, ids):
    a,b = datetime.fromisoformat(begin), datetime.fromisoformat(end)
    if a.tzinfo or b.tzinfo or not a < b <= a+timedelta(days=366):
        raise ValueError('Use local times, up to 366 days')
    if not ids or len(set(ids)) != len(ids) or any(i < 0 for i in ids):
        raise ValueError('Expected distinct numeric channel IDs')
    days = ((b-timedelta(microseconds=1)).date()-a.date()).days+1
    if days*len(ids)>4096:
        raise ValueError('Limit of 4096 channel-days')
    return a,b


def _days(root, cid, a, b):
    day = a.replace(hour=0,minute=0,second=0,microsecond=0)
    while day < b:
        f = root/day.strftime('%Y/%m/%d')/f'{cid}.db'
        try:
            for parent in f.relative_to(root).parents:
                _plain(root/parent)
            rows, markers = read_day(_plain(f), day.date().isoformat())
            state = 'ok' if rows else 'empty'
        except FileNotFoundError:
            rows, markers, state = [], [], 'missing'
        except (OSError, ValueError, struct.error, OverflowError):
            rows, markers, state = [], [], 'unreadable'
        yield day.date().isoformat(), state, [(t,v) for t,v in rows if a<=t<b], len(markers)
        day += timedelta(days=1)


def archive_integrity(tags_directory: str, channel_ids: list[int], begin: str, end: str,
                      expected_seconds: float = 0) -> dict:
    """Check actual numeric samples in Tags/YYYY/MM/DD for [begin,end). Use expected_seconds=0 for change-only tags."""
    root = _root(tags_directory)
    a,b = _range(begin,end,channel_ids)
    if not math.isfinite(expected_seconds) or expected_seconds<0:
        raise ValueError('Invalid period')
    result = []
    for cid in channel_ids:
        first = last = None
        count = markers = gaps = 0
        longest = 0
        problems = {}
        for day,state,rows,n in _days(root,cid,a,b):
            markers += n
            if state!='ok':
                problems[day]=state
            for t,_ in rows:
                delay=(t-(last or a)).total_seconds()
                longest=max(longest,delay)
                gaps+=int(expected_seconds>0 and delay>expected_seconds*1.5)
                first=first or t
                last=t
                count+=1
        tail=(b-(last or a)).total_seconds()
        gaps+=int(expected_seconds>0 and tail>expected_seconds*1.5)
        result.append(dict(channel_id=cid, samples=count, day_markers=markers, days_with_issues=problems,
                           first=first and first.isoformat(), last=last and last.isoformat(),
                           largest_spacing_seconds=max(longest,tail), gaps=gaps if expected_seconds else None))
    return dict(channels=result)


def report_boundary_audit(tags_directory: str, channel_ids: list[int], boundary: str,
                          window_seconds: int = 43200, tolerance_seconds: int = 60) -> dict:
    """Find first available reading at or after a local ISO boundary. Explicitly flag delayed and missing values."""
    if not 1<=window_seconds<=86400 or tolerance_seconds<0:
        raise ValueError('Bad window or tolerance')
    b=datetime.fromisoformat(boundary)+timedelta(seconds=window_seconds)
    a,b=_range(boundary,b.isoformat(),channel_ids)
    root=_root(tags_directory)
    result=[]
    for cid in channel_ids:
        state='missing'
        record=dict(channel_id=cid,value=None,actual=None,delay_seconds=None)
        for day,status,rows,_ in _days(root,cid,a,b):
            if status=='unreadable':
                state='unreadable'
                break
            if rows:
                t,v=rows[0]
                delta=(t-a).total_seconds()
                state='late' if delta>tolerance_seconds else 'ok'
                record.update(actual=t.isoformat(),value=v,delay_seconds=delta)
                break
        result.append(dict(record,status=state))
    return dict(boundary=a.isoformat(), channels=result)


def _book(path):
    p=Path(path)
    if p.stat().st_size>25*1024**2:
        raise ValueError('Workbook too large')
    data=p.read_bytes()
    if data.startswith(b'%PDF'):
        raise ValueError('PDF content instead of XLSX')
    if not zipfile.is_zipfile(io.BytesIO(data)):
        raise ValueError('Not a ZIP workbook')
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if not {'xl/workbook.xml','xl/_rels/workbook.xml.rels','[Content_Types].xml'}.issubset(z.namelist()):
            raise ValueError('Missing workbook parts')
    check_document(data,'.xlsx')
    return data


def _sheets(data, names):
    from python_calamine import CalamineWorkbook
    result={}
    with CalamineWorkbook.from_filelike(io.BytesIO(data)) as book:
        for name in names:
            tab=book.get_sheet_by_name(name)
            end=tab.end
            if end and (end[0]+1)*(end[1]+1)>2000000:
                raise ValueError('Worksheet too large')
            result[name]=tab.to_python(skip_empty_area=False)
    return result


def _cell(sheets, ref):
    name,address=ref.rsplit('!',1)
    match=re.fullmatch(r'([A-Z]{1,3})([1-9]\d{0,6})',address.upper())
    if not match:
        raise ValueError('Expected Sheet!A1')
    col=0
    for ch in match[1]:
        col=col*26+ord(ch)-64
    row=int(match[2])
    rows=sheets[name]
    return rows[row-1][col-1] if row<=len(rows) and col<=len(rows[row-1]) else None


def report_reconcile(report: str, mappings: list[dict], dispatcher: str = '', tags_directory: str = '',
                     tolerance: float = 0.01, tolerance_seconds: int = 60) -> dict:
    """Compare numeric cells. Each rule has report='Sheet!A1' and either dispatcher='Sheet!B1' or channel_id and boundary. Blank never equals zero."""
    if not 1<=len(mappings)<=500 or tolerance<0 or not math.isfinite(tolerance):
        raise ValueError('Invalid rule count or tolerance')
    left=_sheets(_book(report),{r['report'].rsplit('!',1)[0] for r in mappings})
    names={r['dispatcher'].rsplit('!',1)[0] for r in mappings if 'dispatcher' in r}
    right=_sheets(_book(dispatcher),names) if names else {}
    comparisons=[]
    for rule in mappings:
        actual=_cell(left,rule['report'])
        info={}
        if 'dispatcher' in rule:
            if 'channel_id' in rule:
                raise ValueError('Use one comparison source per rule')
            expected=_cell(right,rule['dispatcher'])
        else:
            info=report_boundary_audit(tags_directory,[int(rule['channel_id'])],rule['boundary'],
                int(rule.get('window_seconds',43200)),tolerance_seconds)['channels'][0]
            expected=info['value']
        delta=None
        if actual in (None,'') or expected in (None,''):
            status='missing'
        else:
            try:
                delta=number(actual)-number(expected)
                if not math.isfinite(delta):
                    raise ValueError
                status='match' if abs(delta)<=tolerance else 'mismatch'
            except ValueError:
                status='non_numeric'
                delta=None
        if info.get('status','ok')!='ok':
            status=info['status']
        comparisons.append(dict(cell=rule['report'],target=rule.get('dispatcher'),status=status,
                                difference=delta,archive=info))
    return dict(counts=dict(Counter(x['status'] for x in comparisons)),checks=comparisons)


def excel_export_audit(path: str, required_cells: list[str] | None = None,
                       headers: dict[str,str] | None = None, offset: int = 0, limit: int = 50) -> dict:
    """Validate XLSX content, required Sheet!A1 cells, labels and probable clipping. Width checks are estimates."""
    try:
        data=_book(path)
    except (ValueError,zipfile.BadZipFile) as exc:
        return dict(valid=False, reason=str(exc))
    issues=[]
    headers=headers or {}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        def xml(n):
            raw=z.read(n)
            if b'<!DOCTYPE' in raw.upper():
                raise ValueError('DTD not supported')
            return ET.fromstring(raw)
        rel={r.get('Id'):r.get('Target') for r in xml('xl/_rels/workbook.xml.rels')}
        sheets={}
        for sh in xml('xl/workbook.xml').findall('{*}sheets/{*}sheet'):
            name=sh.get('name')
            target=rel[next(v for k,v in sh.attrib.items() if k.endswith('}id'))]
            sheets[name]=target.lstrip('/') if target.startswith('/') else 'xl/'+target
        for name,target in sheets.items():
            table=_sheets(data,[name])
            sheet=xml(target)
            widths={}
            for col in sheet.findall('{*}cols/{*}col'):
                for i in range(int(col.get('min')),min(int(col.get('max')),16384)+1):
                    widths[i]=float(col.get('width','8.43'))
            merged={m.get('ref').split(':')[0] for m in sheet.findall('{*}mergeCells/{*}mergeCell')}
            for cell in sheet.iterfind('{*}sheetData/{*}row/{*}c'):
                addr=cell.get('r')
                if not addr or addr in merged:
                    continue
                ref=name+'!'+addr
                if cell.get('t')=='e':
                    issues.append(dict(cell=ref,kind='excel_error'))
                    continue
                value=_cell(table,ref)
                if value in (None,''):
                    continue
                col=0
                for ch in re.match('[A-Z]+',addr)[0]:
                    col=col*26+ord(ch)-64
                if max(map(len,str(value).split('\n')))>widths.get(col,8.43)+1:
                    issues.append(dict(cell=ref,kind='check_width'))
            for ref in set(required_cells or [])|set(headers):
                if ref.rsplit('!',1)[0]!=name:
                    continue
                value=_cell(table,ref)
                if value in (None,''):
                    issues.append(dict(cell=ref,kind='blank'))
                elif ref in headers and str(value).strip()!=headers[ref].strip():
                    issues.append(dict(cell=ref,kind='header_mismatch'))
    for ref in set(required_cells or [])|set(headers):
        if ref.rsplit('!',1)[0] not in sheets:
            issues.append(dict(cell=ref,kind='missing_sheet'))
    return dict(valid=True,sheets=list(sheets),counts=dict(Counter(x['kind'] for x in issues)),
                **page(issues,offset,limit))


TOOLS=(project_fingerprint,public_settings_audit,archive_integrity,archive_backup,safe_deploy,
       report_boundary_audit,report_reconcile,excel_export_audit)


def register(app):
    for fn in TOOLS:
        app.tool()(fn)
