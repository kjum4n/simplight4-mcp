"""Targeted Win32 bridge for SIMP Light 4 on Windows."""
import ctypes, hashlib, time
from pathlib import Path
import psutil, win32gui as gui, win32process, win32con as wc

BIN=Path(r'C:\Program Files (x86)\SimpLight')
def windows(pid, parent=None):
    result=[]
    def add(h,_):
        if gui.IsWindowVisible(h) and win32process.GetWindowThreadProcessId(h)[1]==pid:
            result.append(h)
        return True
    if parent is None:
        gui.EnumWindows(add,None)
    else:
        gui.EnumChildWindows(parent,add,None)
    return result

def process(pid,exe):
    proc=psutil.Process(pid)
    if Path(proc.exe()).resolve()!=(BIN/exe).resolve():
        raise ValueError('Unexpected process')
    return proc

def describe(h):
    return dict(handle=h,title=gui.GetWindowText(h),kind=gui.GetClassName(h),
                enabled=bool(gui.IsWindowEnabled(h)),rect=list(gui.GetWindowRect(h)))

def inventory(exe):
    result=[]
    for proc in psutil.process_iter(['name']):
        if proc.info['name']==exe:
            process(proc.pid,exe)
            result.append(dict(pid=proc.pid,windows=[describe(h) for h in windows(proc.pid)]))
    return result

def check_dialog(pid,path,sha256):
    p=process(pid,'ProjectManager.exe')
    args=p.cmdline()
    f=Path(path).resolve(strict=True)
    if f.suffix.lower()!='.slz' or len(args)!=2 or Path(args[1]).resolve()!=f:
        raise ValueError('ProjectManager must have this SLZ as its only argument')
    dialog,=[h for h in windows(pid) if gui.GetWindowText(h)=='Внимание' and gui.IsWindowEnabled(h)]
    children=windows(pid,dialog)
    if not any(gui.GetWindowText(h).strip()=='Заменить текущий проект?' for h in children):
        raise ValueError('Replacement question was not found')
    button,=[h for h in children if gui.GetClassName(h) in ('Button','TButton','TBitBtn')
             and gui.GetWindowText(h).replace('&','').strip().upper() in ('OK','ОК')
             and gui.IsWindowEnabled(h)]
    if any(proc.info['name'] in ('Designer.exe','OPCManager.exe','Monitor.exe') for proc in psutil.process_iter(['name'])):
        raise ValueError('Close the editors and monitor')
    with f.open('rb') as stream:
        if hashlib.file_digest(stream,'sha256').hexdigest()!=sha256:
            raise ValueError('Archive hash differs')
    return dialog,button

def register(app):
    # Keep the process handle to distinguish a normal exit from a vanished
    # window. Never relaunch a stopped Monitor automatically.
    import threading
    launch_lock=threading.Lock()
    run={}
    def launched(pid):
        proc=run.get('proc')
        if proc is None or proc.pid!=pid or proc.poll() is not None:
            raise ValueError('Use monitor_start_lab in this MCP session')
        return process(pid,'Monitor.exe')

    @app.tool()
    def simplight_windows()->dict:
        """Окна штатного диспетчера проектов и редактора мнемосхем SIMP Light."""
        return dict(manager=inventory('ProjectManager.exe'),designer=inventory('Designer.exe'),channels=inventory('OPCManager.exe'))

    @app.tool()
    def confirm_test_import(pid:int,path:str,sha256:str,confirm:bool=False)->dict:
        """Проверить окно замены проекта в SIMP Light. Подтверждение только для LabWrite или LabReport. Только при явном разрешении замены текущей копии передайте confirm=true. Проверить завершение отдельно."""
        dialog,button=check_dialog(pid,path,sha256)
        if confirm:
            if sha256 not in LAB_HASHES.values():
                raise ValueError('Confirmation requires a bundled lab')
            if (dialog,button)!=check_dialog(pid,path,sha256):
                raise ValueError('Dialog changed')
            gui.PostMessage(button,wc.BM_CLICK,0,0)
        return dict(pid=pid,archive=path,click_sent=confirm)

    @app.tool()
    def designer_view(pid:int,handle:int)->dict:
        """Структура видимых элементов окна Designer.exe без изменения проекта."""
        process(pid,'Designer.exe')
        if handle not in windows(pid):
            raise ValueError('Not a Designer window')
        return dict(window=describe(handle),children=[describe(h) for h in windows(pid,handle)][:350])

    @app.tool()
    def designer_screenshot(pid:int,handle:int):
        """Снимок одного видимого окна Designer.exe для проверки отображения мнемосхемы."""
        return capture(pid,handle,'Designer.exe')

    @app.tool()
    def channel_editor_screenshot(pid:int,handle:int):
        """Снимок видимого окна конфигуратора каналов SIMP Light."""
        return capture(pid,handle,'OPCManager.exe')

    def capture(pid,handle,exe):
        from mcp.types import ImageContent
        from PIL import ImageGrab
        import io,base64
        process(pid,exe)
        if handle not in windows(pid) or gui.IsIconic(handle):
            raise ValueError('Expected visible Designer window')
        context=ctypes.windll.user32.SetThreadDpiAwarenessContext
        context.restype=ctypes.c_void_p
        old=context(ctypes.c_void_p(-4))
        try:
            im=ImageGrab.grab(window=handle)
        finally:
            if old:
                context(ctypes.c_void_p(old))
        buf=io.BytesIO()
        im.save(buf,format='PNG')
        return ImageContent(type='image',mime_type='image/png',data=base64.b64encode(buf.getvalue()).decode('ascii'))

    @app.tool()
    def lab_servers(action:str='status',word100:int=1234,word101:int=5678,ua_value:float=42.75,writes:bool=False)->dict:
        """Локальный стенд. Для теста записи запускайте start с writes=true. start, status, set, stop. Меняет только имитатор 127.0.0.1. Запуск через текущую сессию MCP."""
        import subprocess,sys,json,tempfile,os
        task=Path(__file__).resolve().parent/'.lab'
        task.mkdir(parents=True,exist_ok=True)
        script=Path(__file__).with_name('loopback_servers.py').resolve()
        if not (0<=word100<=65535 and 0<=word101<=65535 and 0<=ua_value<=100):
            raise ValueError('Invalid test values')
        def owners():
            result=[]
            for proc in psutil.process_iter(['name','cmdline']):
                args=proc.info.get('cmdline') or []
                if proc.info['name'] in ('python.exe','pythonw.exe') and any(
                    str(a).replace(chr(92),'/').endswith('/loopback_servers.py') for a in args):
                    try:
                        if any((Path(proc.cwd())/a).resolve()==script for a in args if a.endswith('loopback_servers.py')):
                            result.append(proc.pid)
                    except (psutil.Error,OSError):
                        pass
            return result
        running=owners()
        if action=='start' and running and any(('--writes' in psutil.Process(i).cmdline())!=writes for i in running):
            raise ValueError('Stop existing servers before changing write mode')
        if action=='start' and not running:
            (task/'stop').unlink(missing_ok=True)
            (task/'values.json').write_text(json.dumps([word100,word101,ua_value]),encoding='utf8')
            with (task/'server.log').open('wb') as log,(task/'err.log').open('wb') as err:
                child=subprocess.Popen([sys.executable,str(script),str(task)]+(['--writes'] if writes else []),stdin=subprocess.DEVNULL,
                    stdout=log,stderr=err,creationflags=subprocess.CREATE_NO_WINDOW)
            for _ in range(60):
                if child.poll() is not None:
                    raise RuntimeError('Loopback server startup failed. Check ports and err.log')
                if 'READY' in (task/'server.log').read_text(errors='replace'):
                    break
                time.sleep(.2)
            else:
                raise RuntimeError('Server startup timeout')
        if action=="set" or (action=="start" and running):
            if not owners():
                raise RuntimeError('Start lab servers first')
            with tempfile.NamedTemporaryFile('w',dir=task,delete=False) as f:
                json.dump([word100,word101,ua_value],f)
            os.replace(f.name,task/'values.json')
            time.sleep(.5)
        elif action=='stop':
            (task/'stop').touch()
            for _ in range(30):
                if not owners():break
                time.sleep(.2)
        elif action not in ('status','start'):
            raise ValueError('Unknown server action')
        path=task/'server.log'
        return dict(processes=owners(),recent=path.read_text(errors='replace').splitlines()[-5:] if path.exists() else [])

    @app.tool()
    def monitor_status()->dict:
        """Окна и процессы SIMP Monitor без запуска и команд оборудованию."""
        return dict(monitors=inventory('Monitor.exe'),lab_match=lab_matches())

    @app.tool()
    def monitor_start_lab(background:bool=False)->dict:
        """Запуск на изолированном стенде. background=true подтверждает только уведомление о часовом режиме, ждёт схему и сворачивает приложение."""
        import subprocess
        with launch_lock:
            if not lab_matches():
                raise ValueError('Active project does not match an isolated lab')
            for name in ('Monitor.exe','Designer.exe','ProjectManager.exe','OPCManager.exe'):
                if inventory(name):
                    raise ValueError('Already running: '+name)
            proc=subprocess.Popen([str(BIN/'Monitor.exe')],cwd=BIN,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            run.update(proc=proc,close_requested=False,notice=False)
            if not background:
                time.sleep(1)
            else:
                deadline=time.monotonic()+30
                while time.monotonic()<deadline:
                    if proc.poll() is not None:
                        raise RuntimeError(f'Monitor exited during startup ({proc.returncode})')
                    if _dialogs(proc.pid):
                        if run['notice']:
                            raise RuntimeError('Additional dialog, inspect monitor_status')
                        run['notice']=monitor_lab_notice(proc.pid)['acknowledged']
                        continue
                    ws=windows(proc.pid)
                    apps=[h for h in ws if gui.GetClassName(h)=='TApplication']
                    if (len(apps)==1 and any(gui.GetClassName(h)=='TSimpMonitorMainForm' and gui.IsWindowEnabled(h) for h in ws)
                        and any(gui.GetClassName(h)=='TslMnemoForm' and gui.GetWindowText(h)=='MCP_Loopback' for h in ws)):
                        gui.ShowWindow(apps[0],wc.SW_MINIMIZE)
                        # Check beyond the observed 2–9 s early-exit window.
                        try:
                            rc=proc.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            pass
                        else:
                            raise RuntimeError(f'Monitor PID {proc.pid} exited during background check (code {rc})')
                        if not gui.IsIconic(apps[0]) or _dialogs(proc.pid):
                            raise RuntimeError('Monitor is running but not ready in background, inspect monitor_status')
                        break
                    time.sleep(.2)
                else:
                    raise RuntimeError('Startup timed out, check existing process before retry')
            if proc.poll() is not None:
                raise RuntimeError(f'Monitor exited during startup ({proc.returncode})')
            return dict(pid=proc.pid,monitors=inventory('Monitor.exe'),background=background,notice_acknowledged=run['notice'])

    @app.tool()
    def monitor_lab_health()->dict:
        """Проверить процесс, свёрнутое окно, архивы и локальные серверы. Код выхода доступен в запустившей сессии MCP."""
        if not lab_matches():
            raise ValueError('Not an isolated project')
        with launch_lock:
            proc=run.get('proc')
            last=None if proc is None else dict(pid=proc.pid,exit_code=proc.poll(),close_requested=run['close_requested'])
        monitors=inventory('Monitor.exe')
        for m in monitors:
            m['age_seconds']=round(time.time()-process(m['pid'],'Monitor.exe').create_time(),1)
            m['minimized']=any(w['kind']=='TApplication' and gui.IsIconic(w['handle']) for w in m['windows'])
        base=Path('C:/slProject/Data/Tags')/time.strftime('%Y/%m/%d')
        return dict(monitors=monitors,last_launch=last,archive_bytes={p.stem:p.stat().st_size for p in base.glob('*.db') if p.stem.isdecimal()},
                    servers=lab_servers())

    @app.tool()
    def monitor_lab_report(pid:int)->dict:
        """Один запрос XLSX. Снимок трёх каналов LabReport."""
        from simplight_reports import check_document
        from python_calamine import CalamineWorkbook
        import io
        launched(pid)
        base=Path('C:/slProject')
        if not clean_match('Report'):
            raise ValueError('Expected LabReport')
        form,=[w for w in windows(pid) if gui.GetClassName(w)=='TslMnemoForm' and gui.GetWindowText(w)=='MCP_Loopback']
        from simplight4 import Project, Form
        project=Project(Path(__file__).with_name('LabReport.slz'))
        if project.sha!=LAB_HASHES['Report']:raise ValueError('Report fixture changed')
        controls=Form(project.read(project.files.index('Forms\\MCP_Loopback.msl')+2)).objects
        button,=[o['props'] for o in controls if o['props'].get('Action')=='baGenerateReport']
        root_props=controls[0]['props']
        size=(root_props['ClientWidth'],root_props['ClientHeight'])
        x=button['Left']+button['Width']//2
        y=button['Top']+button['Height']//2
        if _dialogs(pid) or not gui.IsWindowEnabled(form) or gui.GetClientRect(form)[2:]!=size:
            raise ValueError('Unexpected layout or dialog')
        root=base/'Reports'/'Generated'
        if root.resolve()!=root:raise ValueError('Unexpected output location')
        files=lambda:set(root.glob('Отчет_MCP_Snapshot_*.xlsx'))
        old=files()
        if not clean_match('Report'):raise ValueError('Lab changed')
        for m,b in [(wc.WM_LBUTTONDOWN,1),(wc.WM_LBUTTONUP,0)]:
            gui.PostMessage(form,m,b,x+(y<<16))
        for _ in range(60):
            time.sleep(.25)
            new=files()-old
            if len(new)>1:raise ValueError('Multiple files generated')
            if new:
                file,=new
                try:
                    data=file.read_bytes()
                    check_document(data,'.xlsx')
                    with CalamineWorkbook.from_filelike(io.BytesIO(data)) as book:
                        rows=book.get_sheet_by_index(0).to_python()
                    result={}
                    for cid in map(str,project.ids):
                        for line in rows:
                            vals=list(dict.fromkeys(str(v) for v in line if v!=''))
                            if len(vals)==3 and vals[0]==cid:result[vals[1]]=vals[2]
                    if set(result)=={'MCP.Word100','MCP.Word101','MCP.UA.TestValue'}:
                        return dict(path=str(file),sha256=hashlib.sha256(data).hexdigest(),values=result)
                except (OSError,ValueError):continue
        raise ValueError('No verified report, inspect Generated before retry')


    @app.tool()
    def monitor_picture(pid:int,handle:int):
        """Снимок указанного видимого окна SIMP Light Monitor."""
        return capture(pid,handle,'Monitor.exe')

    @app.tool()
    def monitor_window(pid:int,handle:int,action:str)->dict:
        """restore, minimize или close для главного окна Монитора стенда. Не обходит подтверждение выхода."""
        launched(pid)
        if not lab_matches() or handle not in windows(pid):
            raise ValueError('Expected a lab window')
        if action in ('restore','minimize'):
            gui.ShowWindow(handle,wc.SW_RESTORE if action=='restore' else wc.SW_MINIMIZE)
        elif action=='close' and lab_matches() and gui.GetClassName(handle) in ('TmainForm','TMainForm','TSimpMonitorMainForm','TApplication'):
            gui.PostMessage(handle,wc.WM_CLOSE,0,0)
            if run.get('proc') and run['proc'].pid==pid:
                run['close_requested']=True
        else:
            raise ValueError('Unsupported action or not the test project')
        time.sleep(.4)
        return dict(monitors=inventory('Monitor.exe'))

    @app.tool()
    def monitor_lab_notice(pid:int)->dict:
        """Закрыть только уведомление о часовом режиме разработчика на стенде."""
        launched(pid)
        if not lab_matches():
            raise ValueError('Not a lab project')
        ds=_dialogs(pid)
        if not ds:
            return dict(acknowledged=False)
        d,=ds
        children=windows(pid,d)
        message=' '.join(' '.join(gui.GetWindowText(c).split()) for c in children if gui.GetClassName(c)=='Static').strip()
        if gui.GetWindowText(d)!='СИМП ЛАЙТ Монитор' or message!='Лицензия не найдена. Монитор работает в режиме разработчика. Приложение будет закрыто через 1 час.':
            raise ValueError('Unexpected dialog')
        _answer(pid,d,('OK','ОК'),notice=True)
        return dict(acknowledged=True,limit_minutes=60)

    @app.tool()
    def monitor_lab_input(pid:int,channel:str,value:str,method:str='enter',confirm:bool=False)->dict:
        """Один ввод в LabWrite через Enter или ok. confirm=true разрешает одну запись. Результат сверять с сервером."""
        import win32api as api
        from decimal import Decimal
        import re
        channels=('MCP.Word100','MCP.Word101','MCP.UA.TestValue')
        col=channels.index(channel)
        if method not in ('enter','ok') or not re.fullmatch(r'[0-9]{1,5}([.,][0-9]{1,2})?' if col==2 else r'[0-9]{1,5}',value):
            raise ValueError('Invalid input')
        number=Decimal(value.replace(',','.'))
        if number>(100 if col==2 else 65535):
            raise ValueError('Outside test range')
        launched(pid)
        if not clean_match('Write'):
            raise ValueError('Not LabWrite')
        if not confirm:
            return dict(submitted=False,channel=channel,method=method,value=value)
        if not any('--writes' in psutil.Process(p).cmdline() for p in lab_servers()['processes']):
            raise RuntimeError('Start writable loopback servers first')
        form,=[w for w in windows(pid) if gui.GetClassName(w)=='TslMnemoForm' and gui.GetWindowText(w)=='MCP_Loopback']
        edits=sorted([w for w in windows(pid,form) if gui.GetClassName(w)=='TslEdit'],key=lambda w:gui.GetWindowRect(w)[0])
        if len(edits)!=3 or _dialogs(pid) or not gui.IsWindowEnabled(form):
            raise RuntimeError('Check form and pending dialogs')
        edit=edits[col]
        parent=gui.GetParent(edit)
        if gui.GetClassName(parent)!='TslDigitalEdit':
            raise RuntimeError('Unknown control')
        if not clean_match('Write'):raise RuntimeError('Lab changed')
        _activate(form)
        old=api.GetCursorPos()
        try:
            _click_visible(edit,form)
            _focused(edit,form)
            gui.SendMessage(edit,wc.EM_SETSEL,0,-1)
            for char in value.replace('.',','):
                gui.SendMessage(edit,wc.WM_CHAR,ord(char),0)
            time.sleep(.15)
            buf=ctypes.create_unicode_buffer(64)
            ctypes.windll.user32.SendMessageW(edit,wc.WM_GETTEXT,len(buf),buf)
            if Decimal(buf.value.replace(',','.'))!=number or _dialogs(pid):
                raise RuntimeError('Value not verified')
            _focused(edit,form)
            if method=='enter':
                if any(api.GetAsyncKeyState(k)&0x8000 for k in (13,16,17,18,91,92)):
                    raise RuntimeError('Keyboard busy')
                api.keybd_event(13,28,0,0)
                api.keybd_event(13,28,wc.KEYEVENTF_KEYUP,0)
            else:
                _click_visible(parent,form,right=True)
            for _ in range(40):
                time.sleep(.05)
                if _dialogs(pid):break
            d,=_dialogs(pid)
            children=windows(pid,d)
            if gui.GetWindowText(d)!='Внимание!' or not any(gui.GetClassName(c)=='Static' and gui.GetWindowText(c)=='Записать значение в '+channel+'?' for c in children):
                raise RuntimeError('Unexpected prompt, no confirmation sent')
            launched(pid)
            if not clean_match('Write'):raise RuntimeError('Lab changed')
            _answer(pid,d,('Да',))
            return dict(submitted=True,channel=channel,value=value,method=method,confirmations=1)
        finally:
            api.SetCursorPos(old)

def _dialogs(pid):
    return [w for w in windows(pid) if gui.GetClassName(w)=='#32770']

def _activate(w):
    if gui.GetForegroundWindow()!=w:
        try:gui.SetForegroundWindow(w)
        except gui.error:gui.ShowWindow(w,wc.SW_RESTORE)
        time.sleep(.35)
    if gui.GetForegroundWindow()!=w:
        raise RuntimeError('Monitor not in foreground')

def _click_visible(w,form,right=False):
    import win32api as api
    _,_,width,height=gui.GetClientRect(w)
    pos=gui.ClientToScreen(w,(width-height//2 if right else width//2,height//2))
    api.SetCursorPos(pos)
    time.sleep(.15)
    if gui.GetForegroundWindow()!=form or gui.WindowFromPoint(pos)!=w or api.GetCursorPos()!=pos:
        raise RuntimeError('Field covered or focus lost')
    api.mouse_event(wc.MOUSEEVENTF_LEFTDOWN,0,0,0,0)
    api.mouse_event(wc.MOUSEEVENTF_LEFTUP,0,0,0,0)
    time.sleep(.25)

class _Info(ctypes.Structure):
    _fields_=[('cb',ctypes.c_uint),('flags',ctypes.c_uint)]+[(k,ctypes.c_void_p) for k in ('active','focus','capture','menu','movesize','caret')]+[('rect',ctypes.c_long*4)]

def _focused(edit,form):
    info=_Info()
    info.cb=ctypes.sizeof(info)
    if not ctypes.windll.user32.GetGUIThreadInfo(0,ctypes.byref(info)) or info.focus!=edit or info.active!=form:
        raise RuntimeError('Wrong focus')

def _answer(pid,d,labels,notice=False):
    button,=[c for c in windows(pid,d) if gui.GetClassName(c)=='Button' and gui.GetWindowText(c) in labels]
    if not notice:
        _activate(d)
    if _dialogs(pid)!=[d] or not gui.IsWindowEnabled(button):
        raise RuntimeError('Dialog changed')
    if notice:
        # Only the exact developer-mode notice validated by monitor_lab_notice.
        ident=gui.GetDlgCtrlID(button)
        if ident not in (1,2) or gui.GetParent(button)!=d:
            raise RuntimeError('Unexpected notice control')
        gui.PostMessage(d,wc.WM_COMMAND,ident,button)
    else:
        for msg,state in [(wc.WM_LBUTTONDOWN,1),(wc.WM_LBUTTONUP,0)]:
            gui.PostMessage(button,msg,state,20+(10<<16))
    time.sleep(1.2)
    if _dialogs(pid):
        raise RuntimeError('Dialog remained or repeated. Inspect server before any further input')

def match_archive(base,archive,sha):
    from simplight4 import Project
    try:
        p=Project(archive)
        if p.sha!=sha:
            return False
        if base.resolve()!=base or any((base/n).resolve()!=base/n for n in p.files):
            return False
        if not all((base/n).read_bytes()==p.read(i+2) for i,n in enumerate(p.files)):
            return False
        for name in ('Forms','InternalTag','UserSetting','Reports/Templates'):
            for f in (base/name).rglob('*'):
                if not f.is_file() or str(f.relative_to(base)) in p.files:
                    continue
                if (str(f.relative_to(base))==r'Forms\component\common\mnemoSwitch.csl'
                        and hashlib.sha256(f.read_bytes()).hexdigest()=='cc7a8e541984cfd9de3ce8a819b7993394a6c92ce672ec791c13c3af80361ca9'):
                    continue
                return False
        return True
    except Exception:
        return False

def lab_matches():
    return clean_match("Write") or clean_match("Report")

LAB_HASHES={'Write': 'd14d99b1ebca9f08eec9ec72c2f6590955eac3ddd08191d2f0d34cb8e198cbf3', 'Report': 'd1c745568fc07c6e11eb36eaaa8df03d54ccc2d53a9d1947015a861ae7e29f07'}
def clean_match(mode):
    return match_archive(Path('C:/slProject'),Path(__file__).with_name('Lab'+mode+'.slz'),LAB_HASHES[mode])
