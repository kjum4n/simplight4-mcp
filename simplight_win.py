"""Targeted Win32 bridge for SIMP Light 4 on Windows."""
import ctypes, time
from pathlib import Path
import psutil, win32gui as gui, win32process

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

def register(app):
    @app.tool()
    def simplight_windows()->dict:
        """Окна штатного диспетчера проектов и редактора мнемосхем SIMP Light."""
        return dict(manager=inventory('ProjectManager.exe'),designer=inventory('Designer.exe'),channels=inventory('OPCManager.exe'))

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
        return dict(monitors=inventory('Monitor.exe'))

    @app.tool()
    def monitor_picture(pid:int,handle:int):
        """Снимок указанного видимого окна SIMP Light Monitor."""
        return capture(pid,handle,'Monitor.exe')
