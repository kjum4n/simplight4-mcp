"""Round trips on anonymous loopback fixtures. No SIMP installation needed."""

import zipfile
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dgu_audit
import simplight4 as sl
import simplight_reports as reports

ROOT = Path(__file__).resolve().parent
WRITE = ROOT / 'LabWrite.slz'
REPORT = ROOT / 'LabReport.slz'
FORM = 'MCP_Loopback.msl'


class Registry(dict):
    def tool(self, **kwargs):
        def decorate(fn):
            self[kwargs.get('name', fn.__name__)] = fn
            return fn
        return decorate


class LabTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.tools = Registry()
        reports.register(self.tools)

    def test_anonymous(self):
        for path in [WRITE, REPORT]:
            p = sl.Project(path)
            self.assertEqual(len(p.rows), 3)
            self.assertNotIn('Password', p.prefix[18:].decode('utf-16le'))
            self.assertEqual({r['OPCServer'] for r in p.rows},
                             {'ModBus', 'opc.tcp://127.0.0.1:48661/MCP/'})
            self.assertEqual({n.get('IP') for n in reports.safe_xml(p.read(5)).iter()
                              if 'IP' in n.attrib}, {'127.0.0.1'})
            self.assertFalse(any(k.lower().endswith(('.pas', '.cpp')) for k in p.files))

    def test_controls(self):
        p = sl.Project(WRITE)
        out = self.root / 'controls.slz'
        common = dict(channel_id=p.rows[0]['ID'], top=380, width=160, height=28)
        sl.create_controls_copy(str(WRITE), p.sha, FORM, [
            dict(common, kind='input', name='Entry1', left=10),
            dict(common, kind='button', name='Set1', left=210, value=10, label='Set')
        ], str(out))
        items = sl.Form(sl.Project(out).read(4)).objects
        self.assertTrue(items[-1]['props']['WriteConfirmation'])
        self.assertEqual(items[-2]['props']['Tag'], p.rows[0]['ID'])

    def test_plot_and_report(self):
        p = sl.Project(REPORT)
        plot = self.root / 'plot.slz'
        history = self.root / 'history.slz'
        final = self.root / 'button.slz'
        sl.create_trend_copy(str(REPORT), p.sha, FORM, 'Plot2', list(p.ids),
                             12, 700, 900, 300, str(plot), expand_height=True)
        self.tools['create_history_report_copy'](
            str(plot), sl.Project(plot).sha, 'HistoryTest', 'History', list(p.ids),
            '2026-01-01T01:00', '2026-01-01T01:10', 10, output=str(history))
        self.tools['report_button_copy'](
            str(history), sl.Project(history).sha, FORM, 'HistoryTest', 'RunReport', 'Export',
            50, 1020, output=str(final), expand_height=True)
        result = sl.Project(final)
        items = sl.Form(result.read(4)).objects
        self.assertEqual(items[-1]['props']['ParameterMap.Strings'], ['ReportName=HistoryTest'])
        self.assertEqual(items[-2]['name'], 'Plot2')
        self.assertEqual(result.rows, p.rows)

    def test_transitions(self):
        p = sl.Project(REPORT)
        sid = p.rows[0]['ID']
        db = self.root / '2026/01/01' / (str(sid) + '.db')
        db.parent.mkdir(parents=True)
        data = bytearray(882)
        data[:8] = bytes.fromhex('2e2238c8c90e0002')
        samples = [(0, 0), (1, 1), (2, 0), (9, 1)]
        struct.pack_into('<QdddI', data, 17+36, 882, 0, 1, .5, len(samples))
        for t, v in samples:
            data.extend(struct.pack('<BBHHd', 0, t, 0, 2, v))
        db.write_bytes(data)
        args = (str(REPORT), str(self.root), '2026-01-01T01:00:01', '2026-01-01T01:00:10')
        unit = dict(unit=23, state_id=sid, label='Pump')
        result = dgu_audit.audit(*args, units=[unit])
        self.assertEqual(result['count'], 2)
        book = self.root / 'times.xlsx'
        # Minimal synthetic worksheet with custom captions, no office suite required.
        with zipfile.ZipFile(book, 'w') as z:
            z.writestr('[Content_Types].xml',
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
            z.writestr('_rels/.rels',
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Target="xl/workbook.xml" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"/></Relationships>')
            z.writestr('xl/workbook.xml',
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<sheets><sheet name="Events" sheetId="1" r:id="rId1"/></sheets></workbook>')
            z.writestr('xl/_rels/workbook.xml.rels',
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="worksheets/sheet1.xml" '
                'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet"/></Relationships>')
            rows = [('Pump',), ('On', 'Off'), ('01.01.2026 01:00:01', '01.01.2026 01:00:02')]
            xml = '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            for i, values in enumerate(rows, 1):
                xml += f'<row r="{i}">'
                for col, value in zip('AB', values):
                    xml += f'<c r="{col}{i}" t="inlineStr"><is><t>{value}</t></is></c>'
                xml += '</row>'
            z.writestr('xl/worksheets/sheet1.xml', xml + '</sheetData></worksheet>')
        checked = dgu_audit.audit(*args, units=[unit], excel=str(book), start_header='On', stop_header='Off')
        self.assertEqual(checked['matched'], 2)
        self.assertEqual(checked['unmatched_excel'], 0)
        self.assertEqual(result['coverage_warning'], [23])
        self.assertEqual(result['units'][0]['gaps'], 1)
        with self.assertRaises(ValueError):
            dgu_audit.audit(*args, units=[unit, unit])

    @unittest.skipUnless(sys.platform == 'win32', 'Win32')
    def test_lab_guard(self):
        import simplight_win as win
        p = sl.Project(WRITE)
        for i, key in enumerate(p.files, 2):
            dest = self.root / key
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(p.read(i))
        self.assertEqual(win.LAB_HASHES['Write'], p.sha)
        self.assertEqual(win.LAB_HASHES['Report'], sl.Project(REPORT).sha)
        self.assertTrue(win.match_archive(self.root, WRITE, p.sha))
        (self.root / 'UserSetting/extra.ini').touch()
        self.assertFalse(win.match_archive(self.root, WRITE, p.sha))
        win.register(self.tools)
        with patch.object(win, 'check_dialog', return_value=(1, 2)), patch.object(win.gui, 'PostMessage') as post:
            with self.assertRaises(ValueError):
                self.tools['confirm_test_import'](123, 'other.slz', '0'*64, confirm=True)
            post.assert_not_called()
        with self.assertRaises(ValueError):
            self.tools['monitor_window'](123, 456, 'close')
        with patch.object(win, 'lab_matches', return_value=False), patch('subprocess.Popen') as start:
            with self.assertRaises(ValueError):
                self.tools['monitor_start_lab']()
            start.assert_not_called()
