"""Offline, anonymous tests."""
from pathlib import Path
import tempfile
import unittest
import zipfile

import simplight_extra as x
from test_lab import FORM, REPORT, Registry


class ExtraTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.p = x.Project(REPORT)
        self.dest = str(self.root/'copy.slz')

    def test_release(self):
        tools = Registry()
        x.register(tools)
        self.assertEqual(len(tools), 9)
        result = x.release_check(REPORT, len(self.p.rows), REPORT, reserve=1)
        self.assertFalse(result['budget']['reserve_met'])
        self.assertEqual(result['changes'], {})
        self.assertEqual(x.audit.write_audit(REPORT, REPORT)['added_direct_pairs'], 0)
        self.assertEqual(x.script_performance_audit(REPORT)['total'], 0)

    def test_csv(self):
        csv = self.root/'space.csv'
        csv.write_text('LocalTime;Process;PID;Started;PrivateMiB;DebugChars\n'
                       '2026-01-01 11:01;App;5;a;141,5;25\n'
                       '2026-01-01 11:00;App;5;a;1,5;10\n'
                       '2026-01-01 11:02;App;5;b;1;-2\n', encoding='utf-8-sig')
        data = x.monitor_memory_audit(str(csv))
        self.assertEqual(data['total'], 2)
        self.assertEqual(data['invalid_samples'], 1)
        self.assertEqual(data['items'][0]['metrics']['PrivateMiB']['per_minute'], 140)
        x.save_sources(self.p, {'UserSetting\\Setting.ini':b'[Monitor]\nDebugInfo=1\n'}, self.dest)
        debug = x.debug_log_audit(self.dest, str(csv))
        self.assertTrue(debug['debug_enabled'])
        self.assertEqual(debug['diagnostics']['items'][0]['growing'], ['DebugChars'])

    def test_directory(self):
        for i, name in enumerate(self.p.files,2):
            f = self.root.joinpath(*x.PureWindowsPath(name).parts)
            f.parent.mkdir(parents=True,exist_ok=True)
            f.write_bytes(self.p.read(i))
        self.assertEqual(x.deployment_audit(REPORT,self.root)['total'], 0)
        f.unlink()
        (self.root/'Passport.slpz').write_bytes(b'changed')
        (self.root/'other').touch()
        self.assertEqual(x.deployment_audit(REPORT,self.root)['categories'],dict(changed=1,extra=1,missing=1))

    def test_layout(self):
        move = [dict(form=FORM, monitor=2, left=1234)]
        with self.assertRaises(ValueError):
            x.monitor_layout(REPORT, move, 'bad', self.dest)
        self.assertFalse(Path(self.dest).exists())
        x.monitor_layout(REPORT, move, self.p.sha, self.dest)
        p = x.Project(self.dest)
        f = x.Form(p.read(x.form_index(p, FORM)))
        self.assertEqual(f.objects[0]['props']['MonitorIndex'],2)
        self.assertEqual(f.objects[0]['props']['Left'],1234)
        self.assertEqual(p.rows,self.p.rows)
        with self.assertRaises(FileExistsError):
            x.monitor_layout(REPORT, move, self.p.sha, self.dest)

    def test_alignment(self):
        idx = x.form_index(self.p, FORM)
        f = x.Form(self.p.read(idx))
        data = x.patch_form(f,{3:{'Left':318,'Top':84,'Height':45}})
        src = str(self.root/'offset.slz')
        info = x.save_sources(self.p,{self.p.files[idx-2]:data},src)
        self.assertTrue(x.indicator_alignment(src,FORM)['total'])
        x.indicator_alignment(src,FORM,[[2,3]],info['sha256'],self.dest)
        self.assertFalse(x.indicator_alignment(self.dest,FORM,[[2,3]])['total'])
        self.assertEqual(x.audit.write_audit(self.dest,src)['total'],0)

    def test_history(self):
        info = x.report_rolling(REPORT,self.p.sha,'Rolling',[640789542],
                                at='2026-01-01T01:30',output=self.dest)
        self.assertEqual(info['begin'],'2025-12-31T13:00:00')
        self.assertEqual(info['intervals'],12)
        self.assertEqual(x.Project(self.dest).rows, self.p.rows)

    def test_book(self):
        book = self.root/'hour.xlsx'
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
            rows = [('01.01.2026 9:00:00 — 01.01.2026 10:00:00', '1,5'), ('01.01.2026 10:00:00','0'), ('Total', '1,50')]
            xml = '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            for i, values in enumerate(rows, 1):
                xml += f'<row r="{i}">'
                for col, value in zip('AB', values):
                    xml += f'<c r="{col}{i}" t="inlineStr"><is><t>{value}</t></is></c>'
                xml += '</row>'
            z.writestr('xl/worksheets/sheet1.xml', xml + '</sheetData></worksheet>')

        rules = [dict(sheet='Events',first_row=1,last_row=2,time_col=1,value_cols=[2],
                      total_row=3,step_seconds=3600)]
        self.assertEqual(x.report_validation(book,rules)['total'],0)
        rules[0].update(step_seconds=30, total_row=4)
        self.assertEqual(x.report_validation(book,rules)['categories'],
                         dict(time_gap_or_duplicate=1,interval_length=1,invalid_total=1))
