"""Generated fixtures only. No installed SCADA, field data or network required."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

import simplight_ops as ops
from test_lab import REPORT, Registry


def make_book(book):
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


class TestOps(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.root=self.base/'project'
        self.data=self.root/'Data'
        self.tags=self.data/'Tags'
        self.db=self.tags/'2026/01/01/7.db'
        self.db.parent.mkdir(parents=True)
        buf=bytearray(882)
        buf[:8]=bytes.fromhex('2e2238c8c90e0002')
        struct.pack_into('<QdddI',buf,17+36*9,882,0,1.5,0.75,2)
        for minute,v in [(1,1.5),(3,0)]:
            buf.extend(struct.pack('<BBHHd',minute,0,0,2,v))
        self.db.write_bytes(buf)
        self.start='2026-01-01T09:00:00'
        self.book=self.base/'demo.xlsx'

    def test_register(self):
        registry=Registry()
        ops.register(registry)
        self.assertEqual(len(registry),8)

    def test_identify(self):
        p=ops.Project(REPORT)
        for i,n in enumerate(p.files,2):
            f=self.root/ops._key(n)
            f.parent.mkdir(parents=True,exist_ok=True)
            f.write_bytes(p.read(i))
        self.assertTrue(ops.project_fingerprint(self.root,[REPORT])['candidates'][0]['exact'])
        (self.root/'Passport.slpz').write_bytes(b'other')
        self.assertEqual(ops.project_fingerprint(self.root,[REPORT])['candidates'][0]['changed'],1)

    def test_ini(self):
        (self.base/'Editor.ini').write_text('[REOPEN]\nFile1=old.msl\n[private]\nsecret=hidden\n')
        result=ops.public_settings_audit(self.base,self.root)
        self.assertTrue(result['issues'][0]['recent'])
        self.assertNotIn('hidden',str(result))

    def test_integrity(self):
        a,b=ops.archive_integrity(self.tags,[7,8],self.start,'2026-01-01T09:04',60)['channels']
        self.assertEqual((a['samples'],a['gaps']),(2,1))
        self.assertEqual(b['days_with_issues']['2026-01-01'],'missing')
        self.db.write_bytes(b'broken')
        self.assertEqual(ops.report_boundary_audit(self.tags,[7],self.start)['channels'][0]['status'],'unreadable')

    def test_boundary(self):
        read=lambda *args: ops.report_boundary_audit(self.tags,[7],*args)['channels'][0]
        self.assertEqual(read(self.start,60)['status'],'missing')
        self.assertEqual(read(self.start,61,59)['status'],'late')
        self.assertEqual(read('2026-01-01T09:03')['value'],0)
        self.assertEqual(read('2025-12-31T23:59')['status'],'late')

    def test_backup(self):
        dest=self.base/'backup'
        self.assertTrue(ops.archive_backup(self.data,dest)['preview'])
        self.assertFalse(dest.exists())
        self.assertTrue(ops.archive_backup(self.data,dest,True)['verified'])
        self.assertEqual(self.db.read_bytes(),(dest/self.db.relative_to(self.data)).read_bytes())
        for target in [dest,self.data/'bad']:
            with self.assertRaises(ValueError):
                ops.archive_backup(self.data,target,True)

    def test_deploy(self):
        (self.root/'Passport.slpz').write_bytes(b'demo')
        package=self.base/'patch.zip'
        dest=self.base/'candidate'
        def prepare(n):
            with zipfile.ZipFile(package,'w') as z:
                z.writestr('manifest.json',json.dumps([dict(path=n,sha=hashlib.sha256(b'new').hexdigest(),add=True,old=[])]))
                z.writestr('files/'+n,b'new')
        for n in ['Data/Tags/7.db','Forms/../x.msl','Forms/C:bad.msl','Passport.slpz']:
            prepare(n)
            with self.assertRaises(ValueError):
                ops.safe_deploy(self.root,package,dest)
        prepare('Forms/demo.msl')
        plan=ops.safe_deploy(self.root,package,dest)['plan_sha256']
        self.assertFalse(dest.exists())
        self.db.write_bytes(b'changed')
        with self.assertRaises(ValueError):
            ops.safe_deploy(self.root,package,dest,plan)
        plan=ops.safe_deploy(self.root,package,dest)['plan_sha256']
        ops.safe_deploy(self.root,package,dest,plan)
        self.assertFalse((self.root/'Forms/demo.msl').exists())
        self.assertEqual((dest/'Forms/demo.msl').read_bytes(),b'new')
        self.assertEqual((dest/self.db.relative_to(self.root)).read_bytes(),b'changed')

    def test_excel(self):
        self.book.write_bytes(b'%PDF-1.7')
        self.assertFalse(ops.excel_export_audit(self.book)['valid'])
        make_book(self.book)
        result=ops.excel_export_audit(self.book,['Events!B4','Events!B2'],{'Events!A3':'wrong'})
        self.assertEqual(result['counts']['blank'],1)
        self.assertEqual(result['counts']['header_mismatch'],1)

    def test_reconcile(self):
        make_book(self.book)
        rules=[dict(report='Events!B1',channel_id=7,boundary=self.start),
               dict(report='Events!B2',dispatcher='Events!B1'),
               dict(report='Events!B2',dispatcher='Events!B4')]
        result=ops.report_reconcile(self.book,rules,self.book,self.tags)
        self.assertEqual(result['counts'],dict(match=1,mismatch=1,missing=1))
