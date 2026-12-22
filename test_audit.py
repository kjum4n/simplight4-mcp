"""Synthetic data only."""
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

import simplight_audit as audit


def block(value):
    data = zlib.compress(value)
    return struct.pack('<I', len(data)) + data


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def fixture(self, name, script=b''):
        rows = [dict(ID=1, Name='sensor', Virtual=False, Save=True, SaveRate=1000, SaveStrategy=0),
                dict(ID=2, Name='logic', Virtual=True)]
        data = b'SIMP_PASSPORT\x03' + bytes(4) + json.dumps(dict(passports=rows)).encode()
        path = self.root / name
        path.write_bytes(block(b'0\n2\n0\nsample') + block(b'Passport.slpz\nScripts\\2.pas')
                         + block(zlib.compress(data)) + block(script))
        return str(path)

    def test_capacity(self):
        p = self.fixture('test.slz')
        self.assertEqual(audit.license_budget(p, 2)['status'], 'full')
        self.assertEqual(audit.license_budget(p, 2, 1)['reduce_by'], 1)
        self.assertEqual(audit.license_budget(p, 1)['status'], 'exceeded')
        self.assertEqual(audit.archive_budget(p)['periodic_points_per_day'], 86400)

    def test_write(self):
        old = self.fixture('before.slz', b"// WriteValue('sensor',1)")
        new = self.fixture('after.slz', b"WriteValue('sensor',1); ReadValue(name);")
        result = audit.project_audit(new, baseline=old)
        self.assertEqual(result['dynamic_references'], 1)
        self.assertIn('new_write_path', [x['kind'] for x in result['examples']['changes']])
        self.assertEqual(audit.project_audit(new, baseline=new)['write_related_changes'], 0)

    def test_graph(self):
        self.assertEqual(audit.reachable({1:[2],2:[1,3]}, {1}), {1,2,3})

    def test_output(self):
        p = self.fixture('test.slz')
        out = self.root / 'audit.json'
        audit.project_audit(p, output=str(out))
        with self.assertRaises(FileExistsError):
            audit.project_audit(p, output=str(out))
        with self.assertRaises(ValueError):
            audit.style_copy(p, audit.Project(p).sha, 'x', [1], {'WriteValue':1})

    def test_trace(self):
        log = self.root / 'test.tsv'
        log.write_text('1 start mock 1 3 0300010001\n2 back mock 1 6 0600040001\nbad\n')
        result = audit.modbus_trace_audit(str(log))
        self.assertEqual(result['counts'], dict(read=1,write=1))
        self.assertEqual(result['write_targets'][0]['address'], 4)
        self.assertEqual(result['ignored_lines'], 1)

    def test_monitor(self):
        log = self.root / 'test.log'
        log.write_text('0 pid 10\nEAccessViolation\nexit 0 elapsed 4\n5 pid 11\nrequested stop\nexit 0 seconds 5\n')
        result = audit.monitor_log_audit(str(log))
        self.assertEqual(result['without_stop_marker'], 1)
        self.assertTrue(result['runs'][0]['access_violation'])

    def test_delay(self):
        path = self.root / 'test.csv'
        path.write_text('time_s,condition,state,delay_s\n0,x,pending,5\n2,x,active,5\n4,x,normal,5\n')
        result = audit.alarm_sequence_audit(str(path))
        self.assertEqual(result['issues']['items'][0]['kind'], 'early')
        self.assertEqual(result['cleared'], 1)
