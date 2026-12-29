"""Tests sans réseau du collecteur et des modèles de configuration."""
import io
import json
import runpy
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent


class Collecte(unittest.TestCase):
    def test_filtre(self):
        elements = [
            dict(type=t, node='pve', name='exemple', vmid=i, status='running')
            for t, i in [('lxc', 100), ('lxc', 101), ('qemu', 100), ('lxc', 102)]
        ]
        sortie = io.StringIO()
        with patch('pathlib.Path.read_text', return_value=json.dumps(
                {'full-tokenid': 'simulation', 'value': 'hors-ligne'})), \
                patch('ssl.create_default_context'), \
                patch('urllib.request.build_opener') as client, redirect_stdout(sortie):
            client.return_value.open.return_value = io.StringIO(json.dumps({'data': elements}))
            runpy.run_path(str(ROOT / 'collecte' / 'collect.py'))
        rows = [json.loads(l) for l in sortie.getvalue().splitlines()]
        self.assertEqual([r['vmid'] for r in rows], [100, 101])
        self.assertEqual(rows[0]['timestamp'], rows[1]['timestamp'])
        self.assertNotIn('hors-ligne', sortie.getvalue())

    def test_sources(self):
        for f, path in [('agent-data', '/var/log/nginx/garage-access.json'),
                        ('manager-soc', '/var/log/proxmox-collector/status.json')]:
            xml = ET.parse(ROOT / (f + '.xml'))
            self.assertEqual(xml.findtext('localfile/location'), path)
            self.assertEqual(xml.findtext('localfile/log_format'), 'json')

    def test_regle(self):
        rule = ET.parse(ROOT / 'proxmox_data_rules.xml').find('rule')
        self.assertEqual(rule.get('id'), '100101')
        self.assertEqual(rule.get('level'), '5')
        self.assertEqual(rule.findtext('status'), '^stopped$')
        self.assertEqual(rule.find("field[@name='vmid']").text, '^101$')


if __name__ == '__main__':
    unittest.main()
