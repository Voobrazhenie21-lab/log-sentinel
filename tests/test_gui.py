import base64
import tempfile
import unittest
from unittest.mock import patch
import gui


class GuiTest(unittest.TestCase):
    def test_three_samples(self):
        names = ("apache_access.log", "linux_auth.log", "windows_security_events.json")
        files = [{"name": name, "data": base64.b64encode(
            (gui.ROOT / "samples" / name).read_bytes()).decode()} for name in names]
        result = gui.analyze(files)
        self.assertEqual(result["summary"]["total_events_parsed"], 30)
        self.assertEqual(len(result["alerts"]), 10)

    def test_empty_log(self):
        result = gui.analyze([{"name": "empty.log", "data": ""}])
        self.assertEqual(result["alerts"], [])

    def test_invalid_selection(self):
        for files in ([], [{"name": "abc.bin", "data": ""}], [{}] * 41):
            with self.assertRaises(ValueError):
                gui.analyze(files)

    def test_analysis_does_not_write_uploads(self):
        content = (gui.ROOT / "samples/security_events.csv").read_bytes()
        upload = {"name": "Данные.CSV", "data": base64.b64encode(content).decode()}
        with patch("builtins.open", side_effect=AssertionError("Unexpected file I/O")), \
             patch("io.open", side_effect=AssertionError("Unexpected file I/O")), \
             patch("tempfile.TemporaryDirectory", side_effect=AssertionError("Unexpected staging")):
            report = gui.analyze([upload, upload])
        self.assertEqual(len(report["timeline"]), 12)

    def test_jsonl_and_text_in_upload_order(self):
        files = [
            {"name": "events.JSONL", "data": base64.b64encode(
                b'{"EventID":4624}\r\n\r\n{"EventID":4625}').decode()},
            {"name": "auth.txt", "data": base64.b64encode(
                (gui.ROOT / "samples/linux_auth.log").read_bytes()).decode()},
        ]
        timeline = gui.analyze(files)["timeline"]
        self.assertEqual([e["event_id"] for e in timeline[:2]], ["4624", "4625"])
        self.assertGreater(len(timeline), 2)

    def test_reject_unsupported_inputs(self):
        for name in ("", ".csv", "report", "report.db", None):
            with self.subTest(name=name), self.assertRaises(ValueError):
                gui.analyze([{"name": name, "data": ""}])
        with patch.object(gui, "LIMIT", 1), self.assertRaises(ValueError):
            gui.analyze([{"name": "a.log", "data": "YQ=="}] * 2)

    def test_export(self):
        self.assertIn(b'const key=""', gui.build_page())
        self.assertNotIn(b'__SAMPLE__', gui.build_page())

class StorageTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = gui.Path(self.temp.name)

    def db(self, action, data=None):
        return gui.storage(action, data or {}, self.folder)

    def test_history_lifecycle(self):
        item = dict(id='1', updated=30, name='Случай', report=dict(alerts=[]), note='Пример')
        self.db('save', item)
        item['note'] = 'Заметка'
        self.db('save', item)
        self.assertEqual(self.db('read', {'id': '1'}), item)
        self.assertEqual(len(self.db('list')), 1)
        self.db('delete', {'id': '1'})
        self.assertEqual(self.db('list'), [])

    def test_prefs(self):
        settings = dict(lang='en', theme='light')
        self.db('prefs', settings)
        self.assertEqual(self.db('prefs'), settings)

    def test_timeline(self):
        events = gui.analyze([dict(name='linux_auth.log', data=base64.b64encode(
            (gui.ROOT / 'samples/linux_auth.log').read_bytes()).decode())])
        self.assertGreater(len(events['timeline']), 0)
        self.assertEqual(events['summary']['total_events_parsed'], len(events['timeline']))

    def test_no_implicit_history(self):
        self.assertEqual(self.db('list'), [])
        self.db('prefs', dict(lang='ru', theme='dark'))
        self.assertEqual(self.db('list'), [])


class SampleParityTest(unittest.TestCase):
    def test_full_sample_matches_saved_report(self):
        import json

        samples = gui.ROOT / "samples"
        files = [
            {"name": p.name, "data": base64.b64encode(p.read_bytes()).decode()}
            for p in sorted(samples.iterdir())
            if p.name in {"apache_access.log", "linux_auth.log", "security_events.csv",
                          "windows_security_events.json"}
        ]
        expected = json.loads((samples / "sample_report.json").read_text(encoding="utf-8"))
        actual = gui.analyze(files)
        self.assertEqual(actual["summary"], expected["summary"])
        self.assertEqual(actual["alerts"], expected["alerts"])
        self.assertEqual(len(actual["timeline"]), 36)
