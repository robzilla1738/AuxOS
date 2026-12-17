"""Run with python3 -m unittest -v in the handoff directory."""
from pathlib import Path
import json
import tempfile
import unittest
from ready import ROOT, digest, frontier, graph, reviewed

class GraphTests(unittest.TestCase):
    def setUp(self):
        self.source = ROOT / 'auxos.graph.json'
        self.roadmap = ROOT / 'AuxOS-Roadmap.md'
        self.nodes = graph(self.source)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def test_start(self):
        passed = reviewed(ROOT / 'state.empty.json', self.source, self.roadmap)
        self.assertEqual(frontier(self.nodes, passed), ['BASE'])
        self.assertEqual(set(frontier(self.nodes, {'BASE'})), {'BOOT','SPEC','RUNE','BOARD','TASK'})

    def test_walk(self):
        seen = set()
        while len(seen) < len(self.nodes):
            following = frontier(self.nodes, seen)
            self.assertTrue(following)
            seen.update(following)
        self.assertEqual(frontier(self.nodes, seen), [])
        self.assertEqual(following, ['G5'])

    def test_missing_predecessor(self):
        for invalid in [{'G1'}, {'BASE','VM'}, {'unknown'}]:
            with self.assertRaises(ValueError):
                frontier(self.nodes, invalid)

    def test_reject_malformed_graphs(self):
        for case in ['cycle','missing','duplicate','coverage']:
            data = json.loads(self.source.read_text())
            rows = data['tasks']
            if case == 'cycle':
                rows[0]['requires'] = ['G5']
            elif case == 'missing':
                rows[0]['requires'] = ['ABSENT']
            elif case == 'duplicate':
                rows.append(rows[0])
            else:
                rows[-1]['requires'] = ['G4']
            path = self.work / 'bad.json'
            path.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                graph(path)

    def test_evidence(self):
        state = json.loads((ROOT / 'state.empty.json').read_text())
        artifact = self.work / 'synthetic.txt'
        artifact.write_text('Test data only')
        state['passed']['BASE'] = dict(revision='fixture',environment='test',command='test',review='fixture',artifact=artifact.name,sha256=digest(artifact))
        p = self.work / 'state.json'
        p.write_text(json.dumps(state))
        self.assertEqual(reviewed(p, self.source, self.roadmap), {'BASE'})
        artifact.write_text('changed')
        with self.assertRaises(ValueError):
            reviewed(p, self.source, self.roadmap)
        artifact.unlink()
        with self.assertRaises(ValueError):
            reviewed(p, self.source, self.roadmap)

    def test_roadmap_update(self):
        f = self.work / 'changed.md'
        f.write_text('Changed conditions')
        with self.assertRaises(ValueError):
            reviewed(ROOT / 'state.empty.json', self.source, f)
if __name__ == '__main__':
    unittest.main()
