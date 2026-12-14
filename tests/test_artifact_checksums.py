import tempfile
import unittest
from pathlib import Path

from scripts.artifact_checksums import check_artifacts


class ArtifactChecksums(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.manifest = self.root / 'SHA256SUMS.txt'
        self.bundle = self.root / 'candidate.zip'
        self.bundle.write_bytes(b'synthetic')
        check_artifacts(self.root, False)

    def test_flat_native_build_and_tamper(self):
        (self.root / 'batchseal').mkdir()
        (self.root / 'build info.json').write_bytes(b'{}')
        check_artifacts(self.root, False)
        check_artifacts(self.root, True)
        self.bundle.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'DIGEST_MISMATCH'):
            check_artifacts(self.root, True)

    def test_unlisted_file(self):
        (self.root / 'extra.zip').touch()
        with self.assertRaisesRegex(ValueError, 'INCOMPLETE'):
            check_artifacts(self.root, True)

    def test_duplicate_and_unknown_entries(self):
        line = self.manifest.read_text()
        for entry in (line, line.replace('candidate.zip', '../other.zip'), ''):
            with self.subTest(entry=entry):
                self.manifest.write_text(line + entry if entry else '')
                with self.assertRaises(ValueError):
                    check_artifacts(self.root, True)

    def test_empty_generation_preserves_manifest(self):
        original = self.manifest.read_bytes()
        self.bundle.unlink()
        with self.assertRaises(ValueError):
            check_artifacts(self.root, False)
        self.assertEqual(original, self.manifest.read_bytes())

    def test_linked_manifest(self):
        self.manifest.unlink()
        try:
            self.manifest.symlink_to(self.bundle)
        except OSError as exc:
            self.skipTest(str(exc))
        for verify in (True, False):
            with self.assertRaisesRegex(ValueError, 'UNSAFE'):
                check_artifacts(self.root, verify)
        self.assertEqual(b'synthetic', self.bundle.read_bytes())
