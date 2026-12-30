import fnmatch
import os
import tokenize
from pathlib import Path
from typing import Dict, Iterable, List, Optional

# Third-party code and caches, which are not the project's own source
DEFAULT_EXCLUDES = (
    '.git', '.venv', 'venv', 'node_modules', '__pycache__', 'site-packages',
    '.tox', '.nox', '.mypy_cache', '.pytest_cache',
)


class FileIngestor:
    """Handles the collection of Python files from a single path or a directory."""

    def __init__(self, target_path: str, exclude: Iterable[str] = (), within: Optional[Path] = None):
        self.target_path = Path(target_path)
        self.exclude = (*DEFAULT_EXCLUDES, *(e.rstrip('/') for e in exclude))
        self.within = within
        # Everything left out, so that the scan can say what it did not cover
        self.excluded: List[str] = []

    def collect_files(self) -> List[Dict]:
        """
        Recursively finds all Python files and reads their content.
        Returns a list of dictionaries containing file paths and content.
        """
        self.excluded = []
        if self.target_path.is_file():
            # A file named explicitly is always scanned, whatever its extension
            return [self._read_file(self.target_path)]
        if not self.target_path.is_dir():
            raise FileNotFoundError(f"The path {self.target_path} does not exist.")

        collected_data = []

        def on_error(error: OSError):
            collected_data.append({'path': str(error.filename), 'content': None, 'error': str(error)})

        for folder, dirs, files in os.walk(self.target_path, onerror=on_error):
            dirs[:] = [d for d in sorted(dirs) if not self._is_excluded(Path(folder, d))]
            for name in sorted(files):
                path = Path(folder, name)
                if path.suffix in ('.py', '.pyw') and not self._is_excluded(path):
                    collected_data.append(self._read_file(path))
        return collected_data

    def _is_excluded(self, path: Path) -> bool:
        """Matches a name ('tests', '*_pb2.py') or a path inside the target ('app/old')."""
        relative = path.relative_to(self.target_path).as_posix()
        if any(fnmatch.fnmatch(path.name, e) or fnmatch.fnmatch(relative, e) for e in self.exclude):
            self.excluded.append(str(path))
            return True
        return False

    def _read_file(self, file_path: Path) -> Dict:
        """Helper to read file content and metadata."""
        try:
            # Opening a named pipe or a device could wait forever
            if file_path.exists() and not file_path.is_file():
                raise OSError("not a regular file")
            if self.within and not file_path.resolve().is_relative_to(self.within):
                raise OSError("links to a file outside the project folder")
            # tokenize.open decodes the way Python itself does: it honors a BOM
            # and '# -*- coding: ... -*-' lines, and defaults to UTF-8.
            with tokenize.open(file_path) as f:
                content = f.read()
            return {
                'path': str(file_path),
                'content': content,
                'size': file_path.stat().st_size
            }
        except Exception as e:
            return {
                'path': str(file_path),
                'content': None,
                'error': str(e)
            }
