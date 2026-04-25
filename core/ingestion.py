import os
from pathlib import Path
from typing import List, Dict

class FileIngestor:
    """Handles the collection of Python files from a single path or a directory."""

    def __init__(self, target_path: str):
        self.target_path = Path(target_path)

    def collect_files(self) -> List[Dict]:
        """
        Recursively finds all .py files and reads their content.
        Returns a list of dictionaries containing file paths and content.
        """
        collected_data = []

        if self.target_path.is_file():
            if self.target_path.suffix == '.py':
                collected_data.append(self._read_file(self.target_path))
        elif self.target_path.is_dir():
            for py_file in self.target_path.rglob('*.py'):
                collected_data.append(self._read_file(py_file))
        else:
            raise FileNotFoundError(f"The path {self.target_path} does not exist.")

        return collected_data

    def _read_file(self, file_path: Path) -> Dict:
        """Helper to read file content and metadata."""
        try:
            content = file_path.read_text(encoding='utf-8')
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

if __name__ == "__main__":
    # Simple test run
    import sys
    if len(sys.argv) > 1:
        path = sys.argv[1]
        ingestor = FileIngestor(path)
        files = ingestor.collect_files()
        print(f"Found {len(files)} Python files.")
        for f in files:
            print(f"File: {f['path']}")
    else:
        print("Usage: python core/ingestion.py <path_to_file_or_dir>")
