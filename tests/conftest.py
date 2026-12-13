import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def cfg():
    return json.loads((ROOT / "config" / "soc.json").read_text())


@pytest.fixture(scope="session")
def sample_dir():
    subprocess.run([sys.executable, str(ROOT / "samples" / "generate.py")], check=True, capture_output=True)
    return ROOT / "samples" / "day1"
