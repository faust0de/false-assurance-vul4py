#!/usr/bin/env python3
"""Forward to the repository's shared analysis command."""

import runpy
import sys
from pathlib import Path


if __name__ == "__main__":
    scripts = Path(__file__).resolve().parents[2] / "scripts"
    sys.path.insert(0, str(scripts))
    runpy.run_path(str(scripts / Path(__file__).name), run_name="__main__")
