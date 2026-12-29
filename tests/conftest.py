"""mcp_server.py runs as a plain script, so its folder has to be importable."""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))
