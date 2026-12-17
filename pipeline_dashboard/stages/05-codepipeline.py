"""Follow this image tag in the existing push-trigger watcher."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from watch import follow

follow(5, sys.argv[1])

