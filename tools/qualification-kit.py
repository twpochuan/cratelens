"""Copy just the public composite action and its consumer qualification harness."""
from pathlib import Path
import shutil
import sys
import tomllib

root = Path(__file__).resolve().parents[1]
dest = Path(sys.argv[1])
for name in ["action.yml", "Cargo.toml", "tools/install.py", "tools/report_bundle.py", "tests/install_smoke.py"]:
    path = dest / name
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(root / name, path)
(dest / "pinned-toolchain").write_text(
    tomllib.loads((root / "rust-toolchain.toml").read_text())["toolchain"]["channel"], encoding="ascii")
