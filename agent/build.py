"""Builds dist/LabMonitorAgent.exe (single file, windowed) with PyInstaller.

    pip install -r requirements.txt pyinstaller
    python build.py

Only builds — it does not run the agent.
"""
import os
import sys

import PyInstaller.__main__

HERE = os.path.dirname(os.path.abspath(__file__))
SEP = ";" if os.name == "nt" else ":"

PyInstaller.__main__.run([
    os.path.join(HERE, "agent_main.py"),
    "--name", "LabMonitorAgent",
    "--onefile",
    "--windowed",
    "--noconfirm",
    "--clean",
    "--paths", HERE,
    "--distpath", os.path.join(HERE, "dist"),
    "--workpath", os.path.join(HERE, "build"),
    "--specpath", os.path.join(HERE, "build"),
    "--add-data", f"{os.path.join(HERE, 'spec', 'match-vectors.json')}{SEP}spec",
    # imported lazily inside functions — list them so they are always packed
    "--hidden-import", "cloudsync",
    "--hidden-import", "capture",
    "--hidden-import", "monitor",
    "--hidden-import", "float_button",
    # not used; a stray numpy in the environment breaks the build
    "--exclude-module", "numpy",
])
print("built:", os.path.join(HERE, "dist", "LabMonitorAgent.exe"), file=sys.stderr)
