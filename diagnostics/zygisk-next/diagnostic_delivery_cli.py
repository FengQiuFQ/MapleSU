"""Run an unchanged CLI with an explicitly substituted diagnostic verifier module.

Only disposable diagnostic jobs use this adapter. It never marks a SDK accepted.
"""
import importlib.util
from pathlib import Path
import runpy
import sys

module_path, script = map(Path, sys.argv[1:3])
argv = sys.argv[3:]
assert argv[0] == '--'
assert script.name in ('stage-source-sdk.py', 'test-source-helper-pair.py')
sys.path.insert(0, str(script.resolve().parents[1] if script.name.startswith('test-') else script.parent))
spec = importlib.util.spec_from_file_location('source_sdk_delivery', module_path)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
sys.argv = [str(script), *argv[1:]]
runpy.run_path(str(script), run_name='__main__')
