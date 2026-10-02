"""Independent source-level gdb verification, including raw output and host identity."""
from __future__ import annotations

import os
import re
from pathlib import Path

from crs.src.limits import bounded_run


def verify_gdb(binary, input_path, evidence_dir, *, host_arch, timeout=60, deep_function=None):
    root = Path(evidence_dir)
    root.mkdir(parents=True, exist_ok=True)
    result = dict(status='skipped', host_arch=host_arch, binary=str(binary), input=str(input_path))
    # The launcher obtains this from the Docker server, not container uname.
    if host_arch not in ('x86_64', 'amd64'):
        return dict(result, reason='native amd64 Linux host required; emulation does not verify ptrace')
    commands = ['set pagination off', 'set confirm off', 'set disable-randomization off',
                'set environment ASAN_OPTIONS detect_leaks=0',
                'break LLVMFuzzerTestOneInput', 'run', 'next',
                'echo CRS_GDB_MEASURE_BEGIN\\n',
                'bt', 'info args', 'print size',
                'echo CRS_GDB_MEASURE_END\\n']
    if deep_function:
        if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', deep_function):
            raise ValueError('deep function must be a C symbol')
        commands += ['disable 1', f'break {deep_function}', 'continue', 'next', 'bt', 'info args']
    script = root / 'commands.gdb'
    script.write_text('\n'.join(commands) + '\n')
    proc = bounded_run(['gdb', '-q', '-batch', '-x', script, '--args', binary, input_path], timeout=timeout, env=dict(os.environ))
    (root / 'stdout.txt').write_text(proc.stdout)
    (root / 'stderr.txt').write_text(proc.stderr)
    text = proc.stdout + proc.stderr
    # Clang/ASan can stop at a declaration before the parameter spills. Gdb's
    # automatic initial frame display then contains invalid argument values.
    # Measure after stepping past that prologue, keeping the full raw log.
    measured = re.search(r'CRS_GDB_MEASURE_BEGIN\n(.*?)CRS_GDB_MEASURE_END', text, re.S)
    sample = measured.group(1) if measured else ''
    failure = re.search(r"Couldn't get registers|ptrace:|Operation not permitted|No symbol table", text)
    failure = failure or re.search(r'No symbol .*size|Cannot access memory|optimized out', sample)
    source = re.search(r'LLVMFuzzerTestOneInput\s*\([^\n]*\) at ([^\n]+\.(?:c|cc|cpp):\d+)', sample)
    size = re.search(r'^size = (\d+)\s*$', sample, re.M)
    data = re.search(r'^data = ', sample, re.M)
    deep = not deep_function or re.search(re.escape(deep_function) + r'\s*\([^\n]*\) at [^\n]+:\d+', text)
    passed = (proc.returncode == 0 and not failure and source and size and data and deep
              and int(size.group(1)) == Path(input_path).stat().st_size)
    return dict(result, status='passed' if passed else 'failed', returncode=proc.returncode,
                source_stop=source.group(1) if source else None,
                size=int(size.group(1)) if size else None, named_data=bool(data),
                deep_frame=bool(deep), reason=None if passed else 'raw gdb output lacks required source/args or reports a debugger failure',
                stdout=str(root / 'stdout.txt'), stderr=str(root / 'stderr.txt'))
