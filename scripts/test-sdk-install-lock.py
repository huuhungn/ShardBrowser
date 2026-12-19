"""Verify all directed Python/Node/Rust installer-lock pairings and crash recovery.

Run after `npm run build --prefix sdks/node`:
  uv run --with httpx python scripts/test-sdk-install-lock.py
No engine downloads or user caches are touched.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PYTHON = """
import importlib.util, pathlib, sys, time
spec = importlib.util.spec_from_file_location('lock_probe', sys.argv[1])
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)
try:
    with m._install_lock(pathlib.Path(sys.argv[4]), timeout=0.2):
        if sys.argv[2] == 'hold':
            pathlib.Path(sys.argv[3]).write_text('ready')
            time.sleep(60)
        print('SHARDX_LOCK_ACQUIRED')
except RuntimeError:
    print('SHARDX_LOCK_BLOCKED')
"""
NODE = """
import {writeFileSync} from 'node:fs';
const {acquireInstallLock} = await import(process.argv[1]);
let release;
try { release = await acquireInstallLock(process.argv[4], 200); }
catch { console.log('SHARDX_LOCK_BLOCKED'); process.exit(0); }
if (process.argv[2] === 'hold') {
  writeFileSync(process.argv[3], 'ready');
  await new Promise(r => setTimeout(r, 60000));
}
await release();
console.log('SHARDX_LOCK_ACQUIRED');
"""


def main():
    build = subprocess.run(
        ["cargo", "test", "--manifest-path", str(ROOT / "sdks/rust/Cargo.toml"),
         "--all-features", "--lib", "--no-run", "--message-format=json"],
        capture_output=True, text=True, check=True,
    )
    artifacts = [json.loads(line) for line in build.stdout.splitlines() if line.startswith("{")]
    binary = next(a["executable"] for a in artifacts
                  if a.get("executable") and a.get("profile", {}).get("test"))
    with tempfile.TemporaryDirectory(prefix="shardx-lock-check-") as scratch:
        ready = Path(scratch) / "ready"
        commands = {
            "Python": [sys.executable, "-c", PYTHON, str(ROOT / "sdks/python/shardx/runtime.py")],
            "Node": ["node", "--input-type=module", "-e", NODE, (ROOT / "sdks/node/dist/runtime.js").as_uri()],
            "Rust": [binary, "runtime::tests::install_lock_subprocess_probe", "--exact", "--ignored", "--nocapture"],
        }

        cache = Path(scratch) / "cache"
        other = Path(scratch) / "independent"

        def command(language, mode, root=cache):
            env = dict(os.environ, SHARDX_LOCK_PROBE=mode, SHARDX_LOCK_READY=str(ready), SHARDX_LOCK_ROOT=str(root))
            args = commands[language] + ([] if language == "Rust" else [mode, str(ready), str(root)])
            return args, env

        checks = 0
        for holder_language in commands:
            ready.unlink(missing_ok=True)
            args, env = command(holder_language, "hold")
            holder = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 10
                while not ready.exists():
                    if holder.poll() is not None:
                        raise AssertionError(holder.communicate())
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"{holder_language} did not acquire the installer lock")
                    time.sleep(0.02)
                for waiter_language in commands:
                    args, env = command(waiter_language, "probe")
                    probe = subprocess.run(args, env=env, capture_output=True, text=True, timeout=10, check=True)
                    assert "SHARDX_LOCK_BLOCKED" in probe.stdout, (holder_language, waiter_language, probe.stdout, probe.stderr)
                    checks += 1
                    print(f"PASS {holder_language} blocks {waiter_language} on the same cache")
                    args, env = command(waiter_language, "probe", other)
                    independent = subprocess.run(args, env=env, capture_output=True, text=True, timeout=10, check=True)
                    assert "SHARDX_LOCK_ACQUIRED" in independent.stdout, (holder_language, waiter_language, independent.stdout, independent.stderr)
                    checks += 1
                    print(f"PASS {waiter_language} acquires an independent cache while {holder_language} holds its cache")
            finally:
                holder.kill()
                holder.communicate(timeout=10)
            for waiter_language in commands:
                args, env = command(waiter_language, "probe")
                probe = subprocess.run(args, env=env, capture_output=True, text=True, timeout=10, check=True)
                assert "SHARDX_LOCK_ACQUIRED" in probe.stdout, (holder_language, waiter_language, probe.stdout, probe.stderr)
                checks += 1
                print(f"PASS {waiter_language} acquires after {holder_language} is killed")
        assert (cache / ".install.lock").exists(), "lock file must never be unlinked"
        print(f"{checks} cross-process checks passed")


if __name__ == "__main__":
    main()
