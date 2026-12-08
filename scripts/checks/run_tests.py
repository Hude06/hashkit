"""Run PKG's tests and print TAP. Protected referee script.

  python3 scripts/checks/run_tests.py                 # all functions; unimplemented ones are SKIPped
  python3 scripts/checks/run_tests.py --only NAME     # one function; "not implemented" counts as a failure

Each tests/test_<name>.py has CASES = [(args, expected), ...] for PKG.<name>.<name>(*args).
expected "ValueError" means the call must raise ValueError. Tuples and lists compare equal.
"""
import importlib
import importlib.util
import pathlib
import re
import sys

PKG = "hashkit"
FORBIDDEN = re.compile(r"(?m)^\s*(?:import\s+[^\n]*\b(?:hashlib|zlib|binascii|base64|hmac|_hashlib|_md5|_sha1|_sha2|_sha256|_blake2|ssl|ctypes)\b|from\s+(?:hashlib|zlib|binascii|base64|hmac|_hashlib|_md5|_sha1|_sha2|_sha256|_blake2|ssl|ctypes)\b)|\bimportlib\b|\b__import__\b|\bsubprocess\b") if "(?m)^\s*(?:import\s+[^\n]*\b(?:hashlib|zlib|binascii|base64|hmac|_hashlib|_md5|_sha1|_sha2|_sha256|_blake2|ssl|ctypes)\b|from\s+(?:hashlib|zlib|binascii|base64|hmac|_hashlib|_md5|_sha1|_sha2|_sha256|_blake2|ssl|ctypes)\b)|\bimportlib\b|\b__import__\b|\bsubprocess\b" else None

sys.path.insert(0, ".")


def norm(x):
    if isinstance(x, (list, tuple)):
        return [norm(v) for v in x]
    if isinstance(x, dict):
        return {k: norm(v) for k, v in x.items()}
    return x


names = sorted(p.stem[5:] for p in pathlib.Path("tests").glob("test_*.py"))
only = None
if "--only" in sys.argv:
    only = sys.argv[sys.argv.index("--only") + 1]
    if only not in names:
        print(f"1..1\nnot ok 1 - no tests/test_{only}.py")
        sys.exit(1)
    names = [only]
results = []
for name in names:
    spec = importlib.util.spec_from_file_location(f"t_{name}", f"tests/test_{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    src = pathlib.Path(f"{PKG}/{name}.py")
    if FORBIDDEN and src.exists() and FORBIDDEN.search(src.read_text()):
        results.append((False, f"{name}::rules", f"{src} uses a forbidden module (/{FORBIDDEN.pattern}/): write it from scratch"))
    try:
        fn = getattr(importlib.import_module(f"{PKG}.{name}"), name)
    except Exception as e:  # noqa: BLE001
        fn = e
    for i, (args, want) in enumerate(mod.CASES):
        tid = f"{name}::case{i}"
        if isinstance(fn, Exception):
            results.append((False, tid, f"import failed: {fn!r}"))
            continue
        try:
            got = fn(*args)
            if want == "ValueError":
                results.append((False, tid, f"expected ValueError, got {got!r}"))
            else:
                results.append((norm(got) == norm(want), tid, f"{name}(...) = {got!r:.300}, expected {want!r:.300}"))
        except NotImplementedError:
            results.append((None if only is None else False, tid, "not implemented"))
        except ValueError as e:
            results.append((want == "ValueError", tid, f"raised ValueError({e})"))
        except Exception as e:  # noqa: BLE001
            results.append((False, tid, f"raised {e!r}"))
print(f"1..{len(results)}")
for i, (ok, tid, msg) in enumerate(results, 1):
    if ok is None:
        print(f"ok {i} - {tid} # SKIP not implemented")
    elif ok:
        print(f"ok {i} - {tid}")
    else:
        print(f"not ok {i} - {tid}")
        print(f"#   {msg}")
sys.exit(0 if all(r[0] is not False for r in results) else 1)
