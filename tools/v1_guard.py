"""Stop a -05 case generator from writing over a case that was carried to -06 (18 Dec 2026).

Eleven generators in this repository write records with v "verdict-record/1", the value of -05 and earlier. Their
cases were later sealed and carried to -06 by tools/add_not_checked.py and tools/carry_v2.py. If one of them runs
again in place, it writes unsealed -05 cases over the carried ones, and a -06 checker refuses them at Section 2.2.

What this guard does. Each of the eleven generators imports this module first. The module wraps open(). A write to
an existing .json file is refused if the file holds a sealed answer ("answer_commitment") or a carried record
("verdict-record/2" in its bytes or in its base64 record_b64). The generator then stops with exit status 3. The
guard reads the file it would replace, so it needs no list of paths and no flag. A sealed case is refused too: a
re-run writes unsealed cases, which would undo the seal even where the carry left a record alone.

What it leaves alone. A write to a new file, to a file that holds neither, or any read. So a generator still runs in
an empty directory, for example to show how a -05 set was built.

To build -06 cases, use a generator that writes "verdict-record/2" (gen06v2.py) and seal the result.
"""
import base64
import builtins
import json
import os
import sys

_OPEN = builtins.open
_CARRIED = b"verdict-record/2"
_SEALED = b"answer_commitment"


def _held(current):
    """Why the file must not be replaced, or None."""
    if _SEALED in current:
        return "a sealed answer (answer_commitment)"
    if _CARRIED in current:
        return 'a record carried to -06 ("verdict-record/2")'
    try:
        case = json.loads(current)
        rec = base64.b64decode(case["record_b64"]) if isinstance(case, dict) and "record_b64" in case else b""
    except Exception:  # noqa: BLE001 - a file that does not parse holds no record of ours
        rec = b""
    if _CARRIED in rec:
        return 'a record carried to -06 ("verdict-record/2", in record_b64)'
    return None


def _guarded_open(file, mode="r", *args, **kwargs):
    if isinstance(mode, str) and any(c in mode for c in "wax+") and isinstance(file, (str, bytes, os.PathLike)):
        path = os.fsdecode(os.fspath(file))
        if path.endswith(".json") and os.path.isfile(path):
            with _OPEN(path, "rb") as f:
                current = f.read()
            why = _held(current)
            if why:
                sys.stderr.write(
                    "refused: %s holds %s. This generator writes unsealed -05 records (\"verdict-record/1\"), so "
                    "a write here would undo -06. Run it in an empty directory instead ("
                    "tools/v1_guard.py).\n" % (path, why))
                raise SystemExit(3)
    return _OPEN(file, mode, *args, **kwargs)


builtins.open = _guarded_open
