"""Static AST screen for strategy code — copied verbatim from the main app's
``is_safe_code`` (app.py) and its ``ALLOWED_IMPORTS`` (core_simulation.py) so the Hub
applies the exact same hardened checks before storing a submission.

This is a *convenience* gate. The real security boundary is local: every local app
re-screens any code pulled from the Hub with its own ``is_safe_code`` before executing.
Do not weaken this file independently of the main app.
"""
import ast
import math
import os

# --- Canonical whitelist of modules a submitted strategy may import (from core_simulation.py).
ALLOWED_IMPORTS = frozenset({
    'math', 'random', 'collections', 'itertools', 'functools',
    'statistics', 'heapq', 'bisect', 'copy', 'operator',
    'fractions', 'decimal', 'enum', 'typing', 'dataclasses',
    'string', 're', 'abc', 'contextlib', 'numbers',
})

# --- Size / memory-bomb bounds (same defaults as the main app). -----------------
def _int_env(name, default):
    try:
        v = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        v = default
    return v if v >= 1 else default

MAX_STRATEGY_CODE_BYTES = _int_env('MAX_STRATEGY_CODE_BYTES', 20000)
MAX_LITERAL_INT_DIGITS = _int_env('MAX_LITERAL_INT_DIGITS', 100)
MAX_LITERAL_STR_LEN = _int_env('MAX_LITERAL_STR_LEN', 10000)
MAX_SEQ_MULTIPLY = _int_env('MAX_SEQ_MULTIPLY', 1000000)
MAX_POW_RESULT_DIGITS = _int_env('MAX_POW_RESULT_DIGITS', 10000)

# str/Formatter methods whose format strings can perform attribute/index traversal.
_FORMAT_TRAVERSAL_METHODS = frozenset({
    'format', 'format_map', 'format_field', 'vformat', 'get_field', 'convert_field',
})


def _static_int(node):
    """Return the int value of an int literal or a foldable int Pow (e.g. 10**9), else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
        base = _static_int(node.left)
        exp = _static_int(node.right)
        if base is not None and exp is not None and 0 <= exp <= 64 and abs(base) <= 1024:
            return base ** exp
    return None


def _is_sequence_literal(node):
    """True for literals whose `* n` materialises an n-times-larger sequence."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.ListComp, ast.SetComp)):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return True
    return False


def _pow_result_digits(node):
    """Approx number of decimal digits of a statically-evaluable ``base ** exp``, else None."""
    base = _static_int(node.left)
    exp = _static_int(node.right)
    if base is None or exp is None:
        return None
    if exp <= 0 or abs(base) <= 1:
        return None
    return exp * math.log10(abs(base)) + 1


def _oversized_literal_arg(args):
    """If any arg is an oversized int/str literal, return a short description, else None."""
    for arg in args:
        val = _static_int(arg)
        if val is not None and abs(val) > MAX_SEQ_MULTIPLY:
            return f"value {val}"
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and len(arg.value) > MAX_LITERAL_STR_LEN:
            return f"{len(arg.value)}-char string"
    return None


def is_safe_code(code):
    """Statically analyze code to ensure it's safe. Returns (ok: bool, error: str|None)."""
    if not isinstance(code, str):
        return False, "Strategy code must be a string."
    if len(code.encode('utf-8')) > MAX_STRATEGY_CODE_BYTES:
        return False, f"Strategy code exceeds the maximum allowed size ({MAX_STRATEGY_CODE_BYTES} bytes)."
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return False, f"Syntax Error: {e}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top_level = alias.name.split('.')[0]
                if top_level not in ALLOWED_IMPORTS:
                    return False, f"Import of '{alias.name}' is not allowed."
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ''
            top_level = module.split('.')[0]
            if top_level not in ALLOWED_IMPORTS:
                return False, f"Import from '{module}' is not allowed."
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id in ['exec', 'eval', 'compile', 'open', 'input', 'print']:
                    return False, f"Function '{node.func.id}' is not allowed."
                if node.func.id in ('int', 'range') and node.args:
                    bad = _oversized_literal_arg(node.args)
                    if bad:
                        return False, f"'{node.func.id}()' with an oversized literal argument is not allowed ({bad})."
            if isinstance(node.func, ast.Attribute):
                if node.func.attr in _FORMAT_TRAVERSAL_METHODS:
                    return False, (f"Method '.{node.func.attr}' is not allowed "
                                   f"(string-based attribute traversal).")
        if isinstance(node, ast.Attribute):
            if node.attr.startswith('_'):
                return False, f"Accessing internal attribute '{node.attr}' is not allowed."
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                pass
            elif isinstance(node.value, int):
                if len(str(abs(node.value))) > MAX_LITERAL_INT_DIGITS:
                    return False, (f"Integer literal exceeds {MAX_LITERAL_INT_DIGITS} digits "
                                   f"(memory-bomb guard).")
            elif isinstance(node.value, str):
                if len(node.value) > MAX_LITERAL_STR_LEN:
                    return False, (f"String literal exceeds {MAX_LITERAL_STR_LEN} characters "
                                   f"(memory-bomb guard).")
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Mult):
                if _is_sequence_literal(node.left):
                    factor = _static_int(node.right)
                elif _is_sequence_literal(node.right):
                    factor = _static_int(node.left)
                else:
                    factor = None
                if factor is not None and abs(factor) > MAX_SEQ_MULTIPLY:
                    return False, (f"Sequence multiplication by {factor} exceeds the limit of "
                                   f"{MAX_SEQ_MULTIPLY} (memory-bomb guard).")
            elif isinstance(node.op, ast.Pow):
                digits = _pow_result_digits(node)
                if digits is not None and digits > MAX_POW_RESULT_DIGITS:
                    return False, (f"Exponentiation produces an integer with ~{int(digits)} digits, "
                                   f"exceeding the {MAX_POW_RESULT_DIGITS}-digit limit (memory-bomb guard).")

    return True, None


# --- Hashing (from tournament_package.py) ---------------------------------------
import hashlib
import json


# --- Runtime guard: the `operator` module ---------------------------------------
# operator.attrgetter / operator.methodcaller take attribute names as strings, which the AST screen
# above cannot see. Strategy code gets a copy of `operator` that applies the same leading-underscore
# rule as the guarded getattr. Mirrors core_simulation.guarded_import in the main app (fix
# contributed by a security review). The website itself runs no strategies in
# HUB_MODE; this keeps its sandbox copy in step with the app's.
import operator as _real_operator
import types as _types


def _reject_internal_attr(attr_path):
    if isinstance(attr_path, str):
        for part in attr_path.split('.'):
            if part.startswith('_'):
                raise AttributeError(f"Access to internal attribute '{part}' is not allowed")


def _safe_attrgetter(*attrs):
    for a in attrs:
        _reject_internal_attr(a)
    return _real_operator.attrgetter(*attrs)


def _safe_methodcaller(name, *args, **kwargs):
    _reject_internal_attr(name)
    return _real_operator.methodcaller(name, *args, **kwargs)


def _make_guarded_operator():
    """A fresh module object per import, so one strategy can't tamper with another's copy."""
    shim = _types.ModuleType('operator')
    for n in dir(_real_operator):
        if not n.startswith('__'):
            setattr(shim, n, getattr(_real_operator, n))
    shim.attrgetter = _safe_attrgetter
    shim.methodcaller = _safe_methodcaller
    return shim


# Allowed modules that strategies receive as a guarded copy instead of the real module.
GUARDED_MODULE_FACTORIES = {'operator': _make_guarded_operator}


def canonical_json(obj):
    """Serialize dict to stable JSON with sorted keys for deterministic hashing."""
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def sha256_text(text):
    """Compute SHA-256 hex digest of a text string."""
    return hashlib.sha256(text.encode('utf-8')).hexdigest()
