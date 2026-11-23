"""Guarded `operator` module in the website's sandbox copy (safety.py), matching the main app's
core_simulation.guarded_import. Imports only safety.py, so it runs without Firebase."""
import pytest

from safety import GUARDED_MODULE_FACTORIES, _safe_attrgetter, _safe_methodcaller

pytestmark = pytest.mark.security


def test_internal_names_blocked():
    with pytest.raises(AttributeError):
        _safe_attrgetter('__class__')
    with pytest.raises(AttributeError):
        _safe_attrgetter('value.__class__')
    with pytest.raises(AttributeError):
        _safe_methodcaller('__init__')


def test_ordinary_use_still_works():
    class Bar:
        value = 42
    class Foo:
        bar = Bar()
    assert _safe_attrgetter('bar.value')(Foo()) == 42
    assert _safe_methodcaller('upper')('c') == 'C'


def test_guarded_copy_is_fresh_and_complete():
    import operator as real
    a, b = GUARDED_MODULE_FACTORIES['operator'](), GUARDED_MODULE_FACTORIES['operator']()
    assert a is not b
    a.attrgetter = None                       # tampering with one copy...
    assert b.attrgetter is _safe_attrgetter   # ...doesn't touch another
    assert real.attrgetter is not None        # ...or the real module
    assert b.add(2, 3) == 5 and b.itemgetter(0)(['x']) == 'x'
