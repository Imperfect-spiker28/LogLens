import importlib


def test_init_has_version() -> None:
    if 'loglens':
        mod = importlib.import_module('loglens')
        assert hasattr(mod, '__version__')
