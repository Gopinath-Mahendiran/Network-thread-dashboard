"""
IDS Engine singleton — initialized once at application startup.
"""
from ids.cli import load_signatures
from ids.engine import RegexEngine


_engine = None


def get_engine(signatures_path: str) -> RegexEngine:
    """Return a cached singleton IDS engine, building it on first call."""
    global _engine
    if _engine is None:
        engine = RegexEngine()
        signatures = load_signatures(signatures_path)
        for label, regex in signatures:
            engine.add_signature(label, regex)
        engine.build()
        _engine = engine
    return _engine
