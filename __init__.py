try:
    from .anti_analysis.plugin import register as _r

    _r()
except ImportError:
    pass
