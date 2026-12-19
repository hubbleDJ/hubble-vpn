PROBE_LIMITS = (4, 8, 16)
DEFAULT_PROBE_LIMIT = 8


def validate_probe_limit(value):
    if type(value) is not int or value not in PROBE_LIMITS:
        raise ValueError('Выбери 4, 8 или 16 одновременных проверок.')
    return value

