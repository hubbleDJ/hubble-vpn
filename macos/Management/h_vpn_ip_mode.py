"""IP-family policy for user destinations; no networking or persistence."""
IP_MODES = ('auto', 'ipv4', 'ipv6')


def validate_ip_mode(value):
    if not isinstance(value, str) or value not in IP_MODES:
        raise ValueError('Тип IP должен быть Auto, IPv4 или IPv6')
    return value


