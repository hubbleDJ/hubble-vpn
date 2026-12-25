import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Management'))
from h_vpn_store import HvpnError, validate_routing


class RoutingValidation(unittest.TestCase):
    def test_domain_and_subnet(self):
        rules = ['domain_suffix:youtube.com/', 'domain_suffix:youtube.com', '*.example.org',
                 'domain:local', 'ru', '10.192.0.0/11', '2001:db8::/32', 'geoip:ru', 'geosite:category-ru']
        result = validate_routing({'proxy': rules}, 'subscription', [])
        self.assertEqual(result['proxy'], rules[1:])

    def test_reject_before_save(self):
        for bad in ['domain:a..b', 'example.com/path', 'domain_suffix:youtube.com//',
                    '192.0.2.1:443', '10.0.0.1/33', 'ip_cidr:fe80::/129', 'domain:192.0.2.1',
                    'https://example.org/', 'geoip:', 'bad:rule']:
            with self.subTest(bad=bad), self.assertRaisesRegex(HvpnError, 'Блокировать.*строка 2'):
                validate_routing({'block': ['example.com', bad]}, 'direct', [])
