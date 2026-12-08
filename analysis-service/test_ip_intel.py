import json
import unittest
from unittest.mock import patch

from ip_intel import analyze_ip_address


class FakeResponse:
    status = 200

    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self):
        return self.body


class IpIntelTests(unittest.TestCase):
    def test_non_global_and_invalid_addresses_skip_geolocation(self):
        for address in ("127.0.0.1", "10.0.0.1", "203.0.113.1", "invalid"):
            with self.subTest(address=address), patch("urllib.request.urlopen") as lookup:
                result = analyze_ip_address(address)
                self.assertIsNone(result["geolocation"])
                lookup.assert_not_called()

    def test_live_coordinates_are_used_without_synthetic_defaults(self):
        provider_result = {
            "success": True,
            "country": "United States",
            "country_code": "US",
            "region": "California",
            "city": "Mountain View",
            "latitude": 37.422,
            "longitude": -122.084,
            "connection": {
                "isp": "Example ISP",
                "asn": 15169,
                "org": "Example Organization"
            }
        }
        response = FakeResponse(json.dumps(provider_result).encode("utf-8"))

        with patch("urllib.request.urlopen", return_value=response):
            result = analyze_ip_address("8.8.8.8")

        self.assertEqual(result["geolocation"]["latitude"], 37.422)
        self.assertEqual(result["geolocation"]["longitude"], -122.084)
        self.assertEqual(result["geolocation"]["source"], "ipwho.is Live Telemetry")
        self.assertEqual(result["geolocation"]["asn"], "AS15169")
        self.assertIsNone(result["geolocation"]["is_suspicious"])

    def test_out_of_range_provider_coordinates_are_not_plotted(self):
        response = FakeResponse(json.dumps({
            "success": True,
            "latitude": 95,
            "longitude": 0
        }).encode("utf-8"))

        with patch("urllib.request.urlopen", return_value=response):
            result = analyze_ip_address("8.8.8.8")

        self.assertIsNone(result["geolocation"])
        self.assertEqual(result["status"], "UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
