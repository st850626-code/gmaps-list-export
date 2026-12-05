import hashlib
import io
import json
import subprocess
import unittest
import urllib.request
from email.message import Message
from unittest.mock import patch
from urllib.parse import urlencode
from urllib.response import addinfourl

import api


SHORT = "https://maps.app.goo.gl/FictionalList"
MOBILE = SHORT + "?g_st=i"
LEGACY = "https://goo.gl/maps/FictionalList"
LONG = "https://www.google.com/maps/placelists/list/example"
REDIRECTED_LIST = "https://www.google.com/maps/@/data=!3m1!4b1!4m3!11m2!2sexample!3e3"


class MapsTransport(urllib.request.HTTPSHandler):
    def __init__(self, redirect=LONG, redirects=None):
        self.redirects = redirects if redirects is not None else {SHORT: redirect, LEGACY: redirect}
        self.paths = []

    def https_open(self, request):
        url = request.full_url
        self.paths.append(url.split("?", 1)[0])
        headers = Message()
        if url in self.redirects:
            headers["Location"] = self.redirects[url]
            response = addinfourl(io.BytesIO(), headers, url, 302)
            response.msg = "Found"
            return response
        body = b"<html>Maps</html>"
        if api.ENTITY_PATH in url:
            info = [None, None, "測試地點", None, "測試地址", [None, None, 25, 121]]
            entry = [None] * 9
            entry[4] = "測試清單"
            entry[8] = [[None, info, "測試地點"]]
            body = b")]}'\n" + json.dumps([entry], ensure_ascii=False).encode()
        return addinfourl(io.BytesIO(body), headers, url, 200)


class TransportTests(unittest.TestCase):
    def run_parser(self, transport, url=SHORT):
        build_opener = urllib.request.build_opener
        with patch.object(api.socket, "setdefaulttimeout"), patch.object(
            urllib.request, "build_opener", lambda *handlers: build_opener(transport, *handlers)
        ):
            return api.parse_maps(url)

    def test_short_and_long_links_use_real_parser(self):
        for url, redirect in ((SHORT, LONG), (SHORT, REDIRECTED_LIST), (LEGACY, LONG), (LONG, LONG)):
            with self.subTest(url=url, redirect=redirect):
                transport = MapsTransport(redirect)
                payload = self.run_parser(transport, url)
                self.assertEqual(payload["title"], "測試清單")
                self.assertEqual(payload["count"], 1)
                self.assertEqual(payload["places"][0]["lat"], 25)
                self.assertFalse(payload["possibly_truncated"])
                self.assertEqual(transport.paths[-1], "https://www.google.com" + api.ENTITY_PATH)

    def test_external_and_verification_redirects_are_stopped_before_fetch(self):
        for target, error in (
            ("https://example.test/", ValueError),
            ("https://www.google.com/sorry/index", api.GoogleVerification),
            ("https://accounts.google.com/ServiceLogin", api.GoogleVerification),
        ):
            with self.subTest(target=target):
                transport = MapsTransport(target)
                with self.assertRaises(error):
                    self.run_parser(transport)
                self.assertEqual(transport.paths, [SHORT])

    def test_detects_verification_status_and_html(self):
        for status, body in [(429, b""), (403, b""), (200, b'<form id="captcha-form"></form>')]:
            with self.subTest(status=status):
                response = addinfourl(io.BytesIO(body), Message(), LONG, status)
                with self.assertRaises(api.GoogleVerification):
                    api.MapsResponse().https_response(urllib.request.Request(LONG), response)
                self.assertTrue(response.closed)

    def test_mobile_regional_wrapper_and_desktop_resolve_same_list(self):
        regional_view = REDIRECTED_LIST.replace("www.google.com", "www.google.com.hk")
        wrapper = "https://www.google.com.hk/url?" + urlencode({"q": regional_view, "sa": "t"})
        for url in (MOBILE, SHORT):
            with self.subTest(url=url):
                transport = MapsTransport(redirects={url: LONG, LONG: wrapper, wrapper: regional_view})
                mobile = self.run_parser(transport, url)
                desktop = self.run_parser(MapsTransport(REDIRECTED_LIST))
                self.assertEqual(mobile, desktop)
                self.assertEqual(transport.paths[:4], [SHORT, LONG, "https://www.google.com.hk/url", regional_view])
                self.assertFalse(api.valid_url(wrapper))

    def test_mobile_wrapper_blocks_external_and_verification_destinations(self):
        cases = (
            ("https://example.test/maps/placelists/list/example", api.MapsTransportError),
            ("https://www.google.com.hk/sorry/index", api.GoogleVerification),
            ("https://accounts.google.com.hk/ServiceLogin", api.GoogleVerification),
        )
        for destination, error in cases:
            with self.subTest(destination=destination):
                wrapper = "https://www.google.com.hk/url?" + urlencode({"url": destination})
                transport = MapsTransport(redirects={MOBILE: LONG, LONG: wrapper})
                with self.assertRaises(error):
                    self.run_parser(transport, MOBILE)
                self.assertEqual(transport.paths, [SHORT, LONG])

    def test_mobile_wrapper_stops_at_external_or_verification_redirect(self):
        wrapper = "https://www.google.com.hk/url?" + urlencode({"url": REDIRECTED_LIST})
        for destination, error in (
            ("https://example.test/", api.MapsTransportError),
            ("https://www.google.com.hk/sorry/index", api.GoogleVerification),
        ):
            with self.subTest(destination=destination):
                transport = MapsTransport(redirects={MOBILE: LONG, LONG: wrapper, wrapper: destination})
                with self.assertRaises(error):
                    self.run_parser(transport, MOBILE)
                self.assertEqual(transport.paths, [SHORT, LONG, "https://www.google.com.hk/url"])

    def test_mobile_uses_matching_list_reference_at_the_hop_limit(self):
        second_list = LONG + "?render=example"
        wrapper = "https://www.google.com.hk/url?" + urlencode({"url": second_list})
        redirects = {MOBILE: LONG, LONG: wrapper, wrapper: second_list, second_list: REDIRECTED_LIST}
        mobile = MapsTransport(redirects=redirects)
        desktop = self.run_parser(MapsTransport(REDIRECTED_LIST))
        self.assertEqual(self.run_parser(mobile, MOBILE), desktop)
        self.assertEqual(mobile.paths, [SHORT, LONG, "https://www.google.com.hk/url", LONG,
                                        "https://www.google.com" + api.ENTITY_PATH])

        for invalid_view, error in (
            (REDIRECTED_LIST.replace("!2sexample!", "!2sother!"), api.MapsTransportError),
            ("https://www.google.com.hk/sorry/index", api.GoogleVerification),
        ):
            with self.subTest(view=invalid_view):
                blocked = MapsTransport(redirects={**redirects, second_list: invalid_view})
                with self.assertRaises(error):
                    self.run_parser(blocked, MOBILE)
                self.assertEqual(blocked.paths, mobile.paths[:-1])


class ApiTests(unittest.TestCase):
    def setUp(self):
        api.usage.clear()
        api.google_blocked = False
        api.parsing = False
        config = patch.dict(api.app.config, {
            "MAPS_API_KEY": "local-test-only", "MAPS_SITE_KEY_SHA256": "", "TESTING": True,
        })
        config.start()
        self.addCleanup(config.stop)
        self.client = api.app.test_client()
        self.headers = {"X-API-Key": "local-test-only"}

    def parse(self, url=SHORT):
        return self.client.post("/api/parse", json={"url": url}, headers=self.headers)

    def test_health_and_authentication(self):
        self.assertEqual(self.client.get("/health").json["status"], "online")
        self.assertEqual(self.client.post("/api/parse", json={"url": SHORT}).status_code, 401)
        with patch.dict(api.app.config, {"MAPS_API_KEY": ""}):
            self.assertEqual(self.parse().status_code, 401)
        self.assertEqual(len(api.usage), 0)

    def test_url_and_body_validation(self):
        for url in (None, "https://example.test", "https://www.google.com:444/maps/@x",
                    "https://www.google.com@localhost/maps/@x", LONG + "%2e", LONG + "\n",
                    "https://www.google.com" + api.ENTITY_PATH):
            with self.subTest(url=url):
                self.assertEqual(self.parse(url).status_code, 400)
        self.assertEqual(self.parse("a" * 9000).status_code, 413)

    def test_site_secret_is_checked_against_digest(self):
        key = "fictional-site-secret"
        digest = hashlib.sha256(key.encode()).hexdigest()
        with patch.dict(api.app.config, {"MAPS_API_KEY": "", "MAPS_SITE_KEY_SHA256": digest}):
            for provided, status in (("", 401), (digest, 401), (key, 200)):
                self.headers = {"X-API-Key": provided}
                output = subprocess.CompletedProcess([], 0, '{"success":true}')
                with patch.object(api.subprocess, "run", return_value=output):
                    self.assertEqual(self.parse().status_code, status)

    def test_success_is_private_and_request_is_sent_only_on_stdin(self):
        output = '{"success":true,"title":"測試清單","count":0,"places":[]}'
        with patch.object(api.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, output)) as run:
            response = self.parse()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertNotIn("Access-Control-Allow-Origin", response.headers)
        self.assertEqual(response.json["title"], "測試清單")
        self.assertEqual(run.call_args.kwargs["input"], SHORT)
        self.assertNotIn(SHORT, run.call_args.args[0])
        self.assertNotIn("MAPS_API_KEY", run.call_args.kwargs["env"])

    def test_google_verification_stops_subsequent_requests(self):
        with patch.object(api.subprocess, "run", return_value=subprocess.CompletedProcess([], api.VERIFY_EXIT)) as run:
            for _ in range(2):
                response = self.parse()
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response.json["code"], "google_verification")
        run.assert_called_once()

    def test_minute_day_and_concurrency_limits(self):
        completed = subprocess.CompletedProcess([], 0, '{"success":true}')
        with patch.object(api.subprocess, "run", return_value=completed) as run, patch.object(api.time, "monotonic", return_value=90000):
            for _ in range(5):
                self.assertEqual(self.parse().status_code, 200)
            self.assertEqual(self.parse().json["code"], "rate_limit")
            api.usage.clear()
            api.usage.extend([86400] * 100)
            self.assertEqual(self.parse().json["code"], "rate_limit")
            api.usage.clear()
            api.parsing = True
            self.assertEqual(self.parse().json["code"], "busy")
        self.assertEqual(run.call_count, 5)

    def test_timeout_releases_the_slot(self):
        with patch.object(api.subprocess, "run", side_effect=subprocess.TimeoutExpired([], 25)):
            self.assertEqual(self.parse().status_code, 504)
            self.assertFalse(api.parsing)


if __name__ == "__main__":
    unittest.main()
