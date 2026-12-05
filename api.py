import os
import sys
import json
import re
import hmac
import time
import socket
import subprocess
import urllib.request
from urllib.parse import urlsplit
from collections import deque


def valid_url(url):
    try:
        if not isinstance(url, str) or len(url) > 4096:
            return False
        u = urlsplit(url)
        if (u.scheme != "https" or u.username or u.password
                or u.port not in (None, 443)):
            return False

        if u.hostname == "maps.app.goo.gl":
            return bool(re.fullmatch(r"/[A-Za-z0-9]+/?", u.path))

        return (
            u.hostname == "www.google.com"
            and u.path.startswith("/maps/")
        )
    except ValueError:
        return False


# 獨立解析程序
if __name__ == "__main__":
    try:
        url = sys.stdin.read()
        if not valid_url(url):
            raise ValueError("Invalid URL")

        socket.setdefaulttimeout(10)

        class SafeRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code,
                                 msg, headers, newurl):
                if not valid_url(newurl):
                    raise ValueError("Redirect blocked")
                return super().redirect_request(
                    req, fp, code, msg, headers, newurl
                )

        original = urllib.request.build_opener

        def safe_opener(*handlers):
            return original(SafeRedirect(), *handlers)

        urllib.request.build_opener = safe_opener

        from gmaps_list_export import (
            resolve_list, fetch_places, parse_place
        )

        list_id, token, opener = resolve_list(url)
        title, raw = fetch_places(list_id, token, opener)
        places = [parse_place(p) for p in raw]

        print(json.dumps({
            "success": True,
            "title": title,
            "count": len(places),
            "possibly_truncated": len(places) >= 500,
            "places": places
        }, ensure_ascii=False, allow_nan=False))

    except (Exception, SystemExit):
        sys.exit(1)

else:
    from flask import Flask, request, jsonify

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 8192

    API_KEY = os.environ.get("MAPS_API_KEY", "")
    usage = deque()

    @app.after_request
    def no_cache(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    @app.get("/health")
    def health():
        return jsonify({
            "service": "Maps to AI",
            "status": "online",
            "version": "0.1.0"
        })

    @app.post("/api/parse")
    def parse():
        key = request.headers.get("X-API-Key", "")

        if not API_KEY or not hmac.compare_digest(
            key.encode(), API_KEY.encode()
        ):
            return jsonify({
                "success": False,
                "error": "Unauthorized"
            }), 401

        data = request.get_json(silent=True)
        url = data.get("url", "") if isinstance(data, dict) else ""

        if not valid_url(url):
            return jsonify({
                "success": False,
                "error": "請提供有效的 Google Maps 分享連結"
            }), 400

        now = time.monotonic()

        while usage and now - usage[0] >= 86400:
            usage.popleft()

        if len(usage) >= 100 or sum(
            now - t < 60 for t in usage
        ) >= 5:
            return jsonify({
                "success": False,
                "error": "已達使用上限，請稍後再試"
            }), 429

        usage.append(now)

        try:
            result = subprocess.run(
                [sys.executable, os.path.abspath(__file__)],
                input=url,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
                check=True
            )
            return jsonify(json.loads(result.stdout))

        except subprocess.TimeoutExpired:
            return jsonify({
                "success": False,
                "error": "讀取逾時"
            }), 504

        except Exception:
            return jsonify({
                "success": False,
                "error": "無法讀取清單，請確認分享權限"
            }), 502
