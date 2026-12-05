import hashlib
import hmac
import io
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from collections import deque
from threading import Lock
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlsplit


LIST_PATH = re.compile(r"/maps/(?:placelists/list/-?[A-Za-z0-9_-]+/?|@[^/]*/data=[^/]+/?)")
SHORT_PATH = re.compile(r"/[A-Za-z0-9]+/?")
LEGACY_SHORT_PATH = re.compile(r"/maps/[A-Za-z0-9]+/?")
ENTITY_PATH = "/maps/preview/entitylist/getlist"
MAPS_HOST = "www.google.com"
REGIONAL_MAPS_HOST = "www.google.com.hk"
GOOGLE_WEB_HOST = re.compile(r"(?:www\.|maps\.)?google\.(?:com|[a-z]{2}|(?:com|co)\.[a-z]{2})")
GOOGLE_CHALLENGE_HOST = re.compile(r"(?:accounts|consent|sorry)\.google\.(?:com|[a-z]{2}|(?:com|co)\.[a-z]{2})")
CHALLENGE_BODY = re.compile(
    rb"(?:our systems have detected unusual traffic|id=[\"']captcha-form[\"']|"
    rb"<form[^>]{0,2000}(?:/sorry/|consent\.google\.com|accounts\.google\.com))",
    re.IGNORECASE,
)
VERIFY_EXIT = 20
TIMEOUT_EXIT = 21
INVALID_LIST_EXIT = 22


class GoogleVerification(Exception):
    pass


class MapsTransportError(ValueError):
    pass


class ResolvedListRedirect(Exception):
    def __init__(self, url):
        self.url = url


def path_kind(path):
    if path.startswith("/maps/placelists/list/"):
        return "list"
    if path.startswith("/maps/@"):
        return "view"
    first = path.lstrip("/").split("/", 1)[0].lower()
    return first if first in {"maps", "sorry", "signin", "consent", "search", "url", "webhp"} else "other"


def redirect_failure(url):
    parsed = urlsplit(url)
    if len(url) > 4096:
        return "redirect_too_long"
    if parsed.fragment:
        return "redirect_fragment"
    if parsed.hostname not in {"www.google.com", "maps.app.goo.gl", "goo.gl"}:
        host = parsed.hostname or ""
        if GOOGLE_WEB_HOST.fullmatch(host):
            return f"redirect_google_host:{host}:{path_kind(parsed.path)}"
        return "redirect_other_host"
    if re.search(r"%(?:2f|5c|2e)", parsed.path, re.I):
        return "redirect_encoded_path"
    if parsed.path.startswith("/maps/placelists/list/"):
        return "redirect_list_path"
    if parsed.path.startswith("/maps/@"):
        return "redirect_view_path"
    return "redirect_other_path"


def safe_url(url):
    if not isinstance(url, str) or len(url) > 4096 or re.search(r"[\x00-\x20\x7f\\]", url):
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.netloc.lower() not in {parsed.hostname, f"{parsed.hostname}:443"}:
            return None
    except ValueError:
        return None
    if parsed.fragment or re.search(r"%(?:2f|5c|2e)", parsed.path, re.I):
        return None
    return parsed


def valid_url(url, *, allow_entity=False, allow_regional=False):
    parsed = safe_url(url)
    if not parsed:
        return False
    if parsed.hostname == "maps.app.goo.gl":
        return bool(SHORT_PATH.fullmatch(parsed.path))
    if parsed.hostname == "goo.gl":
        return bool(LEGACY_SHORT_PATH.fullmatch(parsed.path))
    if parsed.hostname == REGIONAL_MAPS_HOST and allow_regional:
        return bool(LIST_PATH.fullmatch(parsed.path))
    if parsed.hostname != MAPS_HOST:
        return False
    return bool(LIST_PATH.fullmatch(parsed.path)) or (allow_entity and parsed.path == ENTITY_PATH)


def is_challenge(url):
    host = url.hostname or ""
    return GOOGLE_CHALLENGE_HOST.fullmatch(host) or (
        GOOGLE_WEB_HOST.fullmatch(host) and path_kind(url.path) in {"sorry", "signin", "consent"}
    )


def wrapper_destination(url):
    parsed = safe_url(url)
    if not parsed or parsed.hostname != REGIONAL_MAPS_HOST or parsed.path != "/url":
        return None
    try:
        destinations = [value for key, value in parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=32)
                        if key in {"q", "url"}]
        if len(destinations) == 1:
            urlsplit(destinations[0])
            return destinations[0]
    except ValueError:
        return None
    return None


def valid_wrapper_destination(url):
    parsed = safe_url(url)
    return bool(parsed and parsed.hostname in {MAPS_HOST, REGIONAL_MAPS_HOST} and LIST_PATH.fullmatch(parsed.path))


def list_id(url):
    path = urlsplit(url).path
    match = re.search(r"!2s(-?[\w-]+)!", path) or re.match(r"/maps/placelists/list/(-?[\w-]+)/?$", path)
    return match.group(1) if match else None


def is_wrapped_list_view(source, target, visited):
    if path_kind(source.path) != "list" or path_kind(target.path) != "view":
        return False
    source_id = list_id(source.geturl())
    if not source_id or list_id(target.geturl()) != source_id:
        return False
    for previous in visited:
        destination = wrapper_destination(previous)
        if destination and valid_wrapper_destination(destination) and list_id(destination) == source_id:
            return True
    return False


class MapsRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 3
    max_repeats = 1

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(newurl)
        host = target.hostname or ""
        source = urlsplit(req.full_url)
        stage = path_kind(source.path)
        if is_challenge(target):
            fp.close()
            raise GoogleVerification(f"redirect:{host}:{path_kind(target.path)}:from_{stage}")
        if source.path == ENTITY_PATH:
            fp.close()
            raise MapsTransportError("entity_redirect")
        if host == REGIONAL_MAPS_HOST and target.path == "/url":
            destination = wrapper_destination(newurl)
            if destination and is_challenge(urlsplit(destination)):
                fp.close()
                raise GoogleVerification("redirect_wrapper_verification")
            if not (source.hostname in {MAPS_HOST, REGIONAL_MAPS_HOST}
                    and stage == "list" and valid_wrapper_destination(destination)):
                fp.close()
                reason = redirect_failure(destination) if destination else "no_unique_target"
                raise MapsTransportError(f"redirect_google_wrapper:{reason}:from_{stage}")
        elif not valid_url(newurl, allow_regional=True):
            fp.close()
            raise MapsTransportError(f"{redirect_failure(newurl)}:from_{stage}")
        visited = getattr(req, "redirect_dict", {})
        if visited.get(newurl, 0) >= self.max_repeats:
            fp.close()
            raise MapsTransportError(f"redirect_repeat:{stage}:{path_kind(target.path)}")
        if len(visited) >= self.max_redirections:
            if is_wrapped_list_view(source, target, visited):
                # Google has supplied the same list reference in Location. The
                # browser view does not need to be fetched to read that list.
                with fp:
                    if CHALLENGE_BODY.search(fp.read(65536)):
                        raise GoogleVerification("verification_page")
                raise ResolvedListRedirect(newurl)
            fp.close()
            raise MapsTransportError(f"redirect_limit:{stage}:{path_kind(target.path)}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

    def http_error_302(self, req, fp, code, msg, headers):
        try:
            return super().http_error_302(req, fp, code, msg, headers)
        except ResolvedListRedirect as reference:
            return BufferedMapsResponse(b"", fp, url=reference.url)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


class BufferedMapsResponse(io.BytesIO):
    def __init__(self, content, response, *, url=None):
        super().__init__(content)
        self.headers = response.headers
        self.url = url or response.url
        self.code = response.code
        self.msg = "OK" if self.code == 200 else "Found"

    def info(self):
        return self.headers

    def geturl(self):
        return self.url


class MapsResponse(urllib.request.BaseHandler):
    handler_order = 900

    def https_request(self, request):
        if not (valid_url(request.full_url, allow_entity=True, allow_regional=True)
                or valid_wrapper_destination(wrapper_destination(request.full_url))):
            raise ValueError("Unexpected Maps request")
        request.add_header("User-Agent", "MapsToAI/0.2")
        return request

    def https_response(self, request, response):
        if response.code in {401, 403, 429}:
            response.close()
            raise GoogleVerification(f"http_{response.code}")
        if 300 <= response.code < 400:
            return response

        entity = urlsplit(request.full_url).path == ENTITY_PATH
        sample_size = 65536
        with response:
            sample = response.read(sample_size)
            if CHALLENGE_BODY.search(sample):
                raise GoogleVerification("verification_page")
            if response.code != 200:
                stage = "entity" if entity else "resolve"
                raise MapsTransportError(f"{stage}_http_{response.code}")
            if urlsplit(request.full_url).path == "/url":
                raise MapsTransportError("redirect_google_wrapper_no_redirect")
            if entity:
                max_bytes = 8 * 1024 * 1024
                sample += response.read(max_bytes - len(sample) + 1)
                if len(sample) > max_bytes:
                    raise MapsTransportError("entity_too_large")
                stripped = sample.lstrip()
                if not stripped.startswith((b")]}'", b"[")):
                    raise MapsTransportError("entity_format")
        return BufferedMapsResponse(sample, response)


def parse_maps(url):
    if not valid_url(url):
        raise ValueError("Invalid Maps URL")

    from gmaps_list_export import fetch_places, parse_place, resolve_list

    socket.setdefaulttimeout(8)
    build_opener = urllib.request.build_opener
    # The CLI builds its own opener. Apply the API policy only in this child process.
    urllib.request.build_opener = lambda *handlers: build_opener(
        urllib.request.ProxyHandler({}), MapsRedirect(), MapsResponse(), *handlers
    )
    try:
        list_id, token, opener = resolve_list(url)
    finally:
        urllib.request.build_opener = build_opener
    title, raw_places = fetch_places(list_id, token, opener)
    places = [parse_place(place) for place in raw_places]
    return {
        "success": True,
        "title": title,
        "count": len(places),
        "possibly_truncated": len(places) >= 500,
        "places": places,
    }


def worker():
    try:
        result = parse_maps(sys.stdin.read(4097))
        sys.stdout.write(json.dumps(result, ensure_ascii=False, allow_nan=False))
        return 0
    except GoogleVerification as error:
        sys.stdout.write(str(error))
        return VERIFY_EXIT
    except TimeoutError:
        return TIMEOUT_EXIT
    except HTTPError as error:
        sys.stdout.write(f"http_{error.code}:{path_kind(urlsplit(error.url).path)}")
        return 1
    except URLError as error:
        if isinstance(error.reason, TimeoutError):
            return TIMEOUT_EXIT
        sys.stdout.write(f"transport_{type(error.reason).__name__}")
        return 1
    except SystemExit:
        return INVALID_LIST_EXIT
    except MapsTransportError as error:
        sys.stdout.write(str(error))
        return 1
    except Exception as error:
        sys.stdout.write(f"parser_{type(error).__name__}")
        return 1


if __name__ == "__main__":
    sys.exit(worker())


from flask import Flask, jsonify, request

app = Flask(__name__)
app.config.update(
    MAX_CONTENT_LENGTH=8192,
    MAPS_API_KEY=os.environ.get("MAPS_API_KEY", ""),
    MAPS_SITE_KEY_SHA256=os.environ.get("MAPS_SITE_KEY_SHA256", ""),
)
usage = deque()
state_lock = Lock()
parsing = False
google_blocked = False


def error_response(status, code, message):
    return jsonify(success=False, code=code, error=message), status


def authorized(key):
    if not key:
        return False
    provided = key.encode()
    expected = app.config["MAPS_API_KEY"].encode()
    if expected and hmac.compare_digest(provided, expected):
        return True
    digest = app.config["MAPS_SITE_KEY_SHA256"].encode()
    return bool(digest) and hmac.compare_digest(hashlib.sha256(provided).hexdigest().encode(), digest)


@app.after_request
def no_cache(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(413)
def too_large(_error):
    return error_response(413, "payload_too_large", "分享連結資料過長")


@app.get("/")
@app.get("/health")
def health():
    return jsonify(service="Maps to AI", status="online", version="0.2.3")


@app.post("/api/parse")
def parse():
    global parsing, google_blocked

    if not authorized(request.headers.get("X-API-Key", "")):
        return error_response(401, "unauthorized", "Unauthorized")

    data = request.get_json(silent=True)
    url = data.get("url", "") if isinstance(data, dict) else ""
    if not valid_url(url):
        return error_response(400, "invalid_url", "請提供有效的 Google Maps 清單分享連結")

    with state_lock:
        if google_blocked:
            return error_response(503, "google_verification", "Google 要求驗證或限制流量，已暫停解析")
        now = time.monotonic()
        while usage and now - usage[0] >= 86400:
            usage.popleft()
        if len(usage) >= 100 or sum(now - started < 60 for started in usage) >= 5:
            return error_response(429, "rate_limit", "已達使用上限，請稍後再試")
        if parsing:
            return error_response(429, "busy", "正在讀取另一份清單，請稍後再試")
        usage.append(now)
        parsing = True

    try:
        child_env = {"PYTHONIOENCODING": "utf-8"}
        if "SYSTEMROOT" in os.environ:
            child_env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        result = subprocess.run(
            [sys.executable, os.path.abspath(__file__)],
            input=url,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            timeout=25,
            env=child_env,
        )
        reason = result.stdout if re.fullmatch(r"[A-Za-z0-9_.:]{1,96}", result.stdout or "") else "worker_failure"
        if result.returncode == VERIFY_EXIT:
            with state_lock:
                google_blocked = True
            app.logger.warning("maps_google_verification reason=%s", reason)
            return error_response(503, "google_verification", "Google 要求驗證或限制流量，已暫停解析")
        if result.returncode == TIMEOUT_EXIT:
            return error_response(504, "timeout", "讀取逾時")
        if result.returncode == INVALID_LIST_EXIT:
            return error_response(400, "invalid_url", "這個連結未指向 Google Maps 收藏清單")
        if result.returncode == 0:
            return jsonify(json.loads(result.stdout))
        app.logger.warning("maps_parse_failed reason=%s", reason)
    except subprocess.TimeoutExpired:
        return error_response(504, "timeout", "讀取逾時")
    except (OSError, ValueError):
        pass
    finally:
        with state_lock:
            parsing = False

    return error_response(502, "parse_failed", "無法讀取清單，請確認分享權限")
