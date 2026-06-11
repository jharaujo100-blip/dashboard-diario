import os
import json
from concurrent.futures import ThreadPoolExecutor
from functools import wraps
from zoneinfo import ZoneInfo
from datetime import datetime
from urllib.parse import urlencode

import requests
from flask import Flask, redirect, request, session, jsonify

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "troque-esta-chave-em-producao")
app.config.update(
    SESSION_COOKIE_SECURE=os.environ.get("VERCEL_ENV") is not None,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

GOOGLE_CLIENT_ID     = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
ANTHROPIC_API_KEY    = os.environ.get("ANTHROPIC_API_KEY", "")
BASE_URL             = os.environ.get("BASE_URL", "http://localhost:3000")
REDIRECT_URI         = BASE_URL + "/auth/callback"

SCOPES = " ".join([
    "openid",
    "email",
    "profile",
    "https://www.googleapis.com/auth/calendar.readonly",
    "https://www.googleapis.com/auth/gmail.readonly",
])

BRT = ZoneInfo("America/Sao_Paulo")

# ── Helpers ─────────────────────────────────────────────────────────────────

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("access_token"):
            return jsonify({"error": "unauthorized", "login_url": "/auth/login"}), 401
        return f(*args, **kwargs)
    return decorated


def _refresh_token():
    resp = requests.post("https://oauth2.googleapis.com/token", data={
        "client_id":     GOOGLE_CLIENT_ID,
        "client_secret": GOOGLE_CLIENT_SECRET,
        "refresh_token": session.get("refresh_token"),
        "grant_type":    "refresh_token",
    }, timeout=10)
    new_token = resp.json().get("access_token")
    if new_token:
        session["access_token"] = new_token
    return new_token


def _get_token():
    return session.get("access_token")


def _google_get(url, token, params=None):
    """GET to a Google API, retrying once after a token refresh on 401."""
    resp = requests.get(url, headers={"Authorization": f"Bearer {token}"},
                        params=params, timeout=15)
    if resp.status_code == 401:
        token = _refresh_token()
        if not token:
            return None, None
        resp = requests.get(url, headers={"Authorization": f"Bearer {token}"},
                            params=params, timeout=15)
    return resp, token

# ── Auth routes ──────────────────────────────────────────────────────────────

@app.route("/auth/login")
def login():
    params = {
        "client_id":     GOOGLE_CLIENT_ID,
        "redirect_uri":  REDIRECT_URI,
        "response_type": "code",
        "scope":         SCOPES,
        "access_type":   "offline",
        "prompt":        "consent",
    }
    return redirect("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params))


@app.route("/auth/callback")
def callback():
    code = request.args.get("code")
    if not code:
        return redirect("/?error=sem_codigo")

    resp = requests.post("https://oauth2.googleapis.com/token", data={
        "code":          code,
        "client_id":     GOOGLE_CLIENT_ID,
        "client_secret": GOOGLE_CLIENT_SECRET,
        "redirect_uri":  REDIRECT_URI,
        "grant_type":    "authorization_code",
    }, timeout=10)
    tokens = resp.json()

    if "access_token" not in tokens:
        return redirect("/?error=falha_token")

    session["access_token"]  = tokens["access_token"]
    session["refresh_token"] = tokens.get("refresh_token")

    user_resp = requests.get(
        "https://www.googleapis.com/oauth2/v2/userinfo",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
        timeout=10,
    )
    u = user_resp.json()
    session["user"] = {
        "email":   u.get("email", ""),
        "name":    u.get("name", ""),
        "picture": u.get("picture", ""),
    }
    return redirect("/")


@app.route("/auth/logout")
def logout():
    session.clear()
    return redirect("/")

# ── API routes ───────────────────────────────────────────────────────────────

@app.route("/api/me")
def me():
    user = session.get("user")
    if not user:
        return jsonify({"logged_in": False})
    return jsonify({"logged_in": True, **user})


@app.route("/api/calendar")
@require_auth
def calendar():
    token = _get_token()
    now   = datetime.now(BRT)
    start = now.replace(hour=0,  minute=0,  second=0,  microsecond=0).isoformat()
    end   = now.replace(hour=23, minute=59, second=59, microsecond=0).isoformat()

    resp, token = _google_get(
        "https://www.googleapis.com/calendar/v3/calendars/primary/events",
        token,
        params={
            "timeMin":      start,
            "timeMax":      end,
            "timeZone":     "America/Sao_Paulo",
            "singleEvents": "true",
            "orderBy":      "startTime",
            "maxResults":   20,
        },
    )
    if resp is None:
        return jsonify({"error": "unauthorized"}), 401
    return jsonify(resp.json())


@app.route("/api/gmail")
@require_auth
def gmail():
    token = _get_token()

    list_resp, token = _google_get(
        "https://gmail.googleapis.com/gmail/v1/users/me/threads",
        token,
        params={"q": "is:unread in:inbox", "maxResults": 12},
    )
    if list_resp is None:
        return jsonify({"error": "unauthorized"}), 401

    list_data  = list_resp.json()
    thread_ids = [t["id"] for t in list_data.get("threads", [])]

    def fetch_thread(tid):
        r = requests.get(
            f"https://gmail.googleapis.com/gmail/v1/users/me/threads/{tid}",
            headers={"Authorization": f"Bearer {token}"},
            params={
                "format":          "metadata",
                "metadataHeaders": ["Subject", "From", "Date"],
            },
            timeout=15,
        )
        d    = r.json()
        msgs = d.get("messages", [])
        if not msgs:
            return None
        last = msgs[-1]
        hdrs = {h["name"]: h["value"]
                for h in last.get("payload", {}).get("headers", [])}
        return {
            "id":      tid,
            "subject": hdrs.get("Subject", ""),
            "sender":  hdrs.get("From", ""),
            "snippet": last.get("snippet", ""),
            "date":    hdrs.get("Date", ""),
        }

    with ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(fetch_thread, thread_ids))
    threads = [r for r in results if r]

    return jsonify({
        "threads": threads,
        "total":   list_data.get("resultSizeEstimate", len(threads)),
    })


@app.route("/api/classify", methods=["POST"])
@require_auth
def classify():
    emails = request.json.get("emails", [])
    if not emails:
        return jsonify([])

    if not ANTHROPIC_API_KEY:
        return jsonify([{"tag": "info"} for _ in emails])

    prompt = (
        "Classifique cada e-mail abaixo em uma das categorias:\n"
        '- "acao": requer ação do usuário (responder, decidir, cumprir prazo)\n'
        '- "info": informação útil mas sem urgência\n'
        '- "notif": notificação automática, promoção, spam, alerta de sistema\n\n'
        "Responda SOMENTE com um array JSON: "
        '[{"tag":"acao"},{"tag":"info"},...] '
        "mesma quantidade e ordem dos e-mails. Nada mais.\n\n"
        f"E-mails:\n{json.dumps(emails, ensure_ascii=False, indent=2)}"
    )

    resp = requests.post(
        "https://api.anthropic.com/v1/messages",
        headers={
            "x-api-key":         ANTHROPIC_API_KEY,
            "anthropic-version": "2023-06-01",
            "content-type":      "application/json",
        },
        json={
            "model":      "claude-haiku-4-5-20251001",
            "max_tokens": 512,
            "messages":   [{"role": "user", "content": prompt}],
        },
        timeout=20,
    )

    try:
        text   = resp.json()["content"][0]["text"].strip()
        text   = text.replace("```json", "").replace("```", "").strip()
        result = json.loads(text)
        return jsonify(result)
    except Exception:
        return jsonify([{"tag": "info"} for _ in emails])


if __name__ == "__main__":
    app.run(debug=True, port=3000)
