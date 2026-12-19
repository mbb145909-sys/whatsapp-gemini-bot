import hashlib
import hmac
import json
import os
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"

_SEEN_MSG_IDS = set()
_SEEN_LOCK = threading.Lock()


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def mark_seen(msg_id: str) -> bool:
    if not msg_id:
        return True
    with _SEEN_LOCK:
        if msg_id in _SEEN_MSG_IDS:
            return False
        if len(_SEEN_MSG_IDS) > 5000:
            _SEEN_MSG_IDS.clear()
        _SEEN_MSG_IDS.add(msg_id)
        return True


def verify_signature(raw_bytes: bytes, signature_header: str) -> bool:
    app_secret = env("WA_APP_SECRET")
    if not app_secret:
        return True
    if not signature_header.startswith("sha256="):
        return False
    expected = hmac.new(
        app_secret.encode("utf-8"),
        raw_bytes,
        hashlib.sha256,
    ).hexdigest()
    provided = signature_header.split("=", 1)[1].strip()
    return hmac.compare_digest(expected, provided)


def ask_gemini_reply(message: str) -> str:
    api_key = env("GEMINI_API_KEY")
    model = env("GEMINI_MODEL", "gemini-3.5-flash")
    if not api_key:
        return "تم استلام رسالتك، سيتواصل معك الفريق قريباً."

    prompt = (
        "أنت مساعد لخدمة العملاء بالواتساب. صنّف الرسالة داخلياً "
        "(sales/booking/support/spam) ثم اكتب رداً مختصراً ومفيداً ومباشراً فقط "
        "بنفس لغة الزبون (أو العربية الواضحة):\n"
        f"{message}"
    )
    payload = {
        "model": model,
        "input": prompt,
        "store": False,
    }
    req = urllib.request.Request(
        GEMINI_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err = exc.read().decode("utf-8", errors="replace")
        print(f"Gemini HTTP {exc.code}: {err[:300]}")
        return "تم استلام رسالتك، سيتواصل معك الفريق قريباً."
    except Exception as exc:
        print("Gemini error:", re.sub(r"\s+", " ", str(exc)))
        return "تم استلام رسالتك، سيتواصل معك الفريق قريباً."

    if isinstance(data.get("output_text"), str) and data["output_text"].strip():
        return data["output_text"].strip()

    outputs = data.get("outputs")
    if isinstance(outputs, list):
        parts = []
        for item in outputs:
            if isinstance(item, dict):
                txt = item.get("text")
                if isinstance(txt, str) and txt.strip():
                    parts.append(txt.strip())
        if parts:
            return "\n".join(parts)

    return "تم استلام رسالتك، سيتواصل معك الفريق قريباً."


def send_whatsapp_text(to_phone: str, text: str) -> None:
    token = env("WA_ACCESS_TOKEN")
    phone_id = env("WA_PHONE_NUMBER_ID")
    version = env("WA_GRAPH_VERSION", "v26.0")
    if not token or not phone_id:
        print("Missing WA_ACCESS_TOKEN or WA_PHONE_NUMBER_ID")
        return

    url = f"https://graph.facebook.com/{version}/{phone_id}/messages"
    payload = {
        "messaging_product": "whatsapp",
        "to": to_phone,
        "type": "text",
        "text": {"body": text[:4000]},
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()
    except urllib.error.HTTPError as exc:
        err = exc.read().decode("utf-8", errors="replace")
        print(f"WhatsApp HTTP {exc.code}: {err[:300]}")
    except Exception as exc:
        print("WhatsApp error:", re.sub(r"\s+", " ", str(exc)))


def process_payload(payload: dict) -> None:
    for entry in payload.get("entry", []):
        for change in entry.get("changes", []):
            value = change.get("value", {})
            for msg in value.get("messages", []):
                msg_id = str(msg.get("id", ""))
                if not mark_seen(msg_id):
                    continue
                if msg.get("type") == "text":
                    sender = str(msg.get("from", ""))
                    text = str(msg.get("text", {}).get("body", "")).strip()
                    if sender and text:
                        reply = ask_gemini_reply(text)
                        send_whatsapp_text(sender, reply)


class WebhookHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/health"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK")
            return

        if parsed.path == "/webhook":
            qs = urllib.parse.parse_qs(parsed.query)
            mode = qs.get("hub.mode", [""])[0]
            token = qs.get("hub.verify_token", [""])[0]
            challenge = qs.get("hub.challenge", [""])[0]
            if mode == "subscribe" and token == env("WA_VERIFY_TOKEN", "change_me"):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(challenge.encode("utf-8"))
                return

        self.send_response(403)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        sig = self.headers.get("X-Hub-Signature-256", "")

        if not verify_signature(raw, sig):
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b"Invalid signature")
            return

        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK")

        try:
            payload = json.loads(raw.decode("utf-8", errors="replace"))
        except Exception as exc:
            print("JSON parse error:", re.sub(r"\s+", " ", str(exc)))
            return

        threading.Thread(target=process_payload, args=(payload,), daemon=True).start()

    def log_message(self, fmt, *args):
        return


if __name__ == "__main__":
    port = int(env("PORT", "8000"))
    print(f"Listening on 0.0.0.0:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), WebhookHandler).serve_forever()
