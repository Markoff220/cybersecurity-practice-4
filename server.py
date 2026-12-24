import http.server
import datetime
import sys

LOG = "access.log"

def _fix(s):
    """http.server декодирует заголовки как latin-1.
    Возвращаем исходные UTF-8-байты и декодируем их правильно."""
    try:
        return s.encode("latin-1").decode("utf-8")
    except Exception:
        return s

class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):
        ts = datetime.datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")
        hdrs = getattr(self, "headers", None) or {}
        ua  = _fix(hdrs.get("User-Agent", "-"))
        ref = _fix(hdrs.get("Referer", "-"))
        reqline = _fix(args[0]) if len(args) > 0 else "-"
        status  = str(args[1]) if len(args) > 1 else "-"
        size    = str(args[2]) if len(args) > 2 else "-"
        line = (f'{self.client_address[0]} - - [{ts}] "{reqline}" '
                f'{status} {size} "{ref}" "{ua}"\n')
        with open(LOG, "a", encoding="utf-8", errors="replace") as f:
            f.write(line)

    def log_error(self, fmt, *args):
        pass

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    print(f"Serving on http://127.0.0.1:{port}")
    print(f"Access log: {LOG}")
    http.server.HTTPServer(("127.0.0.1", port), Handler).serve_forever()