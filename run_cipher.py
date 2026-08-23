"""
CIPHER Web Application Runner
Serves the mobile web application locally on http://localhost:8000
"""

import os
import sys
import http.server
import socketserver
import webbrowser

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

PORT = 8000
DIRECTORY = os.path.dirname(os.path.abspath(__file__))


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=DIRECTORY, **kwargs)


def start_server():
    socketserver.TCPServer.allow_reuse_address = True
    try:
        with socketserver.TCPServer(("", PORT), Handler) as httpd:
            url = f"http://localhost:{PORT}"
            print("=" * 60)
            print("🛡️  CIPHER — Online Fraud & Digital Threat Detection App")
            print("   'Click with confidence.'")
            print("=" * 60)
            print(f"[+] Server started successfully at: {url}")
            print("[+] Open this URL in any web browser or mobile emulator.")
            print("[+] Press Ctrl+C to stop the server.")
            print("=" * 60)
            try:
                webbrowser.open(url)
            except Exception:
                pass
            httpd.serve_forever()
    except OSError as e:
        if e.errno == 98 or e.errno == 10048:
            alt_port = PORT + 1
            print(f"[!] Port {PORT} is busy, trying port {alt_port}...")
            with socketserver.TCPServer(("", alt_port), Handler) as httpd:
                url = f"http://localhost:{alt_port}"
                print(f"[+] Server running at: {url}")
                httpd.serve_forever()
        else:
            raise e


if __name__ == "__main__":
    start_server()
