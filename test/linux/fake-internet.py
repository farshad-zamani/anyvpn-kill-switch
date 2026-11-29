#!/usr/bin/env python3
"""The "Internet" of the integration test, in its own network namespace.

port 80    the address check service: answers the address written in /tmp/ip, or
           the one in /tmp/vpn-ip to whoever comes through the VPN (10.8.0.0/24)
port 8080  an ordinary web site; /stream keeps sending until the connection ends
port 53    a DNS server: every IPv4 name is 10.200.0.1
"""
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Check(BaseHTTPRequestHandler):
    def do_GET(self):
        through_vpn = self.client_address[0].startswith('10.8.0.')
        with open('/tmp/vpn-ip' if through_vpn else '/tmp/ip') as f:
            body = f.read().encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Site(Check):
    def do_GET(self):
        if self.path == '/stream':
            self.send_response(200)
            self.end_headers()
            while True:
                self.wfile.write(b'.' * 512)
                self.wfile.flush()
                time.sleep(0.2)
        self.send_response(200)
        self.send_header('Content-Length', '3')
        self.end_headers()
        self.wfile.write(b'ok\n')


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('10.200.0.1', 53))
    while True:
        q, who = s.recvfrom(1500)
        end = 12
        while q[end]:
            end += q[end] + 1
        end += 5
        kind = struct.unpack('!H', q[end - 4:end - 2])[0]
        answers = 1 if kind == 1 else 0
        reply = q[:2] + b'\x81\x80\x00\x01' + struct.pack('!H', answers) + b'\x00\x00\x00\x00' + q[12:end]
        if answers:
            reply += b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04' + socket.inet_aton('10.200.0.1')
        s.sendto(reply, who)


for port, handler in ((80, Check), (8080, Site)):
    server = ThreadingHTTPServer(('0.0.0.0', port), handler)
    server.daemon_threads = True
    server.handle_error = lambda *a: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
dns()
