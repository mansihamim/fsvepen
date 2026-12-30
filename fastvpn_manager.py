#!/usr/bin/env python3
"""Restricted control for the registration-only FastVPN tunnel."""
import base64
import http.server
import ipaddress
import json
import os
import random
import signal
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

DEVICE = 'tunfvp'
PROFILE = '/home/user/fastvpn_jakarta.ovpn'
AUTHFILE = '/etc/fastvpn-register/auth'
KEYFILE = '/tmp/fastvpn-probe/relay.key'
SERVERS = ['cgk-c01.vpn.wlvpn.com', 'cgk-c02.vpn.wlvpn.com', 'cgk-c03.vpn.wlvpn.com', 'cgk-c04.vpn.wlvpn.com']
lock = threading.Lock()
proc = None
last_server = None
last_ip = None

with open(KEYFILE, encoding='utf-8') as f:
    CONTROL_AUTH = 'Bearer ' + f.read().strip()

def stop_vpn():
    global proc
    if proc is not None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=4)
        proc = None

def probe_ip():
    r = subprocess.run(['curl', '-4', '-fsS', '--noproxy', '*', '--interface', DEVICE,
                        '--connect-timeout', '3', '--max-time', '5', 'https://api.ipify.org'],
                       capture_output=True, text=True, timeout=7)
    if r.returncode:
        raise RuntimeError('VPN belum bisa mengakses internet')
    ip = str(ipaddress.IPv4Address(r.stdout.strip()))
    if not ipaddress.IPv4Address(ip).is_global:
        raise RuntimeError('IP keluar VPN tidak publik')
    req = urllib.request.Request('https://ipwho.is/' + ip, headers={'User-Agent':'FastVPN-Registration-Healthcheck/1'})
    with urllib.request.urlopen(req, timeout=6) as response:
        geo = json.load(response)
    if not geo.get('success') or geo.get('country_code') != 'ID':
        raise RuntimeError('IP keluar tidak terverifikasi Indonesia')
    muse = subprocess.run(['curl', '-4', '-fsS', '--noproxy', '*', '--interface', DEVICE,
                           '--connect-timeout', '4', '--max-time', '8', '-o', '/dev/null', 'https://muse.ai/'],
                          capture_output=True, timeout=10)
    if muse.returncode:
        raise RuntimeError('Muse tidak dapat diakses melalui VPN')
    return ip

def rotate():
    global proc, last_server, last_ip
    with lock:
        choices = list(SERVERS)
        random.SystemRandom().shuffle(choices)
        choices.sort(key=lambda server: server == last_server)
        old_ip = last_ip
        last_err = 'FastVPN tidak tersedia'
        for server in choices:
            stop_vpn()
            # --route-noexec keeps default routing untouched. Restrict server name to official list.
            proc = subprocess.Popen(['/usr/sbin/openvpn', '--config', PROFILE,
                '--remote', server, '443', '--auth-user-pass', AUTHFILE, '--auth-nocache',
                '--dev', DEVICE, '--route-noexec', '--script-security', '1', '--verb', '0'],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 24
            while time.monotonic() < deadline and proc.poll() is None:
                time.sleep(1)
                try:
                    ip = probe_ip()
                    changed = old_ip is not None and old_ip != ip
                    last_server, last_ip = server, ip
                    print('FastVPN Indonesia siap; IP berubah: ' + str(changed), flush=True)
                    return {'ok': True, 'ip': ip, 'previousIp': old_ip, 'changed': changed, 'server': server}
                except Exception as exc:
                    last_err = str(exc)[:160]
            stop_vpn()
        raise RuntimeError(last_err)

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_POST(self):
        import hmac
        if not hmac.compare_digest(self.headers.get('Authorization',''), CONTROL_AUTH):
            self.send_error(401)
            return
        if self.path != '/rotate':
            self.send_error(404)
            return
        try:
            result = rotate()
            payload = json.dumps(result).encode()
            self.send_response(200)
        except Exception as exc:
            payload = json.dumps({'ok': False, 'error': str(exc)[:200]}).encode()
            self.send_response(503)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

if __name__ == '__main__':
    def shutdown_handler(signum, frame):
        stop_vpn()
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, shutdown_handler)
    signal.signal(signal.SIGINT, shutdown_handler)
    with http.server.ThreadingHTTPServer(('127.0.0.1', 18682), Handler) as server:
        print('Kontrol FastVPN siap; autentikasi wajib', flush=True)
        server.serve_forever()
