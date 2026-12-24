"""End-to-end test. Needs root/administrator. Loopback stands in for the VPN:
192.168.222.x is relayed to 127.0.0.x, where this script runs small servers."""
import hashlib, os, re, signal, socket, subprocess, sys, threading, time

WINDOWS = sys.platform == "win32"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOST = "192.168.222.1"
failed = []


def check(name, fn):
    try:
        print("PASS", name, fn() or "", flush=True)
    except Exception as e:
        failed.append(name)
        print("FAIL", name, repr(e), flush=True)


def tcp_server():
    s = socket.create_server(("127.0.0.1", 0))

    def client(c):
        with c:
            while data := c.recv(65536):
                c.sendall(data)

    def loop():
        while True:
            threading.Thread(target=client, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


def udp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))

    def loop():
        while True:
            data, peer = s.recvfrom(65535)
            s.sendto(data[::-1], peer)
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


def tcp_echo(port, size):
    def go():
        blob = os.urandom(size)
        with socket.create_connection((HOST, port), 15) as c:
            def push():
                c.sendall(blob)
                c.shutdown(socket.SHUT_WR)
            threading.Thread(target=push, daemon=True).start()
            got = hashlib.sha256()
            n = 0
            while data := c.recv(65536):
                got.update(data)
                n += len(data)
        assert n == size, f"{n} of {size} bytes"
        assert got.digest() == hashlib.sha256(blob).digest(), "data changed"
    return go


def udp_echo(port, size):
    def go():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.settimeout(3)
            blob = os.urandom(size)
            for _ in range(3):
                c.sendto(blob, (HOST, port))
                try:
                    data, peer = c.recvfrom(65535)
                    break
                except socket.timeout:
                    pass
            else:
                raise AssertionError("no reply")
            assert data == blob[::-1], "data changed"
            assert peer == (HOST, port), f"reply came from {peer}"
    return go


def refused():
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    try:
        socket.create_connection((HOST, port), 15).close()
    except ConnectionRefusedError:
        return
    raise AssertionError("connection was not refused")


def ping():
    cmd = ["ping", "-n" if WINDOWS else "-c", "3", HOST]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and "ttl=" in r.stdout.lower(), r.stdout + r.stderr


def interface_present():
    cmd = ["ipconfig"] if WINDOWS else ["ifconfig"] if sys.platform == "darwin" else ["ip", "addr"]
    return "10.99.77.1" in subprocess.run(cmd, capture_output=True, text=True).stdout


tcp, udp = tcp_server(), udp_server()
prog = subprocess.Popen(
    [sys.executable, os.path.join(ROOT, "subnet_nat.py"), "--local", "192.168.222.0/24",
     "--remote", "127.0.0.0/24", "--vpn", "127.0.0.0/8", "--map", f"{HOST}:4433={tcp}"],
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0)
ready = threading.Event()


def show():
    for line in prog.stdout:
        print("  |", line, end="", flush=True)
        if "Ctrl-C stops" in line:
            ready.set()


threading.Thread(target=show, daemon=True).start()
if not ready.wait(60):
    prog.kill()
    sys.exit("FAIL: the program did not start")

check("TCP small", tcp_echo(tcp, 10))
check("TCP 20 MB", tcp_echo(tcp, 20_000_000))
check("TCP many connections", lambda: [tcp_echo(tcp, 1000)() for _ in range(50)] and None)
check("TCP mapped port", tcp_echo(4433, 1000))
check("TCP refused", refused)
check("UDP small", udp_echo(udp, 100))
check("UDP 8000 bytes", udp_echo(udp, 8000))
check("ping", ping)

assert interface_present(), "test cannot see the interface"
prog.send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGINT)


def stopped():
    assert prog.wait(20) == 0, f"exit code {prog.returncode}"
    time.sleep(1)
    assert not interface_present(), "interface was left behind"


check("clean stop", stopped)
if prog.poll() is None:
    prog.kill()
sys.exit(f"Failed: {', '.join(failed)}" if failed else 0)
