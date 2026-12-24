#!/usr/bin/env python3
"""Reach a remote subnet under a different local one, over a VPN.

By default 192.168.2.x on this computer -> 192.168.1.x at the far end of the VPN.
Carries every TCP and UDP port, plus ping. Works on macOS, Linux and Windows.
Needs root/administrator rights; Ctrl-C undoes everything.
"""
import argparse, asyncio, ctypes, ipaddress, os, random, re, signal, socket, struct
import subprocess, sys, threading, time

MAC, WINDOWS = sys.platform == "darwin", sys.platform == "win32"
ME, PEER = "10.99.77.1", "10.99.77.2"   # private addresses for our own interface
MTU = 9000
HALF_OPEN = 600                         # seconds to wait for a reply after one side finishes
FIN, SYN, RST, ACK = 1, 2, 4, 16


def run(*cmd, check=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode:
        raise OSError(f"{' '.join(cmd)}: {(r.stderr or r.stdout).strip()}")
    return r.stdout


# --- Per-system parts -------------------------------------------------------

def addresses():
    """[(interface index, IPv4 address)] for this computer."""
    found = []
    if WINDOWS:
        size = ctypes.c_ulong(0)
        table = ctypes.windll.iphlpapi.GetIpAddrTable
        table(None, ctypes.byref(size), 0)
        buf = ctypes.create_string_buffer(size.value + 1024)
        size.value = len(buf)
        if table(buf, ctypes.byref(size), 0):
            raise OSError("could not list network addresses")
        for i in range(struct.unpack_from("<I", buf.raw)[0]):
            ip, index = struct.unpack_from("<4sI", buf.raw, 4 + 24 * i)
            found.append((index, socket.inet_ntoa(ip)))
        return found
    name = None
    for line in run(*(["/sbin/ifconfig"] if MAC else ["ip", "-o", "-4", "addr"])).splitlines():
        if MAC and (m := re.match(r"(\S+): flags", line)):
            name = m[1]
        elif m := re.search(r"\sinet (\d+\.\d+\.\d+\.\d+)", line):
            try:
                found.append((socket.if_nametoindex(name if MAC else line.split()[1]), m[1]))
            except OSError:
                pass                                # interface just went away
    return found


def tie(s, index, ip):
    """Make a socket use one interface, whatever the routing table prefers."""
    if MAC:
        s.setsockopt(socket.IPPROTO_IP, 25, index)                      # IP_BOUND_IF
    elif WINDOWS:
        s.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", index))   # IP_UNICAST_IF
        s.bind((ip, 0))
    else:
        s.setsockopt(socket.SOL_SOCKET, 25,                             # SO_BINDTODEVICE
                     socket.if_indextoname(index).encode() + b"\0")


class MacTun:
    def __init__(self):
        self.s = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
        self.s.connect("com.apple.net.utun_control")
        self.s.setblocking(False)
        self.name = self.s.getsockopt(socket.SYSPROTO_CONTROL, 2, 32).rstrip(b"\0").decode()

    def configure(self, local):
        run("/sbin/ifconfig", self.name, ME, PEER, "mtu", str(MTU), "up")
        run("/sbin/route", "-n", "add", "-net", str(local), "-interface", self.name)

    def start(self, loop, packet):
        self.loop, self.packet = loop, packet
        loop.add_reader(self.s, self.readable)

    def readable(self):
        for _ in range(64):
            try:
                p = self.s.recv(65535)
            except OSError:
                return
            self.packet(p[4:])

    def send(self, p):
        try:
            self.s.send(b"\0\0\0\x02" + p)
        except OSError:
            pass                                    # full: the sender retries

    def close(self):                                # also removes interface and route
        if hasattr(self, "loop"):
            self.loop.remove_reader(self.s)
        self.s.close()


class LinuxTun:
    def __init__(self):
        import fcntl
        self.fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        r = fcntl.ioctl(self.fd, 0x400454CA,        # TUNSETIFF, IFF_TUN | IFF_NO_PI
                        struct.pack("16sH22x", b"subnat%d", 0x1001))
        self.name = r[:16].rstrip(b"\0").decode()

    def configure(self, local):
        run("ip", "addr", "add", ME, "peer", PEER, "dev", self.name)
        run("ip", "link", "set", self.name, "mtu", str(MTU), "up")
        run("ip", "route", "add", str(local), "dev", self.name)

    def start(self, loop, packet):
        self.loop, self.packet = loop, packet
        loop.add_reader(self.fd, self.readable)

    def readable(self):
        for _ in range(64):
            try:
                p = os.read(self.fd, 65535)
            except OSError:
                return
            self.packet(p)

    def send(self, p):
        try:
            os.write(self.fd, p)
        except OSError:
            pass

    def close(self):
        if hasattr(self, "loop"):
            self.loop.remove_reader(self.fd)
        os.close(self.fd)


class WindowsTun:
    name = "subnet-nat"
    rule = "subnet-nat (temporary)"

    def __init__(self):
        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise PermissionError
        here = os.path.dirname(os.path.abspath(__file__))
        try:
            dll = ctypes.WinDLL(os.path.join(here, "wintun.dll"), use_last_error=True)
        except OSError:
            raise OSError("wintun.dll not found or wrong type. Get it from "
                          "https://www.wintun.net and put it next to this script.")
        ptr, u32 = ctypes.c_void_p, ctypes.c_uint32
        for fn, res, *params in (
                ("CreateAdapter", ptr, ctypes.c_wchar_p, ctypes.c_wchar_p, ptr),
                ("CloseAdapter", None, ptr), ("StartSession", ptr, ptr, u32),
                ("EndSession", None, ptr), ("GetReadWaitEvent", ptr, ptr),
                ("ReceivePacket", ptr, ptr, ctypes.POINTER(u32)),
                ("ReleaseReceivePacket", None, ptr, ptr),
                ("AllocateSendPacket", ptr, ptr, u32), ("SendPacket", None, ptr, ptr)):
            f = getattr(dll, "Wintun" + fn)
            f.restype, f.argtypes = res, params
            setattr(self, fn, f)
        self.adapter = self.CreateAdapter(self.name, "subnet-nat", None)
        if not self.adapter:
            raise ctypes.WinError(ctypes.get_last_error())
        self.session = self.StartSession(self.adapter, 0x400000)
        if not self.session:
            err = ctypes.get_last_error()
            self.CloseAdapter(self.adapter)
            raise ctypes.WinError(err)
        self.thread, self.stopping = None, False

    def configure(self, local):
        ip = ("netsh", "interface", "ipv4")
        run(*ip, "set", "address", f"name={self.name}", "static", ME, "255.255.255.252")
        run(*ip, "set", "subinterface", self.name, f"mtu={MTU}", "store=active")
        run(*ip, "add", "route", str(local), self.name, "store=active")
        fw = ("netsh", "advfirewall", "firewall")
        run(*fw, "delete", "rule", f"name={self.rule}", check=False)
        run(*fw, "add", "rule", f"name={self.rule}", "dir=in", "action=allow",
            "protocol=TCP", f"localip={ME}", f"remoteip={PEER}")

    def start(self, loop, packet):
        self.loop, self.packet = loop, packet
        self.thread = threading.Thread(target=self.reader, daemon=True)
        self.thread.start()

    def reader(self):
        wait = ctypes.windll.kernel32.WaitForSingleObject
        wait.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        event, size = self.GetReadWaitEvent(self.session), ctypes.c_uint32()
        while not self.stopping:
            p = self.ReceivePacket(self.session, ctypes.byref(size))
            if p:
                data = ctypes.string_at(p, size.value)
                self.ReleaseReceivePacket(self.session, p)
                self.loop.call_soon_threadsafe(self.packet, data)
            elif ctypes.get_last_error() == 259:    # nothing waiting
                wait(event, 250)
            else:
                return

    def send(self, p):
        buf = self.AllocateSendPacket(self.session, len(p))
        if buf:
            ctypes.memmove(buf, p, len(p))
            self.SendPacket(self.session, buf)

    def close(self):
        self.stopping = True
        if self.thread:
            self.thread.join()
        self.EndSession(self.session)
        self.CloseAdapter(self.adapter)
        run("netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={self.rule}", check=False)


# --- Packets ----------------------------------------------------------------

def csum(data):
    if len(data) % 2:
        data += b"\0"
    t = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return ~t & 0xFFFF


def csum_update(old, before, after):
    """Adjust a checksum for changed bytes without re-reading the packet."""
    t = (~old & 0xFFFF)
    t += sum(~w & 0xFFFF for w in struct.unpack(f"!{len(before) // 2}H", before))
    t += sum(struct.unpack(f"!{len(after) // 2}H", after))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return ~t & 0xFFFF


def build(proto, src, dst, body):
    """Make IPv4 packet(s); body's checksum field must be zero for TCP/UDP."""
    s, d = socket.inet_aton(src), socket.inet_aton(dst)
    if proto in (6, 17):
        c = csum(s + d + struct.pack("!BBH", 0, proto, len(body)) + body)
        at = 16 if proto == 6 else 6
        body = body[:at] + struct.pack("!H", c or 0xFFFF) + body[at + 2:]
    ident, step = random.randrange(65536), 8960
    for off in range(0, len(body), step):
        part = body[off:off + step]
        more = 0x2000 if off + step < len(body) else 0
        h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(part), ident,
                        more | off // 8, 64, proto, 0, s, d)
        yield h[:10] + struct.pack("!H", csum(h)) + h[12:] + part


class Nat:
    def __init__(self, local, remote, iface, remap, send):
        self.local, self.remote = local, remote
        self.iface, self.remap, self.send = iface, remap, send
        self.shift = int(remote.network_address) - int(local.network_address)
        self.by_key, self.by_port = {}, {}    # TCP flows
        self.udp, self.pings = {}, {}
        self.icmp = None
        self.tasks = set()
        self.found = (0, None)

    # --- helpers
    def out(self, ip):
        return str(ipaddress.ip_address(int(ipaddress.ip_address(ip)) + self.shift))

    def back(self, ip):
        a = ipaddress.ip_address(ip)
        return str(a - self.shift) if a in self.remote else None

    def vpn(self):
        """(index, address) of the VPN; looked up again as reconnects can change it."""
        if time.time() - self.found[0] > 5:
            net = ipaddress.ip_network(self.iface) if "/" in self.iface else None
            hit = None
            for index, ip in addresses():
                if (ipaddress.ip_address(ip) in net if net else
                        self.iface in (str(index), socket.if_indextoname(index))):
                    hit = hit or (index, ip)
            self.found = (time.time(), hit)
        if not self.found[1]:
            raise OSError(f"no VPN interface matches {self.iface}. Is the VPN connected?")
        return self.found[1]

    def sock(self, kind, proto=0):
        s = socket.socket(socket.AF_INET, kind, proto)
        s.setblocking(False)
        try:
            tie(s, *self.vpn())
        except OSError:
            s.close()
            raise
        return s

    def spawn(self, coro):
        t = asyncio.ensure_future(coro)
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)

    # --- packets from this computer
    def packet(self, p):
        if len(p) < 20 or p[0] >> 4 != 4:
            return
        ihl = (p[0] & 15) * 4
        if struct.unpack("!H", p[6:8])[0] & 0x3FFF:
            return                                  # fragment
        src, dst, proto = socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20]), p[9]
        p = p[:struct.unpack("!H", p[2:4])[0]]
        if proto == 6 and len(p) >= ihl + 20:
            self.tcp(p, ihl, src, dst)
        elif ipaddress.ip_address(dst) not in self.local:
            return
        elif proto == 17 and len(p) >= ihl + 8:
            self.udp_out(p[ihl:], src, dst)
        elif proto == 1 and len(p) >= ihl + 8 and p[ihl] == 8:
            self.ping_out(p[ihl:], src, dst)

    def rewrite(self, p, ihl, src, sport, dst, dport):
        addr = socket.inet_aton(src) + socket.inet_aton(dst)
        ports = struct.pack("!HH", sport, dport)
        p = bytearray(p)
        old_a, old_p = bytes(p[12:20]), bytes(p[ihl:ihl + 4])
        p[10:12] = struct.pack("!H", csum_update(struct.unpack("!H", p[10:12])[0], old_a, addr))
        c = ihl + 16
        p[c:c + 2] = struct.pack("!H", csum_update(
            struct.unpack("!H", p[c:c + 2])[0], old_a + old_p, addr + ports))
        p[12:20], p[ihl:ihl + 4] = addr, ports
        return bytes(p)

    # TCP: bounce each flow to our own listener, so the system does the TCP work.
    def tcp(self, p, ihl, src, dst):
        sport, dport = struct.unpack("!HH", p[ihl:ihl + 4])
        flags = p[ihl + 13]
        if dst == PEER and sport == self.listen_port:
            f = self.by_port.get(dport)
            if f:
                f["seen"] = time.time()
                s, sp, d, dp = f["key"]
                self.send(self.rewrite(p, ihl, d, dp, s, sp))
            return
        if ipaddress.ip_address(dst) not in self.local:
            return
        key = (src, sport, dst, dport)
        f = self.by_key.get(key)
        if flags & SYN and not flags & ACK:
            if f and f["used"] and not f["active"]:
                self.drop(f)
                f = None
            if not f:
                port = random.randrange(10000, 65000)
                while port in self.by_port:
                    port = random.randrange(10000, 65000)
                f = dict(key=key, port=port, seen=time.time(), sock=None,
                         used=False, active=False)
                self.by_key[key] = self.by_port[port] = f
                self.spawn(self.dial(f, p, ihl))
                return
            if not f["sock"] and not f["used"]:
                return                              # still dialling
        if f:
            f["seen"] = time.time()
            self.send(self.rewrite(p, ihl, PEER, f["port"], self.listen_ip, self.listen_port))

    async def dial(self, f, p, ihl):
        """Connect to the far side first, so refused and dead hosts look real."""
        src, sport, dst, dport = f["key"]
        s = None
        try:
            s = self.sock(socket.SOCK_STREAM)
            # Without this, small writes wait a VPN round trip for the previous ACK.
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            await asyncio.wait_for(asyncio.get_running_loop().sock_connect(
                s, (self.out(dst), self.remap.get((dst, dport), dport))), 30)
        except (OSError, asyncio.TimeoutError) as e:
            if s:
                s.close()
            self.drop(f)
            if isinstance(e, ConnectionRefusedError):
                seq = struct.unpack("!I", p[ihl + 4:ihl + 8])[0]
                body = struct.pack("!HHIIBBHHH", dport, sport, 0, (seq + 1) & 0xFFFFFFFF,
                                   0x50, RST | ACK, 0, 0, 0)
                for q in build(6, dst, src, body):
                    self.send(q)
            return
        f["sock"] = s
        self.send(self.rewrite(p, ihl, PEER, f["port"], self.listen_ip, self.listen_port))

    def drop(self, f):
        if self.by_port.get(f["port"]) is f:
            del self.by_port[f["port"]]
        if self.by_key.get(f["key"]) is f:
            del self.by_key[f["key"]]
        if f["sock"] and not f["used"]:
            f["sock"].close()

    async def accept(self, reader, writer):
        ip, port = writer.get_extra_info("peername")[:2]
        f = self.by_port.get(port)
        if ip != self.peer_ip or not f or not f["sock"] or f["used"]:
            writer.transport.abort()
            return
        f["used"] = f["active"] = True
        # asyncio only keeps a weak reference to this task, so without our own it can
        # be thrown away while waiting for a reply, which drops the connection.
        task = asyncio.current_task()
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        w2 = None
        try:
            r2, w2 = await asyncio.open_connection(sock=f["sock"])
            writer.get_extra_info("socket").setsockopt(
                socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            f["ends"] = (writer, w2)
            await asyncio.gather(self.pump(reader, w2, writer, f), self.pump(r2, writer, w2, f))
        except OSError:
            pass
        finally:
            f["active"], f["seen"] = False, time.time()
            for w in (writer, w2):
                if w:
                    w.close()

    async def pump(self, reader, writer, other, f):
        try:
            while data := await reader.read(262144):
                writer.write(data)
                await writer.drain()
            f["half"] = True
            if writer.can_write_eof():
                writer.write_eof()
        except OSError:
            writer.transport.abort()
            other.transport.abort()

    async def listen(self, ip=ME, peer=PEER):
        self.listen_ip, self.peer_ip = ip, peer
        server = await asyncio.start_server(self.accept, ip, 0, backlog=512)
        self.listen_port = server.sockets[0].getsockname()[1]
        return server

    # UDP: one outgoing socket per local port.
    def udp_out(self, u, src, dst):
        sport, dport = struct.unpack("!HH", u[:4])
        key, loop = (src, sport), asyncio.get_running_loop()
        f = self.udp.get(key)
        try:
            if not f:
                s = self.sock(socket.SOCK_DGRAM)
                f = self.udp[key] = dict(sock=s)
                loop.add_reader(s, self.udp_in, key, s)
            f["seen"] = time.time()
            f["sock"].sendto(u[8:], (self.out(dst), dport))
        except OSError:
            pass

    def udp_in(self, key, s):
        try:
            data, (ip, port) = s.recvfrom(65535)
        except OSError:
            return
        src = self.back(ip)
        if src and key in self.udp:
            self.udp[key]["seen"] = time.time()
            for q in build(17, src, key[0],
                           struct.pack("!HHHH", port, key[1], 8 + len(data), 0) + data):
                self.send(q)

    # Ping, with our own ID so the answer isn't also seen by the ping command.
    def ping_out(self, m, src, dst):
        ident, seq = struct.unpack("!HH", m[4:8])
        try:
            if not self.icmp:
                self.icmp = self.sock(socket.SOCK_DGRAM if MAC else socket.SOCK_RAW,
                                      socket.IPPROTO_ICMP)
                asyncio.get_running_loop().add_reader(self.icmp, self.ping_in)
            mine = random.randrange(1, 65536)
            self.pings[(self.out(dst), mine, seq)] = (src, ident, time.time())
            body = struct.pack("!BBHHH", 8, 0, 0, mine, seq) + m[8:]
            body = body[:2] + struct.pack("!H", csum(body)) + body[4:]
            self.icmp.sendto(body, (self.out(dst), 0))
        except OSError:
            self.close_icmp()

    def close_icmp(self):
        if self.icmp:
            asyncio.get_running_loop().remove_reader(self.icmp)
            self.icmp.close()
            self.icmp = None

    def ping_in(self):
        try:
            p, (ip, _) = self.icmp.recvfrom(65535)
        except OSError:
            return
        m = p[(p[0] & 15) * 4:] if p and p[0] >> 4 == 4 else p
        if len(m) < 8 or m[0] != 0:
            return
        mine, seq = struct.unpack("!HH", m[4:8])
        hit = self.pings.pop((ip, mine, seq), None)
        if hit:
            body = struct.pack("!BBHHH", 0, 0, 0, hit[1], seq) + m[8:]
            body = body[:2] + struct.pack("!H", csum(body)) + body[4:]
            for q in build(1, self.back(ip), hit[0], body):
                self.send(q)

    async def tidy(self):
        while True:
            await asyncio.sleep(15)
            now = time.time()
            for f in [f for f in self.by_port.values() if not f["active"]
                      and (f["sock"] or f["used"]) and now - f["seen"] > 60]:
                self.drop(f)
            for f in list(self.by_port.values()):   # one side finished, the other silent
                if f["active"] and f.get("half") and now - f["seen"] > HALF_OPEN:
                    for w in f["ends"]:
                        w.transport.abort()
            for k in [k for k, f in self.udp.items() if now - f["seen"] > 180]:
                s = self.udp.pop(k)["sock"]
                asyncio.get_running_loop().remove_reader(s)
                s.close()
            self.pings = {k: v for k, v in self.pings.items() if now - v[2] < 30}
            if self.icmp and not self.pings:
                self.close_icmp()


async def main(a):
    local, remote = ipaddress.ip_network(a.local), ipaddress.ip_network(a.remote)
    if local.prefixlen != remote.prefixlen or local.overlaps(remote):
        sys.exit("--local and --remote must be the same size and not overlap.")
    remap = {}
    for m in a.map:
        left, right = m.split("=")
        ip, port = left.split(":")
        remap[(ip, int(port))] = int(right)

    try:
        tun = (MacTun if MAC else WindowsTun if WINDOWS else LinuxTun)()
    except PermissionError:
        sys.exit("Run this " + ("as administrator." if WINDOWS else "with sudo."))
    try:
        nat = Nat(local, remote, a.vpn, remap, tun.send)
        _, via = nat.vpn()
        for _, ip in addresses():
            if ipaddress.ip_address(ip) in local:
                if not MAC or f"inet {ip} " not in run("/sbin/ifconfig", "lo0"):
                    sys.exit(f"This computer already uses {ip}. Choose another --local.")
                run("/sbin/ifconfig", "lo0", "-alias", ip)
                print(f"Removed lo0 address {ip}, which was in the way")
        tun.configure(local)

        loop, stop = asyncio.get_running_loop(), asyncio.Event()
        for sig in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
            if hasattr(signal, sig):
                signal.signal(getattr(signal, sig),
                              lambda *_: loop.call_soon_threadsafe(stop.set))
        for attempt in range(40):                   # Windows checks a new address first
            try:
                server = await nat.listen()
                break
            except OSError:
                if attempt == 39:
                    raise
                await asyncio.sleep(0.25)
        tun.start(loop, nat.packet)
        nat.spawn(nat.tidy())
        print(f"{local} ({tun.name}) -> {remote} via {via}: all TCP and UDP ports, and ping. "
              "Ctrl-C stops.", flush=True)
        while not stop.is_set():                    # wake up so Windows notices Ctrl-C
            try:
                await asyncio.wait_for(stop.wait(), 1)
            except asyncio.TimeoutError:
                pass
        server.close()
    finally:
        tun.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--local", default="192.168.2.0/24", help="range to use here")
    ap.add_argument("--remote", default="192.168.1.0/24", help="real range at the far end")
    ap.add_argument("--vpn", default="10.6.0.0/24",
                    help="range this computer's VPN address is in, or the interface "
                         "name or number (default %(default)s)")
    ap.add_argument("--map", action="append", default=[], metavar="IP:PORT=PORT",
                    help="send one local address and TCP port to a different remote port")
    if WINDOWS:                                     # the default loop can't watch sockets
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    try:
        asyncio.run(main(ap.parse_args()))
    except OSError as e:
        sys.exit(f"Error: {e}")
