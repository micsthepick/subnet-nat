# subnet-nat

Reach a remote network over a VPN when it uses the same addresses as the network you're on.

If both ends are `192.168.1.x`, your computer sends that traffic to the local network and never to the VPN. This program gives the remote network a second range on your computer only:

```
192.168.2.50 (here)  ->  VPN  ->  192.168.1.50 (remote)
```

It carries every TCP and UDP port, plus ping. Nothing changes on either router, and the local network keeps working. It's one Python file with no packages to install.

## Use

You need Python 3.9 or newer and a connected VPN that can carry traffic to the remote network.

**macOS and Linux**

```bash
sudo python3 subnet_nat.py
```

**Windows** (64-bit, from an administrator terminal): download [Wintun](https://www.wintun.net), copy the `wintun.dll` that matches your Python (usually `bin/amd64`) next to `subnet_nat.py`, then run:

```bash
python subnet_nat.py
```

Ctrl-C stops it and removes the interface and route.

## Options

| Option | Default | Meaning |
|---|---|---|
| `--local` | `192.168.2.0/24` | Range to use on this computer. Pick one you don't use elsewhere. |
| `--remote` | `192.168.1.0/24` | Real range at the far end. Must be the same size. |
| `--vpn` | `10.6.0.0/24` | Range your own VPN address is in, or the interface's name or number. |
| `--map IP:PORT=PORT` | none | Send one local address and TCP port to a different remote port. Repeatable. |

The default `--vpn` range suits some WireGuard servers, such as the one in ASUS routers. For others, use the range from the `Address` line in your WireGuard config.

Example: open a router whose HTTPS page is on port 8443 as `https://192.168.2.1`:

```bash
sudo python3 subnet_nat.py --map 192.168.2.1:443=8443
```

## Limits

- IPv4 only, and only connections started from this computer.
- No automatic discovery (Bonjour, AirPlay, SSDP), and no protocols other than TCP, UDP and ping.
- UDP packets over about 8,900 bytes are dropped.
- Apps that put their own IP address inside their data, such as some FTP and SIP, may fail.
- On Windows, expect a limit of roughly 500 connections at once.
- On Linux, strict reverse-path filtering drops the replies. If connections time out, set `net.ipv4.conf.<vpn interface>.rp_filter=2`.

## How it works

It creates a virtual interface (utun, TUN or Wintun) and routes the local range to it. TCP connections are redirected to a listener inside the program, which opens a matching connection tied to the VPN interface. UDP and ping are relayed packet by packet. Because sockets are tied to the VPN, the overlapping local network doesn't matter.

## Tests

`tests/e2e.py` runs the real program with loopback standing in for the VPN. GitHub Actions runs it on macOS, Linux and Windows. It needs root or administrator rights:

```bash
sudo python3 tests/e2e.py
```

## Licence

[MIT](LICENSE). Wintun is separate software with its own licence and is not included here.
