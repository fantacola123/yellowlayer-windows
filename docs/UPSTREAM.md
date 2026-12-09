# yellowlayer

**yellowlayer** is a decentralized censorship circumvention network, built for users in heavily filtered regions (with a particular focus on Russia). It lets volunteers who are behind NAT, or whose IP addresses are blocked, host a VPN endpoint that clients connect to **directly, peer-to-peer**. Tunnel traffic never passes through a central server.

The tunnel layer is currently [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) (a WireGuard fork with traffic obfuscation).


## How it works

A lightweight **Mediator** handles only the initial signaling (NAT traversal / UDP hole punching). After that, the **Host** and the **Client** talk to each other directly.

```text
                  +------------+
                  |  Mediator  |
                  | Signaling  |
                  +------------+
                     /      \
                    /        \
                   /          \
            +--------+      +--------+
            |  Host  |<---->| Client |
            +--------+      +--------+
                 Direct VPN tunnel
```

1. The **Host** registers on the Mediator and prints a **connection string** (bundle).
2. You send that string to the client out-of-band (messenger, etc.).
3. The **Client** uses the bundle to ask the Mediator for a hole punch, then brings up an AmneziaWG tunnel straight to the Host.

Signaling messages are encrypted and authenticated (AEAD, with replay protection and a timestamp window).


## Requirements

Host and client need:

- root privileges (the tool creates network interfaces and firewall rules);
- `awg` and `awg-quick` from [amneziawg-tools](https://github.com/amnezia-vpn/amneziawg-tools), plus [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) or the kernel module;
- `iptables` and `sysctl` on Linux.

The Mediator needs only the `yl` binary.

## Build

### Linux (CLI)

```sh
git clone https://github.com/gdeiq/yellowlayer.git
cd yellowlayer
make                # produces a static ./yl binary
```

Useful variables:

```sh
make CC=clang                  # pick a compiler
make OUT=yl-custom             # change the output name
make CFLAGS="-O2 -g"           # override compiler flags
make clean
```

### Nix

```sh
nix-build           # static build of yl, uses default.nix
```

The result is available at `./result/bin/yl`.


## Usage

```sh
yl mediator [-p PORT]                # run a signaling node (default port 8888)
yl host [MEDIATOR_IP] [-p PORT]      # run a host, print a connection string
yl client <BUNDLE>                   # connect using the host's connection string
yl --help
```

### 1. Start a Mediator

```sh
yl mediator -p 8888
```

Anyone can run one. By default a built-in signaling key is used; to use your own, set `YL_MEDIATOR_KEY` (64 hex characters) on the mediator and on every host.

### 2. Start a Host

```sh
sudo yl host [MEDIATOR_IP] [-p PORT]
```

If `MEDIATOR_IP` is omitted, the built-in default mediator (`185.191.239.231:8888`) is used.

The host:

- generates an AmneziaWG server config (`./awg0-server.conf`, interface `awg0-server`, subnet `10.8.0.1/24`, `fd00:8::1/64`) with NAT;
- listens on a single external UDP port (`35555`) and uses UDP `51822` for control messages;
- accepts up to 248 peers;
- prints a Base64 **connection string** to share with your clients.

### 3. Connect as a Client

```sh
sudo yl client <BUNDLE>
```

The client config is written to `./awg0.conf` and routes `0.0.0.0/0, ::/0` through the tunnel (PersistentKeepalive randomized in 10..16 s). Press Ctrl+C to disconnect.


## Connection bundle format

To make out-of-band sharing easy (e.g. via messengers), `yl host` packs all parameters needed for signaling and for setting up the AmneziaWG tunnel into a compact binary payload (up to 256 bytes) and encodes it as a single Base64 string (`bundle_encode`).

### Generation

1. **Input validation**
   - Mediator port must be in `1..65535`.
   - Mediator IP/hostname length must be `1..63` bytes.
   - Host public key must be a valid 44-character Base64 string (decoding to 32 raw bytes).
2. **Binary serialization.** Fields are packed sequentially; multi-byte integers use network byte order (big-endian).
3. **Base64 encoding.** The buffer is encoded and printed as the connection string.

### Decoding

`bundle_decode` on the client decodes the Base64 string, verifies the magic byte (`0xA6`) and payload bounds, extracts the fields, and converts `AwgParams` back to host byte order (`awg_params_swap()`).

### Binary layout

| # | Size                      | Field          | Description |
|---|---------------------------|----------------|-------------|
| 1 | 1 byte                    | `BUNDLE_MAGIC` | Format magic byte (`0xA6`) used to validate the bundle |
| 2 | 1 byte                    | `ip_len`       | Length of the mediator IP/hostname string (1..63) |
| 3 | `ip_len` bytes            | `med_ip`       | Mediator IP address or hostname (not null-terminated) |
| 4 | 2 bytes                   | `med_port`     | Mediator port (`uint16_t`, network byte order) |
| 5 | 44 bytes                  | `pubkey`       | Host's AmneziaWG public key (44-char Base64 string) |
| 6 | `SIG_KEY_LEN` (32) bytes  | `keys.km`      | Signaling key `km` (`struct SigKeys`) |
| 7 | `SIG_KEY_LEN` (32) bytes  | `keys.kh`      | Signaling key `kh` (`struct SigKeys`) |
| 8 | `sizeof(AwgParams)` bytes | `params`       | AmneziaWG obfuscation parameters (`jc`, `jmin`, `jmax`, `s1`, `s2`, `h1`–`h4`), byte-swapped via `awg_params_swap()` |



## Contact me

Telegram: [@likeurmom](https://t.me/likeurmom)
