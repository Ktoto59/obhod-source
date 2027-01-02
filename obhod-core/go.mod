module github.com/Ktoto59/obhod-source/obhod-core

go 1.26.0

require github.com/sagernet/sing v0.8.14

require (
	github.com/gofrs/uuid/v5 v5.4.0
	github.com/metacubex/utls v1.8.4
	github.com/sagernet/gvisor v0.0.0-20250811.0-sing-box-mod.1
	github.com/sagernet/netlink v0.0.0-20240612041022-b9a21c07ac6a
	github.com/sagernet/sing-vmess v0.2.9-0.20261019223527-a0c58542bd9d
	github.com/tailscale/go-winio v0.0.0-20231025203758-c4f33415bf55
	go4.org/netipx v0.0.0-20231129151722-fdeea329fbba
	golang.org/x/crypto v0.48.0
	golang.org/x/sys v0.41.0
)

require (
	github.com/florianl/go-nfqueue/v2 v2.0.2 // indirect
	github.com/go-ole/go-ole v1.3.0 // indirect
	github.com/google/btree v1.1.3 // indirect
	github.com/mdlayher/netlink v1.9.0 // indirect
	github.com/mdlayher/socket v0.5.1 // indirect
	github.com/sagernet/nftables v0.3.0-mod.2 // indirect
	golang.org/x/text v0.34.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
)

require (
	github.com/amnezia-vpn/amneziawg-go/v3 v3.0.0
	github.com/andybalholm/brotli v1.1.0 // indirect
	github.com/anytls/sing-anytls v0.0.11
	github.com/coder/websocket v1.8.14
	github.com/fsnotify/fsnotify v1.9.0
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/klauspost/compress v1.18.0 // indirect
	github.com/klauspost/cpuid/v2 v2.3.0 // indirect
	github.com/miekg/dns v1.1.72
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/sagernet/bbolt v0.0.0-20231014093535-ea5cb2fe9f0a
	github.com/sagernet/fswatch v0.1.2 // indirect
	github.com/sagernet/quic-go v0.59.0-sing-box-mod.4 // indirect
	github.com/sagernet/sing-quic v0.6.5
	github.com/sagernet/sing-shadowsocks2 v0.2.1
	github.com/sagernet/sing-tun v0.8.15
	github.com/sagernet/wireguard-go v0.0.4
	github.com/vishvananda/netns v0.0.5 // indirect
	golang.org/x/exp v0.0.0-20251219203646-944ab1f22d93 // indirect
	golang.org/x/mod v0.33.0 // indirect
	golang.org/x/net v0.50.0
	golang.org/x/sync v0.19.0 // indirect
	golang.org/x/time v0.11.0 // indirect
	golang.org/x/tools v0.42.0 // indirect
	lukechampine.com/blake3 v1.3.0 // indirect
)

replace github.com/amnezia-vpn/amneziawg-go/v3 => github.com/hoaxisr/amneziawg-go/v3 v3.1.0-awgm.2
