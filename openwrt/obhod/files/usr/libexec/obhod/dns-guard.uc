// SPDX-License-Identifier: Apache-2.0
import { readfile } from 'fs';
let config = json(readfile('/var/run/obhod/config.json'));
let tun = filter(config.inbounds, i => i.type == 'tun')[0];
let local = ['lo'];
if (config.backend == 'native') push(local, 'obhod-tun');
for (let name in tun?.include_interface || []) {
    if (!match(name, /^[a-zA-Z0-9_.-]{1,15}$/)) die('Invalid LAN interface for strict DNS');
    if (index(local, name) < 0) push(local, name);
}
let devices = join(', ', map(local, name => sprintf('"%s"', name)));
// sing-box auto_redirect DNATs LAN DNS to the peer of its own TUN. By
// forward/output the destination is no longer local. Match both the device
// and the peer of a generated subnet, never an arbitrary resolver or WAN.
let redirect = config.backend != 'native' && tun?.auto_redirect == true &&
    tun.interface_name == 'obhod-tun' && tun.tag == 'tun-in' &&
    length(filter(config.route?.rules || [], r => r.action == 'hijack-dns' &&
        r.port == 53 && index(r.inbound || [], 'tun-in') >= 0));
let peers = [];
if (redirect) {
    if (index(tun.address || [], '172.19.0.1/30') >= 0) push(peers, 'ip daddr 172.19.0.2');
    if (index(tun.address || [], 'fdfe:dcba:9876::1/126') >= 0) push(peers, 'ip6 daddr fdfe:dcba:9876::2');
}
// The entire transaction is atomic. Neither fw4 nor sing-box tables are edited.
print('add table inet obhod_dns_guard\ndelete table inet obhod_dns_guard\n');
printf('table inet obhod_dns_guard {\n');
for (let hook in ['output', 'forward']) {
    printf(' chain %s { type filter hook %s priority -5; policy accept;\n', hook, hook);
    for (let peer in peers)
        printf('  oifname "obhod-tun" %s meta l4proto { tcp, udp } th dport 53 return\n', peer);
    printf('  oifname != { %s } fib daddr type != local meta l4proto { tcp, udp } th dport 53 counter reject\n }\n', devices);
}
print('}\n');
