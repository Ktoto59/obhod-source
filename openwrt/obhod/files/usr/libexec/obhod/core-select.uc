// SPDX-License-Identifier: Apache-2.0
import { open, readfile } from 'fs';
let catalog=json(readfile(ARGV[0]));
if (catalog.schema != 1) die('Unsupported core catalog');
let rows=filter(catalog.packages || [],p=>ARGV[3]=='validate' || (p.arch==ARGV[1] && p.manager==ARGV[2] && (ARGV[3]=='list' || p.profile==ARGV[3]) && index(p.releases || [],ARGV[4])>=0));
for (let p in rows) {
    let version=match(p.version || '',/^1\.13\.21-(r)?(200|300|400|401|500)$/);
    if (!version || !match(p.url || '',/^https:\/\/api\.github\.com\/repos\/Ktoto59\/obhod-releases\/releases\/assets\/[0-9]+$/) ||
        !match(p.sha256 || '',/^[a-f0-9]{64}$/) || type(p.bytes)!='int' || p.bytes<1024 || p.bytes>67108864 ||
        type(p.installedBytes)!='int' || p.installedBytes<1024 || p.installedBytes>134217728) die('Invalid pinned core package');
    if (version[2]=='401' && p.manager!='opkg') die('IPK-only compatibility revision');
    let expected='1.13.21-obhod.'+(version[2]=='500'?'5':version[2]=='400'||version[2]=='401'?'4':version[2]=='300'?'3':'2');
    if (p.coreVersion && p.coreVersion!=expected) die('Invalid core version');
    p.coreVersion=expected;
}
if (ARGV[3]=='validate') {
    let wanted=ARGV[5]=='auto' ? catalog.version : ARGV[5];
    exit(length(filter(rows,p=>p.coreVersion==wanted)) ? 0 : 1);
}
// Package revisions, unlike the IPC version, distinguish local builds.
// Read once for coreVersions, never in the regular status RPC.
function installedCores(manager) {
    let apk = manager == 'apk', result = {};
    let db = open(apk ? '/lib/apk/db/installed' : '/usr/lib/opkg/status', 'r');
    if (!db) return result;
    let pkg = '', version = '';
    for (let line; (line = db.read('line')) != null && length(line); ) {
        if (index(line, apk ? 'P:' : 'Package: ') == 0) {
            pkg = trim(substr(line, apk ? 2 : 9));
            version = '';
        }
        if (pkg != 'obhod-core-native' && pkg != 'sing-box' && pkg != 'sing-box-tiny') continue;
        if (index(line, apk ? 'V:' : 'Version: ') == 0)
            version = trim(substr(line, apk ? 2 : 9));
        if (version && (apk || match(line, /^Status:.* installed\s*$/))) {
            if (pkg == 'obhod-core-native') {
                let n = match(version, /^([0-9]+\.[0-9]+\.[0-9]+)-r?([1-9][0-9]*)$/);
                if (n) result.native = n[1] + '-r' + n[2];
            } else {
                result.legacyProfile = pkg == 'sing-box' ? 'full' : 'lite';
                let n = match(version, /^1\.13\.21-r?(200|300|400|401|500)$/);
                result.legacy = n ? '1.13.21-obhod.' + substr(n[1], 0, 1) : version;
            }
            pkg = '';
        }
    }
    db.close();
    return result;
}

function nativePackages(arch, manager, release) {
    if (!((manager == 'apk' && release == '25.12') || (manager == 'opkg' && release == '24.10'))) return [];
    let rows = [], seen = {};
    for (let line in split(readfile('/usr/share/obhod/native-packages.tsv') || '', '\n')) {
        let f = split(line, '\t');
        if (f[0] != manager || f[1] != arch) continue;
        let n = match(f[3] || '', /^obhod-core-native[-_]([0-9]+\.[0-9]+\.[0-9]+)-r?([1-9][0-9]*)_/);
        if (length(f) != 8 || !n || (f[2] != 'full' && f[2] != 'router') || seen[f[2]] ||
            !match(f[4], /^[0-9a-f]{64}$/) || !match(f[7], /^[0-9a-f]{64}$/) ||
            !match(f[5], /^[1-9][0-9]*$/) || int(f[5]) < 1024 || int(f[5]) > 67108864 ||
            !match(f[6], /^[1-9][0-9]*$/) || int(f[6]) < 1024 || int(f[6]) > 134217728)
            return null;
        let asset = manager == 'apk' ? 'obhod-core-native-' + n[1] + '-r' + n[2] + '_' + arch + '.apk'
            : 'obhod-core-native_' + n[1] + '-' + n[2] + '_' + arch + '.ipk';
        if (asset != f[3]) return null;
        seen[f[2]] = true;
        push(rows, { profile:f[2], value:n[1] + '-r' + n[2], downloadBytes:int(f[5]), installedBytes:int(f[6]) });
    }
    return rows;
}

if (ARGV[3]=='list') {
    printf('%J\n',{ versions: map(rows,p=>({value:p.coreVersion,profile:p.profile,recommended:p.coreVersion==catalog.version,
        downloadBytes:p.bytes,installedBytes:p.installedBytes})), recommended:catalog.version,
        native:nativePackages(ARGV[1], ARGV[2], ARGV[4]), installed:installedCores(ARGV[2]) });
    exit(0);
}
let wanted=ARGV[5] || 'auto';
if (wanted=='auto') wanted=catalog.version || '1.13.21-obhod.3';
rows=filter(rows,p=>p.coreVersion==wanted);
if (!length(rows)) exit(0);
if (length(rows)!=1) die('Ambiguous core package');
let p=rows[0];
print(p.url,' ',p.sha256,' ',p.bytes,' ',p.installedBytes,' ',p.version,'\n');
