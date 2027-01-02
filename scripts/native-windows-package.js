// SPDX-License-Identifier: Apache-2.0
// Local preview. Use the same checked runtimes and filters as the normal build.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { pipeline } = require('node:stream/promises');
const { prepareRuntime, hash } = require('./prepare-native-runtime');
const assert = require('node:assert/strict');
const { build, Arch, Platform } = require('electron-builder');
const asar = require('@electron/asar');
const root = path.resolve(__dirname,'..');
const pkg = require('../package.json');
const [matrixDir, destinationDir, target='portable'] = process.argv.slice(2);
assert.ok(matrixDir && destinationDir && ['portable','dir','verify'].includes(target),
  'node scripts/native-windows-package.js <matrix> <packages> [portable|dir|verify]');
const packages = path.resolve(destinationDir);
const output = path.join(packages,'windows');
const notices = path.join(packages,'notices');
const matrix = path.resolve(matrixDir);

async function stageRuntime(ctx) {
  // 7-Zip stores the source file's Windows attributes, including PINNED.
  // Give the staged copy normal attributes without touching the input.
  const runtime = path.join(ctx.appOutDir, 'resources', 'runtime');
  const target = path.join(runtime, 'sing-box.exe');
  const dir = await fs.promises.mkdtemp(path.join(runtime, 'stage-'));
  const temp = path.join(dir, 'sing-box.exe');
  try {
    await pipeline(fs.createReadStream(target), fs.createWriteStream(temp, { flags: 'wx' }));
    assert.equal(hash(temp), hash(target));
    await fs.promises.rename(temp, target);
  } finally {
    await fs.promises.rm(temp, { force: true });
    await fs.promises.rmdir(dir);
  }
  await require('./check-windows-package')(ctx);
}

async function main() {
  assert.equal(process.platform, 'win32');
  for (const args of [['scripts/check-compliance.js','--require-runtime'], ['scripts/generate-npm-notices.js','--check']]) {
    execFileSync(process.execPath,args,{cwd:root,stdio:'inherit',windowsHide:true});
  }
  const expected = target === 'verify' ? null : await prepareRuntime({matrix, notices});
  if (target !== 'verify') fs.mkdirSync(output,{recursive:true});
  const version = pkg.version+'-native.11';
  // electron-builder otherwise reads the build machine's local calendar year
  // even with SOURCE_DATE_EPOCH set. Both PE files must match this release.
  const notice = fs.readFileSync(path.join(root,'NOTICE'),'utf8').match(/^Copyright (\d{4}) (.+)$/m);
  assert.equal(notice?.[2], pkg.author, 'Expected project copyright in NOTICE');
  const copyright = `Copyright © ${notice[1]} ${pkg.author}`;
  process.env.CSC_IDENTITY_AUTO_DISCOVERY='false';
  let checkedPortable = false;
  if (target !== 'verify') await build({
    projectDir:root,
    targets:Platform.WINDOWS.createTarget([target], Arch.x64),
    publish:'never',
    effectiveOptionComputed: ([defines, commands]) => {
      assert.ok(commands.VIAddVersionKey.some(line => line.endsWith(` LegalCopyright "${copyright}"`)),
        'NSIS copyright must match NOTICE');
      // Check the actual NSIS defines in case a builder update changes
      // which boolean selects the per-launch $PLUGINSDIR directory.
      assert.ok(!Object.hasOwn(defines, 'UNPACK_DIR_NAME'));
      assert.equal(defines.REQUEST_EXECUTION_LEVEL, 'user');
      // NSIS records the mtime of the generated .7z as a FILETIME even
      // when 7-Zip omits timestamps for the individual entries.
      const payload = defines.APP_64;
      assert.equal(fs.realpathSync(path.dirname(payload)), fs.realpathSync(output));
      assert.match(path.basename(payload), /-x64\.nsis\.7z$/);
      assert.ok(fs.lstatSync(payload).isFile());
      const epoch = 1704067200; // 2024-01-01 UTC, same as the package input epoch
      fs.utimesSync(payload, epoch, epoch);
      checkedPortable = true;
      return false;
    },
    config: {
      copyright,
      directories:{output},
      afterPack:stageRuntime,
      portable:{unpackDirName:true},
      electronDist:path.join(root,'node_modules','electron','dist'),
      electronVersion:require('electron/package.json').version,
      npmRebuild:false,
      publish:null,
      extraMetadata: { version, obhodNativePreview:true },
      win:{signExecutable:false,artifactName:'Obhod-'+version+'-amd64.exe'}
    }
  });
  if (target === 'portable') assert.ok(checkedPortable, 'NSIS settings were not checked');
  const resources=path.join(output,'win-unpacked','resources');
  const bin=path.join(resources,'runtime');
  const caps = await prepareRuntime({matrix, notices, runtime:bin, verify:true});
  if (expected) assert.deepEqual(caps,expected);
  assert.equal(hash(path.join(bin,'sing-box.exe')),hash(path.join(root,'windows/runtime/sing-box.exe')));
  const archive=path.join(resources,'app.asar');
  require('./check-windows-package').checkArchive(archive);
  const meta=JSON.parse(asar.extractFile(archive,'package.json').toString('utf8'));
  assert.ok(meta.obhodNativePreview===true && meta.version===version);
  const mainFiles = ['main','preload','backend-service','native-service','native-lists','rule-set-service','native-client',
    'native-profile','profile-store','recovery-controller','subscription-service','system-proxy'];
  for (const file of ['docs/LICENSING.md','windows/src/renderer/desktop.js',
    ...['renderer.js','settings-layout.js','index.html','settings-layout.css','desktop.css'].map(n=>'windows/src/renderer/'+n),
    ...mainFiles.map(base=>'windows/src/main/'+base+'.js')]){
    assert.deepEqual(asar.extractFile(archive,path.normalize(file)),fs.readFileSync(path.join(root,file)));
  }
  function metadata(file, content) {
    const location = path.join(output,file);
    if (target === 'verify') {
      assert.equal(fs.readFileSync(location,'utf8'),content,'Packaged file mismatch: '+file);
    } else {
      fs.writeFileSync(location,content);
    }
  }
  metadata('native-capabilities.json',JSON.stringify(caps.full,null,2)+'\n');
  metadata('native-proxy-capabilities.json',JSON.stringify(caps.proxy,null,2)+'\n');
  const files = fs.readdirSync(output,{recursive:true}).filter(n=>fs.statSync(path.join(output,n)).isFile()
    && n!=='SHA256SUMS' && !n.endsWith('.yml') && !n.endsWith('.yaml') && !n.endsWith('.log')).sort();
  metadata('SHA256SUMS',files.map(n=>hash(path.join(output,n))+'  '+n.replaceAll('\\','/')+'\n').join(''));
  console.log('Verified packaged application, sing-box, Native full and proxy, IPC and license texts.',output);
}
main().catch(err=>{console.error(err);process.exit(1);});
