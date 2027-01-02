// SPDX-License-Identifier: Apache-2.0
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { createHash, randomUUID } = require('node:crypto');

const MAX_BATCH = 8 * 1024 * 1024;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const pending = directory => path.join(directory, '.native-replacing');
const hasPending = directory => !!fs.lstatSync(pending(directory),{throwIfNoEntry:false});
const activeDrafts = new Set();

// A crash can leave a draft before the journal is armed or just after the
// batch commits. Only remove our own marked scratch directories.
function discardDrafts(directory) {
  for (const item of fs.readdirSync(directory,{withFileTypes:true})) {
    if (!item.isDirectory() || !/^\.candidate-(?:[A-Za-z0-9]{6}|[0-9a-f-]{36})$/.test(item.name)) continue;
    const dir = path.join(directory,item.name);
    if (activeDrafts.has(dir)) continue;
    if (fs.lstatSync(path.join(dir,'.native-cache'),{throwIfNoEntry:false})?.isFile()) {
      fs.rmSync(dir,{recursive:true,force:true,maxRetries:3});
    }
  }
}

// The directory rename makes all undo records visible before the first
// replacement. A file still in staging has not been published. Restoring an
// old file consumes its backup, so another interrupted recovery is safe.
function recoverBatch(directory) {
  const journal = pending(directory);
  const marker = fs.lstatSync(journal,{throwIfNoEntry:false});
  if (!marker) return;
  const previous = path.join(journal,'previous');
  if (!marker.isDirectory() || !fs.lstatSync(previous).isDirectory()) {
    throw new Error('Повреждён журнал обновления списков Native.');
  }
  for (const item of fs.readdirSync(previous,{withFileTypes:true})) {
    const match = /^((?:preset|remote)-[a-f0-9]{64}\.(?:srs|json))(\.absent)?$/.exec(item.name);
    if (!match || !item.isFile()) throw new Error('Повреждён журнал обновления списков Native.');
    const staged = path.join(journal,match[1]);
    if (fs.lstatSync(staged,{throwIfNoEntry:false})) continue;
    const target = path.join(directory,match[1]);
    if (!match[2]) fs.renameSync(path.join(previous,item.name),target);
    else if (fs.lstatSync(target,{throwIfNoEntry:false})) fs.renameSync(target,staged);
  }
  const done = path.join(directory,'.candidate-'+randomUUID());
  fs.renameSync(journal,done);
  fs.rmSync(done,{recursive:true,force:true,maxRetries:3});
}

function publishBatch(directory, dir, files, prepared) {
  const changed = files.filter(({file},i)=>prepared[i].path !== file);
  const journal = pending(directory);
  const previous = path.join(dir,'previous');
  fs.mkdirSync(previous,{mode:0o700});
  for (const {file} of changed) {
    const backup = path.join(previous,path.basename(file));
    const st = fs.lstatSync(file,{throwIfNoEntry:false});
    if (!st) {
      fs.writeFileSync(backup+'.absent','',{mode:0o600,flag:'wx',flush:true});
      continue;
    }
    if (!st.isFile() || st.size > MAX_BATCH) throw new Error('Повреждён файл списка Native.');
    fs.copyFileSync(file,backup,fs.constants.COPYFILE_EXCL);
    fs.utimesSync(backup,st.atime,st.mtime);
    const fd = fs.openSync(backup,'r+');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  }
  fs.renameSync(dir,journal);
  try {
    for (const {file} of changed) fs.renameSync(path.join(journal,path.basename(file)),file);
    fs.renameSync(journal,dir);
  } catch (error) {
    recoverBatch(directory);
    throw error;
  }
  prepared.forEach((entry,i)=>{ entry.path = files[i].file; });
}

function sources(directory, routing, base) {
  const names = new Set();
  function item(scope, id, url, kind) {
    const extension = path.extname(new URL(url).pathname).toLowerCase();
    const format = extension === '.srs' ? 'binary' : 'source';
    const plain = !['.srs', '.json'].includes(extension);
    const key = hash(JSON.stringify([scope, id, url, kind]));
    if (names.has(scope + '/' + id)) throw new Error('У списка повторяется идентификатор.');
    names.add(scope + '/' + id);
    const file = path.join(directory, scope + '-' + key + (format === 'binary' ? '.srs' : '.json'));
    return { scope, id, format, kind, plain, file, url };
  }
  return [
    ...routing.presetIds.map(id => item('preset', id, base + '/' + id + '.srs')),
    ...routing.remoteLists.filter(x => x.enabled).map(x => item('remote', x.id, x.url, x.kind))
  ];
}
function fresh(file, ttl) {
  try {
    const st = fs.lstatSync(file);
    const age = Date.now() - st.mtimeMs;
    return st.isFile() && st.size > 0 && st.size <= MAX_BATCH && age >= 0 && age < ttl;
  } catch { return false; }
}
function plain(bytes, kind) {
  let raw;
  try { raw = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch { throw new Error('Ожидается текстовый список в UTF-8.'); }
  const values = new Set();
  for (const line of raw.split(/\r?\n/)) {
    const value = line.replace(/\s*(?:#|\/\/).*$/, '').trim().toLowerCase();
    if (!value) continue;
    if (values.size >= 200000 || value.length > 254) throw new Error('Текстовый список превышает лимит записей.');
    values.add(value);
  }
  if (!values.size) throw new Error('Получен пустой текстовый список.');
  const key = kind === 'cidrs' ? 'ip_cidr' : 'domain_suffix';
  return Buffer.from(JSON.stringify({ version: 3, rules: [{ [key]: [...values].sort() }] }));
}

async function prepareBatch(service, config, base, ttl, verify) {
  discardDrafts(service.directory);
  recoverBatch(service.directory);
  const files = sources(service.directory, config.routing, base);
  if (files.length > 128) throw new Error('Слишком много списков Native.');
  const prepared = new Array(files.length);
  const ac = new AbortController();
  let dir, index = 0, remaining = MAX_BATCH, firstError;
  const consume = size => {
    remaining -= size;
    if (remaining < 0) throw new Error('Суммарный размер списков Native превышает 8 МиБ.');
  };
  const worker = async () => {
    while (index < files.length && !ac.signal.aborted) {
      const slot = index++;
      const {scope,id,url,file,format,kind,plain:text} = files[slot];
      let bytes, staged = file;
      if (fresh(file,ttl)) {
        consume(fs.statSync(file).size);
        bytes = fs.readFileSync(file);
      } else {
        if (!dir) {
          dir = fs.mkdtempSync(path.join(service.directory,'.candidate-'));
          activeDrafts.add(dir);
          fs.writeFileSync(path.join(dir,'.native-cache'),'',{mode:0o600,flag:'wx'});
        }
        staged = path.join(dir,path.basename(file));
        const signal = AbortSignal.any([ac.signal,AbortSignal.timeout(25000)]);
        try {
          const response = await service.fetch(url,{signal,redirect:'follow',httpsOnly:url.startsWith('https:')},config.routing);
          if (!response.ok || !response.body || Number(response.headers.get('content-length') || 0) > remaining) {
            await response.body?.cancel();
            throw new Error();
          }
          const chunks = [];
          for await (const chunk of response.body) {
            consume(chunk.length);
            chunks.push(chunk);
          }
          bytes = Buffer.concat(chunks);
        } catch {
          throw new Error('Не удалось получить список Native №' + (slot + 1) + '. Проверьте адрес, объём и доступность источника.');
        }
        if (text) {
          remaining += bytes.length;
          bytes = plain(bytes,kind);
          consume(bytes.length);
        }
        fs.writeFileSync(staged,bytes,{mode:0o600,flag:'wx',flush:true});
      }
      prepared[slot] = { scope,id,format,path:staged,sha256:hash(bytes) };
    }
  };
  try {
    await Promise.all(Array.from({length: Math.min(3,files.length)}, () => worker().catch(error => {
      firstError ||= error;
      ac.abort();
    })));
    if (firstError) throw firstError;
    if (dir) {
      // Keep the previous cache intact until the whole candidate is understood
      // by the installed core. The same hashes are checked again at publication.
      await verify(prepared);
      publishBatch(service.directory,dir,files,prepared);
    }
    return prepared;
  } finally {
    if (dir) {
      activeDrafts.delete(dir);
      fs.rmSync(dir,{recursive:true,force:true,maxRetries:3});
    }
  }
}
module.exports = { prepareBatch, sources, fresh, hasPending };
