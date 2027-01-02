// SPDX-License-Identifier: Apache-2.0
const { isDeepStrictEqual: equal } = require('node:util');
const { validateConfig } = require('../../../shared/profile');

function invalid(field) {
  throw new Error(field + ' · неподдерживаемое значение или конфликт настроек Native.');
}

function checkFields(value, normalized, path, ignored = []) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) invalid(path);
  for (const key of Object.keys(value)) {
    if (ignored.includes(key)) continue;
    if (!/^[a-zA-Z][a-zA-Z0-9_]{0,47}$/.test(key)) invalid(path);
    const field = path + '.' + key;
    if (!Object.hasOwn(normalized, key)) invalid(field);
    const x = value[key], y = normalized[key];
    if (Array.isArray(y)) {
      if (!Array.isArray(x)) invalid(field);
      // Lists of names can be reordered and de-duplicated, never retyped.
      if (['domains','cidrs','addresses','allowedIps','dns'].includes(key)) {
        if (x.some(item => typeof item !== 'string')) invalid(field);
      } else if (!equal(x,y)) invalid(field);
    } else if (typeof x !== typeof y || x === null && y !== null) invalid(field);
    else if ((typeof x !== 'string' || !['path','name','server','serverName','url','username','endpointHost','privateKey','peerPublicKey','preSharedKey'].includes(key)) && x !== y) {
      invalid(field);
    }
  }
}

// The shared normalizer supports importing older profiles. A live save from
// either Native editor must reject a dropped rule or a substituted setting.
function strictProfile(input) {
  if (!input || !Array.isArray(input.tunnels) || !input.routing) invalid('profile');
  if (input.version !== undefined && input.version !== 6) invalid('profile.version');
  const r = input.routing;
  if (r.activeTunnelId && !input.tunnels.some(t => t?.id === r.activeTunnelId)) throw new Error('Выбранное подключение отсутствует.');
  if (input.tunnels.length && !r.activeTunnelId) invalid('routing.activeTunnelId');
  for (const field of ['localLists','remoteLists','applicationRules','presetIds','dnsBootstrapServers','failoverTunnelIds']) {
    if (r[field] !== undefined && !Array.isArray(r[field])) invalid('routing.' + field);
  }
  const profile = validateConfig(input);
  if (r.failoverEnabled && (!profile.routing.failoverEnabled || !equal(r.failoverTunnelIds, profile.routing.failoverTunnelIds))) {
    throw new Error('Состав группы изменился. Выберите доступные подключения явно.');
  }
  checkFields(input,profile,'profile',['profileRevision','subscriptionIds','subscriptionRevision','routing','tunnels']);
  checkFields(r,profile.routing,'routing',['localLists','remoteLists','applicationRules']);
  for (const key of ['tunnels','localLists','remoteLists','applicationRules']) {
    const records = key === 'tunnels' ? input.tunnels : r[key];
    if (!records) continue;
    const rows = key === 'tunnels' ? profile.tunnels : profile.routing[key];
    const prefix = key === 'tunnels' ? key : 'routing.' + key;
    if (rows.length !== records.length) invalid(prefix);
    const ids = new Set();
    for (const [index,row] of records.entries()) {
      const where = prefix+'['+index+']';
      if (ids.has(rows[index].id)) invalid(where+'.id');
      ids.add(rows[index].id);
      checkFields(row,rows[index],where,row.needsReview === false && key === 'applicationRules' ? ['needsReview'] : []);
    }
  }
  return profile;
}

module.exports = { strictProfile };
