const SCHEMA_REVISION = 3;
const MAX_PROFILES = 40;
const MAX_CONFIGS = 100;
const MAX_RULES = 500;
const MAX_SERVERS = 2000;
// Retain the old per-configuration archives without truncating the migration.
const MAX_ARCHIVED_SERVERS = MAX_CONFIGS * MAX_SERVERS;
const MAX_GEO_ENTRIES = 200;
const MAX_ACCESS_CHECKS = 50;
const MAX_ACCESS_URL_CHARS = 2048;
const ROUTING_ACTIONS = ['proxy', 'ignore', 'block'];
const DEFAULT_BLOCK_RULES = ['chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com']
  .map(domain => `domain_suffix:${domain}`);
const DEFAULT_SETTINGS = {
  subscriptionRefreshMinutes: 60, geoRefreshHours: 24, pingIntervalSeconds: 60, probeConcurrency: 8,
  switchThresholdMs: 200, switchCooldownSeconds: 120,
  ipMode: 'auto',
};
let nextId = 0;

const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key) ? value[key] : undefined;
// Persist only the portable ID. The dashboard and menu use their own artwork.
export const PROFILE_ICONS = Object.freeze({
  home: {label: 'Дом', symbol: 'house.fill'},
  briefcase: {label: 'Работа', symbol: 'briefcase.fill'},
  person: {label: 'Личный', symbol: 'person.fill'},
  family: {label: 'Семья', symbol: 'person.2.fill'},
  shield: {label: 'Защита', symbol: 'shield.lefthalf.filled'},
  lock: {label: 'Замок', symbol: 'lock.fill'},
  key: {label: 'Ключ', symbol: 'key.fill'},
  globe: {label: 'Интернет', symbol: 'globe'},
  wifi: {label: 'Wi-Fi', symbol: 'wifi'},
  cloud: {label: 'Облако', symbol: 'cloud.fill'},
  server: {label: 'Сервер', symbol: 'server.rack'},
  desktop: {label: 'Компьютер', symbol: 'desktopcomputer'},
  phone: {label: 'Телефон', symbol: 'iphone'},
  terminal: {label: 'Терминал', symbol: 'terminal'},
  cpu: {label: 'Процессор', symbol: 'cpu'},
  sparkles: {label: 'ИИ', symbol: 'sparkles'},
  game: {label: 'Игры', symbol: 'gamecontroller.fill'},
  video: {label: 'Видео', symbol: 'play.rectangle.fill'},
  music: {label: 'Музыка', symbol: 'music.note'},
  chat: {label: 'Чаты', symbol: 'bubble.left.fill'},
  book: {label: 'Книги', symbol: 'book.fill'},
  code: {label: 'Разработка', symbol: 'chevron.left.forwardslash.chevron.right'},
  plane: {label: 'Путешествия', symbol: 'airplane'},
  pin: {label: 'Место', symbol: 'mappin.circle.fill'},
  compass: {label: 'Компас', symbol: 'location.north.circle.fill'},
  bolt: {label: 'Молния', symbol: 'bolt.fill'},
  star: {label: 'Избранное', symbol: 'star.fill'},
  heart: {label: 'Сердце', symbol: 'heart.fill'},
  moon: {label: 'Ночь', symbol: 'moon.fill'},
  leaf: {label: 'Лист', symbol: 'leaf.fill'},
});
export const profileIconId = value => typeof value === 'string' && own(PROFILE_ICONS, value) ? value : '';
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const text = (value, limit = 160) => typeof value === 'string'
  ? value.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, limit) : '';
const identifier = (value, fallback) => typeof value === 'string'
  && /^[a-zA-Z0-9_-]{1,80}$/.test(value) && !['__proto__', 'constructor', 'prototype'].includes(value)
  ? value : fallback;
const boundedInteger = (value, min, max, fallback) => typeof value === 'number' && Number.isFinite(value)
  ? Math.max(min, Math.min(max, Math.trunc(value))) : fallback;

// Private results belong only to a modal draft, never browser preferences.
export function serverKeyLines(value) {
  if (typeof value !== 'string' || value.length > 1_000_000) {
    throw new RangeError('Список ключей слишком большой. Вставь до 100 ключей.');
  }
  const lines = [];
  let line = 0;
  for (const raw of value.split(/\r\n|[\r\n]/)) {
    line++;
    const key = raw.trim();
    if (key) lines.push({line, key});
    if (lines.length > MAX_CONFIGS) throw new RangeError('За один раз можно вставить до 100 ключей.');
  }
  if (!lines.length) throw new TypeError('Вставь хотя бы один ключ.');
  return lines;
}

export function parseVlessPaste(value) {
  const seen = new Set(), result = [];
  for (const {line, key} of serverKeyLines(value)) {
    let url;
    try {
      if (key.length > 8192 || !/^vless:\/\//i.test(key)
        || (key.match(/vless:\/\//gi)||[]).length!==1
        || /[\u0000-\u001f\u007f]/.test(key) || /\s/.test(key.split('#', 1)[0])) throw new Error();
      url = new URL(key);
      const uuid = decodeURIComponent(url.username);
      if (!url.hostname || url.password || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(uuid)
        || !/^\d+$/.test(url.port) || Number(url.port) < 1 || Number(url.port) > 65535) throw new Error();
    } catch {
      throw new TypeError(`Строка ${line}: нужен корректный VLESS-ключ. Одна ссылка на строку.`);
    }
    // Spaces/emoji after # are names, not separators between links. Transport
    // paths and query parameters stay intact, including distinct WS paths.
    const identity = key.split('#', 1)[0];
    if (seen.has(identity)) continue;
    seen.add(identity);
    let name = key.includes('#') ? key.slice(key.indexOf('#') + 1) : '';
    try { name = decodeURIComponent(name); } catch { /* Keep a malformed display escape as text. */ }
    name = safeLabel(name).replace(/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/gi, '<redacted>');
    result.push({ key, name: name || `VLESS-сервер ${line}` });
  }
  return result;
}

function hostname(value) {
  if (typeof value !== 'string' || value.length > 253) return '';
  const candidate = text(value, 253).toLowerCase();
  if (!candidate.includes('.')) return '';
  return candidate.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    ? candidate : '';
}
function filename(value) { return text(value, 255).split(/[\\/]/).pop() || ''; }
function rules(value) {
  if (!Array.isArray(value)) return [];
  return [...new Set(value.slice(0, MAX_RULES).map(rule => text(rule, 512)).filter(Boolean))];
}
function publicSourceUrl(value) {
  if (typeof value !== 'string' || value.length > 2048 || /[\u0000-\u0020\u007f]/.test(value)) return '';
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && hostname(url.hostname) && !url.username && !url.password
      && !url.search && !url.hash ? url.href : '';
  } catch { return ''; }
}
// Route lookup is local and host-based. Never forward the rest of a pasted URL.
export function routeHost(value) {
  const input = value.trim();
  if (!input || /[\u0000-\u001f\u007f]/.test(input)) return '';
  const address = input.replace(/^(?:[a-z][a-z0-9+.-]*:)?\/\//i, '');
  let authority = address.split(/[/?#]/, 1)[0];
  if (!authority || /[\s\\]/.test(authority)) return '';
  // URL requires brackets around IPv6, but the route API expects a bare address.
  if (!authority.includes('[') && !authority.includes('@') && authority.split(':').length > 2) {
    authority = `[${authority}]`;
  }
  try {
    const url = new URL(`https://${authority}`);
    if (!url.hostname || url.port === '0') return '';
    const host = url.hostname.replace(/\.$/, '');
    if (host.startsWith('[')) return host.slice(1, -1);
    return host.length <= 253 && host.split('.').every(label =>
      /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(label)) ? host : '';
  } catch { return ''; }
}

export function normalizeAccessUrl(value) {
  if (typeof value !== 'string' || value.length > MAX_ACCESS_URL_CHARS || /[\u0000-\u001f\u007f]/.test(value)) return '';
  const candidate = value.trim();
  // Checks are plain destinations, not authenticated URLs or parameterized requests.
  if (!/^https?:\/\//i.test(candidate) || /[\s\\<>"\u0000-\u001f\u007f?#]/.test(candidate)
    || /%(?![a-f0-9]{2})/i.test(candidate) || /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i.test(candidate)) return '';
  const authority = candidate.slice(candidate.indexOf('://') + 3).split('/')[0];
  if (authority.includes('@')) return '';
  try {
    const url = new URL(candidate);
    const host = url.hostname;
    const domain = host.endsWith('.') ? host.slice(0, -1) : host;
    const validHost = host.startsWith('[') && host.endsWith(']')
      || domain.length > 0 && domain.length <= 253 && domain.split('.').every(label =>
        /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
    return validHost && !url.username && !url.password && !url.search && !url.hash
      && url.href.length <= MAX_ACCESS_URL_CHARS ? url.href : '';
  } catch { return ''; }
}
export function normalizeAccessChecks(value) {
  if (!Array.isArray(value)) return [];
  const usedIds = new Set();
  const usedUrls = new Set();
  const checks = [];
  for (const [index, candidate] of value.slice(0, MAX_ACCESS_CHECKS).entries()) {
    if (!record(candidate)) continue;
    const url = normalizeAccessUrl(own(candidate, 'url'));
    const id = identifier(own(candidate, 'id'), `access-check-${index + 1}`);
    if (!url || usedIds.has(id) || usedUrls.has(url)) continue;
    usedIds.add(id);
    usedUrls.add(url);
    const item = { id, url };
    if (['preferred','diagnostic'].includes(candidate.mode)) item.mode=candidate.mode;
    if (typeof candidate.service==='string' && /^[a-z][a-z0-9-]{0,31}$/.test(candidate.service)) item.service=candidate.service;
    checks.push(item);
  }
  return checks;
}
function defaultGeoCatalog() {
  const base = 'https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/';
  return [
    { id: 'geoip-ru', name: 'Россия', kind: 'geoip', code: 'ru', sourceUrl: `${base}geoip.dat` },
    { id: 'geosite-category-ru', name: 'Российские домены', kind: 'geosite',
      code: 'category-ru', sourceUrl: `${base}geosite.dat` },
  ];
}
function normalizeGeoCatalog(value) {
  if (!Array.isArray(value)) return defaultGeoCatalog();
  const usedIds = new Set();
  return value.slice(0, MAX_GEO_ENTRIES).flatMap((entry, index) => {
    if (!record(entry) || !['geoip', 'geosite'].includes(own(entry, 'kind'))) return [];
    const id = identifier(own(entry, 'id'), `geo-${index + 1}`);
    const code = text(own(entry, 'code'), 120).toLowerCase();
    if (usedIds.has(id) || !/^[a-z0-9][a-z0-9_.:@-]{0,119}$/.test(code)) return [];
    usedIds.add(id);
    return [{ id, name: text(own(entry, 'name')) || code, kind: own(entry, 'kind'), code,
      sourceUrl: publicSourceUrl(own(entry, 'sourceUrl')) }];
  });
}
function normalizeSettings(value) {
  const settings = record(value) ? value : {};
  const limits = {
    subscriptionRefreshMinutes: [5, 1440], geoRefreshHours: [1, 168],
    pingIntervalSeconds: [10, 3600], switchThresholdMs: [20, 5000], switchCooldownSeconds: [0, 3600],
  };
  return { ...Object.fromEntries(Object.entries(limits).map(([key, [min, max]]) =>
    [key, boundedInteger(own(settings, key), min, max, DEFAULT_SETTINGS[key])])),
    probeConcurrency: [4,8,16].includes(own(settings,'probeConcurrency')) ? own(settings,'probeConcurrency') : 8,
    disableIPCheck: own(settings, 'disableIPCheck') === true,
    ipMode: ['auto','ipv4','ipv6'].includes(own(settings,'ipMode')) ? own(settings,'ipMode') : 'auto' };
}
function normalizeRouting(value, geoCatalog) {
  const source = record(value) ? value : {};
  const sourceGeo = record(own(source, 'geo')) ? own(source, 'geo') : {};
  const byRule = new Map(geoCatalog.map(entry => [`${entry.kind}:${entry.code}`, entry.id]));
  const validIds = new Set(geoCatalog.map(entry => entry.id));
  const result = { proxy: [], ignore: [], block: [], geo: { proxy: [], ignore: [], block: [] } };
  for (const action of ROUTING_ACTIONS) {
    const oldRules = action === 'ignore' ? rules(own(source, 'direct')) : [];
    const oldGeo = action === 'ignore' ? rules(own(sourceGeo, 'direct')) : [];
    const selected = new Set([...rules(own(sourceGeo, action)), ...oldGeo].filter(id => validIds.has(id)));
    for (const rule of [...new Set([...rules(own(source, action)), ...oldRules])]) {
      const geoId = byRule.get(rule);
      if (geoId) selected.add(geoId);
      else result[action].push(rule);
    }
    result[action] = result[action].slice(0, MAX_RULES);
    result.geo[action] = [...selected].slice(0, MAX_GEO_ENTRIES);
  }
  return result;
}
function serverPriority(value) { return boundedInteger(value, -999, 999, 0); }
function serverType(value) {
  const candidate = text(value, 32).toLowerCase();
  return /^[a-z0-9][a-z0-9+_.-]{0,31}$/.test(candidate) ? candidate : 'unknown';
}
function safeLabel(value) {
  const candidate = text(value);
  return /(?:https?|vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic):\/\//i.test(candidate) ? '' : candidate;
}
function serverMetadata(server) {
  return { id: server.id, name: server.name, type: server.type,
    priority: server.priority, enabled: server.enabled, ...(server.filtered?{filtered:true}:{}),
    ...(server.sourceId?{sourceId:server.sourceId}:{}) };
}
function sourceNames(value) {
  return Array.isArray(value)
    ? [...new Set(value.slice(0, MAX_CONFIGS).map(safeLabel).filter(Boolean))] : [];
}
function normalizeServers(value, limit = MAX_SERVERS) {
  if (!Array.isArray(value)) return [];
  const usedIds = new Set();
  const result = [];
  for (const [index, server] of value.slice(0, limit).entries()) {
    if (!record(server)) continue;
    const id = identifier(own(server, 'id'), `server-${index + 1}`);
    if (usedIds.has(id)) continue;
    usedIds.add(id);
    result.push({
      id, name: safeLabel(own(server, 'name')) || `Сервер ${index + 1}`,
      type: serverType(own(server, 'type')), priority: serverPriority(own(server, 'priority')),
      enabled: own(server, 'enabled') !== false, archived: own(server, 'archived') === true,
      filtered: own(server,'filtered')===true, sourceId:identifier(own(server,'sourceId'),''),
      sourceNames: sourceNames(own(server, 'sourceNames')),
    });
  }
  return result;
}
function addArchiveEntry(archive, server, names = []) {
  const previous = archive.get(server.id);
  const sources = sourceNames([...(previous?.sourceNames || server.sourceNames || []), ...names]);
  archive.set(server.id, { ...serverMetadata(previous || server), sourceNames: sources });
}
function generalProfile(routing, accessChecks, autoConnect = false, icon = '') {
  const block = routing?.block || [...DEFAULT_BLOCK_RULES];
  const geoBlock = routing?.geo?.block || [];
  return {
    id: 'general', name: 'Общий', type: 'direct', icon: profileIconId(icon),
    description: 'Блокирует выбранные ресурсы; остальной трафик направляет напрямую в сеть.',
    configs: [], archive: [], accessChecks: normalizeAccessChecks(accessChecks),
    routing: { proxy: [], ignore: [], block, geo: { proxy: [], ignore: [], block: geoBlock } },
    username: '', authMode: 'password', example: false, autoConnect: autoConnect === true,
  };
}
export function freshState() {
  return {version:2, schemaRevision:SCHEMA_REVISION, geoCatalog:defaultGeoCatalog(),
    settings:{...DEFAULT_SETTINGS}, profiles:[generalProfile({block:[],geo:{block:[]}})]};
}
function normalizeConfig(value, index, type, usedIds) {
  if (!record(value)) return null;
  let id = identifier(own(value, 'id'), `config-${index + 1}`);
  let duplicate = 0;
  while (usedIds.has(id)) id = `config-${index + 1}-${++duplicate}`;
  usedIds.add(id);
  return {
    ...(identifier(own(value,'sourceId'),'') ? {sourceId:value.sourceId} : {}),
    ...(Array.isArray(own(value,'filters')) ? {filters:value.filters.filter(record).map(rule=>({
      field:text(own(rule,'field')),value:text(own(rule,'value'),120),exclude:own(rule,'exclude')===true
    }))} : {}),
    id, name: text(own(value, 'name')) || `Конфигурация ${index + 1}`,
    kind: type === 'openvpn' ? 'file' : ['vless','static'].includes(own(value, 'kind')) ? value.kind : 'url',
    filename: type === 'openvpn' ? filename(own(value, 'filename')) : '',
    sourceLabel: type === 'subscription' ? own(value, 'kind') === 'vless' ? 'VLESS' : own(value, 'kind') === 'static' ? 'Xray' : hostname(own(value, 'sourceLabel')) : '',
    enabled: own(value, 'enabled') !== false, updatedAt: null, latency: null,
    servers: type === 'subscription' ? normalizeServers(own(value, 'servers')) : [],
  };
}
// routing is the snapshot consumed by the kernel. A binding keeps the
// connection's own editable rules alongside it, even when they are empty.
function routingBinding(source, geoCatalog) {
  const id = identifier(source?.routingProfileId, '');
  return id.startsWith('route-')
    ? {routingProfileId:id, customRouting:normalizeRouting(source.customRouting,geoCatalog)}
    : {routingProfileId:''};
}
export function normalizeState(value) {
  if (!record(value) || own(value, 'version') !== 2 || !Array.isArray(own(value, 'profiles'))) return freshState();
  const geoCatalog = normalizeGeoCatalog(own(value, 'geoCatalog'));
  const profiles = [];
  const usedIds = new Set(['general']);
  for (const [index, candidate] of own(value, 'profiles').entries()) {
    if (profiles.length >= MAX_PROFILES - 1) break;
    if (!record(candidate) || own(candidate, 'id') === 'general') continue;
    const type = own(candidate, 'type');
    if (!['openvpn','subscription','bypass','ssh','wireguard'].includes(type)) continue;
    const endpoint = own(candidate, 'custom');
    const custom = {};
    if (record(endpoint) && (type === 'ssh' || type === 'wireguard')) {
      for (const key of ['host','key',...(type === 'ssh' ? ['user'] : ['ip','dns'])]) custom[key] = text(own(endpoint,key),253);
      custom.port = own(endpoint,'port');
      custom.all = own(endpoint,'all') === true;
    }
    let id = identifier(own(candidate, 'id'), `profile-${index + 1}`);
    let duplicate = 0;
    while (usedIds.has(id)) id = `profile-${index + 1}-${++duplicate}`;
    usedIds.add(id);
    const configValues = Array.isArray(own(candidate, 'configs')) ? own(candidate, 'configs') : [];
    const usedConfigIds = new Set();
    const configs = configValues.slice(0, MAX_CONFIGS)
      .map((config, configIndex) => normalizeConfig(config, configIndex, type, usedConfigIds)).filter(Boolean);
    const archive = new Map();
    if (type === 'subscription') {
      for (const server of normalizeServers(own(candidate, 'archive'), MAX_ARCHIVED_SERVERS)) addArchiveEntry(archive, server);
      for (const config of configs) {
        for (const server of config.servers) if (server.archived) addArchiveEntry(archive, server, [config.name]);
      }
    }
    for (const config of configs) {
      config.servers = config.servers.filter(server => !server.archived).map(serverMetadata);
      for (const server of config.servers) archive.delete(server.id);
    }
    profiles.push({
      ...(['ssh','wireguard'].includes(type) ? {custom} : {}),
      ...(identifier(own(candidate,'customSourceId'),'') ? {customSourceId:candidate.customSourceId} : {}),
      icon: profileIconId(own(candidate, 'icon')),
      id, name: text(own(candidate, 'name')) || `Профиль ${index + 1}`, type,
      description: text(own(candidate, 'description'), 500), configs, archive: [...archive.values()],
      protocolPolicy: typeof own(candidate,'protocolPolicy')==='string'?candidate.protocolPolicy:'',
      accessChecks: normalizeAccessChecks(own(candidate, 'accessChecks')),
      routing: normalizeRouting(own(candidate, 'routing'), geoCatalog),
      ...routingBinding(candidate, geoCatalog),
      username: type === 'openvpn' ? text(own(candidate, 'username'), 128) : '',
      authMode: own(candidate, 'authMode') === 'otp' ? 'otp' : 'password', example: own(candidate, 'example') === true,
      autoConnect: own(candidate, 'autoConnect') === true,
      networkFilters: Array.isArray(candidate.networkFilters) ? candidate.networkFilters.filter(record) : [],
    });
  }
  const general = own(value, 'profiles').find(candidate => record(candidate) && own(candidate, 'id') === 'general');
  const generalRouting = normalizeRouting(general && own(general, 'routing'), geoCatalog);
  // A schema marker makes an intentional empty block list survive subsequent saves.
  if ((!general || !(own(value, 'schemaRevision') >= SCHEMA_REVISION)) && !generalRouting.block.length && !generalRouting.geo.block.length) {
    generalRouting.block = [...DEFAULT_BLOCK_RULES];
  }
  profiles.push({...generalProfile(generalRouting, general && own(general, 'accessChecks'),
    general && own(general, 'autoConnect'), general && own(general, 'icon')), ...routingBinding(general, geoCatalog)});
  return { version: 2, schemaRevision: SCHEMA_REVISION, geoCatalog,
    knownNetworks: Array.isArray(value.knownNetworks) ? value.knownNetworks.filter(record) : [],
    settings: normalizeSettings(own(value, 'settings')), profiles };
}
export function createId(prefix = 'profile') {
  const safePrefix = /^[a-zA-Z][a-zA-Z0-9_-]{0,24}$/.test(prefix) ? prefix : 'profile';
  const suffix = globalThis.crypto?.randomUUID?.()
    || `${Date.now().toString(36)}-${(++nextId).toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  return `${safePrefix}-${suffix}`;
}
export function countRules(profile) {
  if (!record(profile) || !record(profile.routing)) return 0;
  const geo = record(profile.routing.geo) ? profile.routing.geo : {};
  return ROUTING_ACTIONS.reduce((total, key) => total + rules(own(profile.routing, key)).length
    + rules(own(geo, key)).length, 0);
}
export function moveProfile(state, id, direction) {
  if (!record(state) || !Array.isArray(state.profiles) || id === 'general' || ![-1, 1].includes(direction)) return false;
  const index = state.profiles.findIndex(profile => profile.id === id);
  const target = index + direction;
  const generalIndex = state.profiles.findIndex(profile => profile.id === 'general');
  if (index < 0 || target < 0 || generalIndex < 0 || index >= generalIndex || target >= generalIndex) return false;
  [state.profiles[index], state.profiles[target]] = [state.profiles[target], state.profiles[index]];
  return true;
}
export function mergeServers(profile, config, incoming) {
  if (!record(profile) || !record(config) || !Array.isArray(profile.configs) || !profile.configs.includes(config)) return [];
  const existing = normalizeServers(own(config, 'servers'));
  const replacements = normalizeServers(incoming);
  const replacementIds = new Set(replacements.map(server => server.id));
  const archive = new Map();
  for (const server of normalizeServers(own(profile, 'archive'), MAX_ARCHIVED_SERVERS)) addArchiveEntry(archive, server);
  const activeElsewhere = new Map();
  for (const other of profile.configs) {
    if (other === config) continue;
    for (const server of normalizeServers(own(other, 'servers'))) {
      if (!server.archived && !activeElsewhere.has(server.id)) activeElsewhere.set(server.id, server);
    }
  }
  const currentById = new Map(existing.map(server => [server.id, server]));
  const merged = replacements.map(server => {
    const previous = currentById.get(server.id) || archive.get(server.id) || activeElsewhere.get(server.id);
    return { ...serverMetadata(server), priority: previous?.priority ?? 0, enabled: previous?.enabled ?? true };
  });
  for (const server of existing) {
    if (!replacementIds.has(server.id) && !activeElsewhere.has(server.id)) addArchiveEntry(archive, server, [config.name]);
  }
  for (const id of new Set([...replacementIds, ...activeElsewhere.keys()])) archive.delete(id);
  if (archive.size > MAX_ARCHIVED_SERVERS) throw new RangeError('Архив профиля превысил допустимый размер.');
  profile.archive = [...archive.values()];
  config.servers = merged;
  return merged;
}
export function adjustServerPriority(config, id, delta) {
  if (!record(config) || !Array.isArray(config.servers) || ![-1, 1].includes(delta)) return false;
  const server = config.servers.find(candidate => record(candidate) && candidate.id === id);
  if (!server) return false;
  const previous = serverPriority(server.priority);
  const next = serverPriority(previous + delta);
  if (previous === next) return false;
  server.priority = next;
  return true;
}
export function toggleServer(config, id) {
  if (!record(config) || !Array.isArray(config.servers)) return false;
  const server = config.servers.find(candidate => record(candidate) && candidate.id === id);
  if (!server) return false;
  server.enabled = server.enabled === false;
  return true;
}
