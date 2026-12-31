import { freshState, normalizeState, createId, countRules, moveProfile, adjustServerPriority, toggleServer, routeHost, normalizeAccessUrl, parseVlessPaste, serverKeyLines, PROFILE_ICONS, profileIconId } from './model.js';
import { renderGeoPage, renderJournal, renderGlobalSettings, normalizeWorkRouteSet, openvpnReadiness, renderOpenVPNReadiness, renderOpenVPNRoutes, normalizeServerSupport, serverProbeState, renderServerSupport, renderHistory, historyQuery, mergeHistoryPage, mergeOperationActivity, renderRecentActions, recoveryStatus, renderCardAuth, profileLatencyState, renderProfileLatency } from './catalog-ui.js';
import { renderDOM } from './dom-render.js';

// The application owns drafts. The service owns routing, sessions and durable state.
const state = freshState();
let routeQuery='', routeAnswer='', routeRequest=0;
const runtime = new Map();
const credentials = new Map();
const cardAuthDrafts = new Map();
const authSubmitting = new Set();
const connectionRequests = new Set();
const reconnecting = new Set();
const sourceSecrets = new Map();
const catalogErrors = new Map();
const configFacts = new Map();
const serverSupport = new Map();
const seenOperations = new Set();
let daemonOnline = false;
let daemonReady = false;
let daemonRevision = 0;
let daemonInstanceId = '';
const historyState = {kind:'switches',profileId:'',items:[],nextBefore:null,loading:false,error:'',writeFailed:false,loadedAt:0,requestId:0};
let readiness = {};
let enforcementActive = false;
let waitingForNetwork = false;
let ipModeStatus = null;
let geodataStatus = null;
let saveQueue = Promise.resolve(true);
let pendingSaves = 0;
let mutationVersion = 0;
let polling = false;
let lastPollAt = 0;
let lastMenuData = '';
let lastRuntimeSignature = '';
let lastSaveSucceeded = true;
let daemonStateError = '';
let lastPollError = '';
const serverSearch = new Map();
const routeDrafts = new Map();
const accessDrafts = new Map();
const accessResults = new Map();
const serverProbes = new Map();
const settingsDrafts = new Map();
const busy = new Set();
const events = [];
let modalDraft = null;
let returnFocus = null;
let sidebarCollapsed = false;
const sidebar = window.webkit?.messageHandlers?.hvpnSidebar;
sidebar?.postMessage('read').then(value=>{sidebarCollapsed=value===true;render();}).catch(()=>{});
const defaults = {opacity:56,blur:75};
const background = {...defaults};
const appearanceStores = {
  opacity:window.webkit?.messageHandlers?.hvpnBackgroundOpacity,
  blur:window.webkit?.messageHandlers?.hvpnBackgroundBlur
};
const editedBackground = new Set();
function applyBackground(kind,percent) {
  background[kind] = percent;
  const root = document.documentElement.style;
  if(kind==='opacity'){
    root.setProperty('--background-opacity', `${percent}%`);
    // Compensate for the extra tint of surfaces layered on the window.
    root.setProperty('--layer-opacity', `${Math.round(percent*(.3+.7*(percent/100)**6))}%`);
  } else root.setProperty('--panel-blur', `${percent*.12}px`);
  const slider = document.getElementById(`background-${kind}`);
  if (slider) {
    const value = kind==='opacity'?100-percent:percent;
    slider.value = value;
    slider.style.setProperty('--fill',value+'%');
    slider.setAttribute('aria-valuetext', `${value}%`);
    document.getElementById(`background-${kind}-value`).value = `${value} %`;
  }
  const hint = document.getElementById('blur-hint');
  if(hint)hint.hidden = background.opacity<100;
}
function saveBackground(kind,percent) {
  editedBackground.add(kind);
  applyBackground(kind,percent);
  appearanceStores[kind]?.postMessage(percent).catch(()=>toast('Не удалось сохранить настройки фона.',true));
}
for(const [kind,store] of Object.entries(appearanceStores)){
  store?.postMessage('read').then(percent=>{
    if (!editedBackground.has(kind) && Number.isInteger(percent) && percent>=0 && percent<=100) applyBackground(kind,percent);
  }).catch(()=>{});
}
let filterText = '';
let routingSearch = '', showTypeFilter = false;
let lastProfile = '', lastRouting = '', lastSelectedRow;
let filterType = 'all';
let draggingId = null;
let editingGeoId = null, selectedGeoId = '', catalogSearch = '', catalogTarget = null;
let settingsSection = 'appearance', showCommands = true, selectedCommand = '';
let geoFormDraft = null;
let globalSettingsDraft = null;
let currentRoute = readRoute();
const app = document.getElementById('app');
const modal = document.getElementById('modal');

const paths = {
  copy: '<rect x="8" y="8" width="13" height="13" rx="2"/><path d="M16 5V4a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h1"/>',
  expand:'<path d="M14 4h6v6m0-6-7 7M4 14v6h6m-6 0 7-7"/>',
  external:'<path d="M6 18 18 6M6 6h12v12"/>',
  history:'<path d="M3 4v6h6M3 10a9 9 0 1 1 .6 6M12 7v5l4 2"/>',
  sliders:'<path d="M3 6h6m4 0h8M9 3v6m-6 9h10m4 0h4m-4-3v6M3 12h2m4 0h12M5 9v6"/>',
  blur:'<circle cx="9" cy="9" r="6.7"/><circle cx="15" cy="15" r="6.7"/>',
  pause: '<path d="M7 5v14M17 5v14"/>',
  play: '<path d="M6 4.5a1 1 0 0 1 1.5-.85l12 7.5a1 1 0 0 1 0 1.7l-12 7.5A1 1 0 0 1 6 19.5z"/>',
  restart: '<path d="M19 8a9 9 0 1 0 1.4 7M19 3v5h-5"/>',
  receive: '<path d="M12 3v18m-7-7 7 7 7-7"/>',
  send: '<path d="M12 21V3m-7 7 7-7 7 7"/>',
  panel: '<rect x="2.5" y="4" width="19" height="16" rx="3"/><path d="M9 4v16m7-11-3 3 3 3"/>',
  home: '<path d="m2 11 10-8 10 8M5 9v12h5v-7h4v7h5V9"/>',
  person: '<circle cx="12" cy="7.5" r="4"/><path d="M4 21v-1a7 6 0 0 1 7-6h2a7 6 0 0 1 7 6v1Z"/>',
  family: '<circle cx="9" cy="8" r="3.5"/><path d="M2 20v-1c0-3 3-5 7-5s7 2 7 5v1ZM15 5a3.5 3.5 0 0 1 0 6.5m3 3c2.5.7 4 2.4 4 5.5h-3"/>',
  key: '<path d="M10.5 10a5.5 5.5 0 1 1 3.5 3.5L11.5 16H9v3H6v2H3v-3.5Z"/><circle cx="17" cy="7" r=".8"/>',
  wifi: '<path d="M2 8a15 15 0 0 1 20 0M5.5 12a10 10 0 0 1 13 0M9 16a4.7 4.7 0 0 1 6 0"/><circle cx="12" cy="19" r=".6"/>',
  cloud: '<path d="M7 19a5 5 0 0 1-1-9.9 6.5 6.5 0 0 1 12.7 1.1A4.5 4.5 0 0 1 18 19Z"/>',
  server: '<rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 7h.1M7 17h.1M14 7h3m-3 10h3"/>',
  desktop: '<rect x="2" y="4" width="20" height="13" rx="2"/><path d="M12 17v4m-4 0h8"/>',
  phone: '<rect x="6" y="2" width="12" height="20" rx="3"/><path d="M10.5 5h3m-3 14h3"/>',
  cpu: '<rect x="5" y="5" width="14" height="14" rx="2"/><path d="M9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3"/>',
  sparkles: '<path d="M10 5c1 6 2 7 8 8-6 1-7 2-8 8-1-6-2-7-8-8 6-1 7-2 8-8ZM19 2v6m-3-3h6M20 17v4m-2-2h4"/>',
  game: '<path d="M8 6h8c3 0 4 2 5 6l1 5c.3 2.6-2.4 3.7-4.3 1.7L15 16H9l-2.7 2.7C4.4 20.7 1.7 19.6 2 17l1-5c1-4 2-6 5-6Z"/><path d="M6 11h4M8 9v4m7-1h.1m2-2h.1"/>',
  video: '<rect x="2" y="5" width="20" height="14" rx="3"/><path d="m10 9 5 3-5 3Z"/>',
  music: '<path d="M10 18V5l9-2v5l-9 2"/><ellipse cx="6.5" cy="18" rx="3.5" ry="3"/>',
  chat: '<path d="M7 4h10a5 5 0 0 1 5 5v4a5 5 0 0 1-5 5h-6l-6 3v-3.5A5 5 0 0 1 2 13V9a5 5 0 0 1 5-5Z"/>',
  book: '<path d="M12 6c-3-2-7-2-10-1v14c3-1 7-1 10 1 3-2 7-2 10-1V5c-3-1-7-1-10 1v14"/>',
  code: '<path d="m7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16"/>',
  plane: '<path d="m14 8 5-5c2-2 4 0 2 2l-5 5 3 9-2 2-5-7-5 4v3l-2-2-2-2h3l4-5-7-5 2-2Z"/>',
  pin: '<path d="M20 10c0 6-8 12-8 12S4 16 4 10a8 8 0 0 1 16 0Z"/><circle cx="12" cy="10" r="3"/>',
  compass: '<circle cx="12" cy="12" r="10"/><path d="m17 7-3 7-7 3 3-7Z"/>',
  bolt: '<path d="M14 2 4 14h7l-1 8 10-12h-7Z"/>',
  star: '<path d="m12 2 3.1 6.4 7 .9-5.1 5 1.3 7L12 18l-6.3 3.3 1.3-7-5.1-5 7-.9Z"/>',
  heart: '<path d="M12 21 3.8 13A5.7 5.7 0 0 1 12 5a5.7 5.7 0 0 1 8.2 8Z"/>',
  moon: '<path d="M21 13a9 9 0 1 1-10-10 7.5 7.5 0 0 0 10 10Z"/>',
  leaf: '<path d="M6 18C1 10 10 4 21 3c-1 12-6 20-15 15ZM3 21l12-12"/>',
  logo: '<path d="M4 5h7v7h9v7h-7v-7H4z"/>',
  grid: '<rect x="3" y="3" width="7" height="7" rx="1.4"/><rect x="14" y="3" width="7" height="7" rx="1.4"/><rect x="3" y="14" width="7" height="7" rx="1.4"/><rect x="14" y="14" width="7" height="7" rx="1.4"/>',
  layers: '<path d="m12 3 10 5-10 5L2 8l10-5Zm-9 9 9 5 9-5M3 16l9 5 9-5"/>',
  order: '<path d="M8 4h13M8 12h10M8 20h7M3 3v18m-2-2 2 2 2-2"/>',
  briefcase: '<rect x="3" y="7" width="18" height="14" rx="3"/><path d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M3 12a22 22 0 0 0 18 0M10 12h4v3h-4z"/>',
  shield: '<path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6l8-3Z"/><path d="m8 12 3 3 5-6"/>',
  globe: '<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  minus: '<path d="M5 12h14"/>',
  arrow: '<path d="M5 12h14m-5-5 5 5-5 5"/>',
  filter: '<path d="M3 6h18M6 12h12M10 18h4"/>',
  chevron: '<path d="m9 5 7 7-7 7"/>',
  back: '<path d="M19 12H5m5-5-5 5 5 5"/>',
  up: '<path d="m6 14 6-6 6 6"/>',
  down: '<path d="m6 10 6 6 6-6"/>',
  refresh: '<path d="M20 7v5h-5M4 17v-5h5"/><path d="M6 7a7 7 0 0 1 12-1l2 3M4 15l2 3a7 7 0 0 0 12-1"/>',
  activity: '<path d="M2 12h4l3-8 6 16 3-8h4"/>',
  power: '<path d="M12 2v10M6 5a9 9 0 1 0 12 0"/>',
  settings: '<path d="m9 3-.5 3-2 1L4 6l-2 4 2.5 2v2L2 16l2 4 2.5-1 2 1 .5 3h6l.5-3 2-1 2.5 1 2-4-2.5-2v-2L22 10l-2-4-2.5 1-2-1-.5-3Z" transform="translate(1 0) scale(.9)"/><circle cx="12" cy="12" r="3"/>',
  lock: '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/>',
  check: '<path d="m5 12 4 4L19 6"/>',
  checkCircle: '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7v.1"/>',
  terminal: '<rect x="2" y="4" width="20" height="16" rx="3"/><path d="m6 9 3 3-3 3m6 0h5"/>',
  search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
  file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6Zm0 0v6h6M8 13h8m-8 4h5"/>',
  link: '<path d="m10 13 4-4m-6 6-2 2a3.5 3.5 0 0 1-5-5l5-5a3.5 3.5 0 0 1 5 0m2 2 2-2a3.5 3.5 0 0 1 5 5l-5 5a3.5 3.5 0 0 1-5 0" transform="translate(2 0)"/>',
  upload: '<path d="M12 16V3m-5 5 5-5 5 5M4 16v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"/>',
  close: '<path d="m6 6 12 12M6 18 18 6"/>',
  trash: '<path d="M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7m4-7v7"/>',
  edit: '<path d="m15 4 5 5M4 20l5-1L21 7a2 2 0 0 0-5-5L4 14v6Z"/>',
  routing: '<circle cx="5" cy="12" r="3"/><circle cx="17" cy="5" r="3"/><circle cx="17" cy="19" r="3"/><path d="M7.6 10.5l6.8-4m-6.8 7 6.8 4"/>',
  block: '<circle cx="12" cy="12" r="9"/><path d="m6 6 12 12"/>',
  grip: '<circle cx="8" cy="5" r=".6"/><circle cx="16" cy="5" r=".6"/><circle cx="8" cy="12" r=".6"/><circle cx="16" cy="12" r=".6"/><circle cx="8" cy="19" r=".6"/><circle cx="16" cy="19" r=".6"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v6l4 2"/>',
  eye: '<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>',
};
const icon = (name, cls = '') => `<svg aria-hidden="true" viewBox="0 0 24 24"${cls ? ` class="${cls}"` : ''}>${paths[name] || paths.layers}</svg>`;
const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const findProfile = id => state.profiles.find(profile => profile.id === id);
const ownModes = [
  ['bypass','globe','Напрямую','Без VPN для выбранных адресов'],
  ['ssh','lock','Через SSH','TCP через свой сервер'],
  ['wireguard','routing','Домашний VPN','WireGuard · OpenWrt'],
];
const isOwn = p => ownModes.some(([type])=>p.type===type);
const profileSource = p => isOwn(p) ? (p.type==='bypass'?'Без туннеля':p.custom?.all?'Весь трафик':'По правилам') : configLabel(p.configs.length);
const typeName = type => ({bypass:'Прямой маршрут',ssh:'SSH',wireguard:'WireGuard',openvpn:'OpenVPN',subscription:'Подписки',direct:'Напрямую'}[type] || 'Профиль');
const typeIcon = type => ({bypass:'globe',ssh:'lock',wireguard:'routing',openvpn:'briefcase',subscription:'shield',direct:'globe'}[type] || 'layers');
const typeColor = type => ({bypass:'blue',ssh:'purple',wireguard:'green',openvpn:'green',subscription:'purple',direct:'blue'}[type] || '');
const plural = (n, one, few, many) => n % 10 === 1 && n % 100 !== 11 ? one : n % 10 >= 2 && n % 10 <= 4 && (n % 100 < 12 || n % 100 > 14) ? few : many;
const rulesLabel = n => `${n} ${plural(n,'правило','правила','правил')}`;
const configLabel = n => `${n} ${plural(n,'конфигурация','конфигурации','конфигураций')}`;
const serversLabel = n => `${n} ${plural(n,'сервер','сервера','серверов')}`;
const eligibleConfig = c => c.enabled && (c.kind === 'file' || !c.servers?.length || c.servers.some(s=>s.enabled&&!s.filtered));
const timeLabel = timestamp => new Date(timestamp).toLocaleTimeString('ru-RU', {hour:'2-digit',minute:'2-digit'});
const workRouteTimeLabel = timestamp => new Date(timestamp).toLocaleString('ru-RU', {day:'2-digit',month:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit'});
function profileIcon(profile, selected = profile.icon) {
  const id = profileIconId(selected) || typeIcon(profile.type);
  return `<span class="profile-icon ${profile.type}" data-icon="${id}">${icon(id)}</span>`;
}
const getRuntime = profile => runtime.get(profile.id) || {status:'off',latency:null};
const connectionError = r => ['error','auth_required'].includes(r.status) ? r.error : '';
const badge = profile => `<span class="chip ${typeColor(profile.type)}">${typeName(profile.type)}</span>`;
const exampleBadge = profile => profile.example ? '<span class="chip example">пример</span>' : '';
const isBusy = (kind, pid, cid = '') => operationBusy(kind,pid,cid)||(cid
  ? busy.has(`${kind}:${pid}:${cid}`) || busy.has(`${kind}:${pid}:`)
  : [...busy].some(key => key.startsWith(`${kind}:${pid}:`)));

async function api(path, body) {
  try {
    const message={path,local:readiness.local===true};
    if(path.startsWith('/api/hvpn/state') && state.profiles?.some(p=>p.autoConnect && p.networkFilters?.some(f=>f.ssid)))message.observeSSID=true;
    if(body!==undefined)message.body=body;
    const {status,data}=await window.webkit.messageHandlers.hvpn.postMessage(message);
    if(status!==200)throw Object.assign(new Error(data.error||'Команда недоступна.'),{status});
    daemonOnline=true;
    return data;
  }catch(error){
    if(!error.status)daemonOnline=false;
    throw error;
  }
}
let sourceLibrary=[];
function replaceState(next) {
  sourceLibrary=next.sourceLibrary||[];
  const normalized=normalizeState(next);
  for(const key of Object.keys(state))delete state[key];
  Object.assign(state,normalized);
  for(const pid of cardAuthDrafts.keys())if(!state.profiles.some(p=>p.id===pid&&p.type==='openvpn'))cardAuthDrafts.delete(pid);
  configFacts.clear();serverSupport.clear();
  for(const p of next.profiles||[]){
    for(const c of p.configs||[]){
      configFacts.set(c.id,{sourceConfigured:!!c.sourceConfigured,imported:!!c.imported,openvpnRulesImported:c.openvpnRulesImported===true,openvpnRoutesError:typeof c.openvpnRoutesError==='string'?c.openvpnRoutesError.slice(0,500):'',openvpnRoutes:p.type==='openvpn'?normalizeWorkRouteSet(c.openvpnRoutes):null});
      for(const server of c.servers||[])serverSupport.set(`${p.id}:${server.id}`,{...normalizeServerSupport(server),fields:server.filterParameters||server.parameterValues||{}});
    }
    for(const server of p.archive||[])serverSupport.set(`${p.id}:${server.id}`,normalizeServerSupport(server));
  }

}
function acceptEnvelope(envelope,replacePreferences=true,submittedId='') {
  if(!envelope||typeof envelope!=='object')return;
  const instanceId=typeof envelope.instanceId==='string'?envelope.instanceId:'';
  if(instanceId&&instanceId!==daemonInstanceId){daemonInstanceId=instanceId;daemonRevision=0;seenOperations.clear();}
  if(Number.isInteger(envelope.revision)&&envelope.revision<daemonRevision)return;
  if(Number.isInteger(envelope.revision))daemonRevision=envelope.revision;
  if(replacePreferences&&envelope.state){
    replaceState(envelope.state);
    for(const s of sourceLibrary)s.clientPublicKey=envelope.readiness?.sourcePublicKeys?.[s.id];
  }
  readiness=envelope.readiness||readiness;
  if(envelope.runtime){
    if(envelope.runtime.serviceCatalog)serviceCatalog=envelope.runtime.serviceCatalog;
    runtime.clear();for(const [id,value] of Object.entries(envelope.runtime.profiles||{}))runtime.set(id,value);
    serverProbes.clear();for(const [key,value] of Object.entries(envelope.runtime.serverProbes||{}))serverProbes.set(key,value);
    accessResults.clear();for(const [key,value] of Object.entries(envelope.runtime.accessResults||{}))accessResults.set(key,value);
    enforcementActive=envelope.runtime.enforcementActive===true;
    waitingForNetwork=!enforcementActive&&envelope.runtime.waitingForNetwork===true;
    ipModeStatus=envelope.runtime.ipMode||null;
    geodataStatus=envelope.runtime.geodata||null;
  }
  for(const key of [...busy])if(key.startsWith('operation:'))busy.delete(key);
  const activity=mergeOperationActivity(events,envelope.operations,{...state,sourceLibrary},daemonInstanceId,submittedId);
  events.splice(0,events.length,...activity);
  for(const operation of envelope.operations||[]){
    const active=['queued','running','pending'].includes(operation.status);
    if(active){busy.add(`operation:${operation.id}`);seenOperations.add(operation.id);}
    else if(seenOperations.delete(operation.id)||operation.id===submittedId){
      const failed=operation.status==='error'||operation.status==='failed';
      if(failed)toast(operation.error||'Операция завершилась с ошибкой.',true);
      else if(operation.action==='refresh-source')toast('Подписка обновлена · '+serversLabel(operation.result?.serverCount||0));
    }
  }
  readiness.operations=envelope.operations||[];
}
function persist(next=state) {
  const snapshot=normalizeState(next),version=++mutationVersion;
  if(next.libraryChange)snapshot.libraryChange=next.libraryChange;
  pendingSaves++;
  saveQueue=saveQueue.then(async()=>{
    try {
      if(!daemonReady)throw new Error('Демон недоступен. Изменения ещё не сохранены.');
      const envelope=await api('/api/hvpn/state',{state:snapshot,revision:daemonRevision});
      acceptEnvelope(envelope,version===mutationVersion);
      lastSaveSucceeded=true;
      return true;
    } catch(error) {
      lastSaveSucceeded=false;
      if(error.status===409){
        try{acceptEnvelope(await api('/api/hvpn/state'));}catch{}
        toast('Настройки изменены в другом окне. Загружена актуальная версия; повтори своё изменение.',true);
      } else toast(daemonOnline?error.message:'Демон недоступен. Изменения не сохранены.',true);
      return false;
    } finally {pendingSaves--;render();}
  });
  return saveQueue;
}
async function command(action,profileId,extra={}, {waitForCompletion=false}={}) {
  if(action!=='stop-routing')await saveQueue;
  if(!daemonReady||!daemonOnline||(action!=='stop-routing'&&!lastSaveSucceeded)){toast('Сначала восстанови связь с демоном и сохрани настройки.',true);return false;}
  const key=`${action.startsWith('ping')?'ping':action.startsWith('refresh')?'refresh':action}:${profileId}:${extra.configId||''}`;
  busy.add(key);render();
  try {
    const envelope=await api('/api/hvpn/action',{action,profileId,...extra});
    acceptEnvelope(envelope,pendingSaves===0,envelope.operation?.id||'');
    if(waitForCompletion)await waitForOperation(envelope.operation?.id,daemonInstanceId);
    return true;
  } catch(error){if(!error.reported)toast(daemonOnline?error.message:'Нет связи с демоном. Команда не подтверждена.',true);return false;}
  finally{busy.delete(key);render();}
}
async function waitForOperation(id,instanceId) {
  if(!id)throw new Error('Демон не подтвердил отключение. Повторное подключение отменено.');
  const deadline=Date.now()+60000;
  while(Date.now()<deadline){
    if(daemonInstanceId!==instanceId||!daemonOnline)throw new Error('Связь с демоном прервалась. Проверь результат команды.');
    const operation=(readiness.operations||[]).find(o=>o.id===id);
    if(operation?.status==='done')return;
    if(['error','failed'].includes(operation?.status))throw Object.assign(new Error(operation.error||'Отключение не выполнено. Повторное подключение отменено.'),{reported:true});
    await new Promise(resolve=>setTimeout(resolve,250));
    await pollDaemon();
  }
  throw new Error('Нет подтверждения за 60 секунд. Проверь результат в журнале.');
}
async function pollDaemon() {
  if(polling||pendingSaves)return;
  polling=true;
  try {
    const known=daemonReady&&lastSaveSucceeded&&daemonInstanceId&&!readiness.local
      ? '?revision='+daemonRevision+'&instance='+encodeURIComponent(daemonInstanceId) : '';
    const envelope=await api('/api/hvpn/state'+known);
    acceptEnvelope(envelope,pendingSaves===0);
    daemonReady=true;daemonStateError='';lastPollError='';
    const signature=JSON.stringify([daemonOnline,daemonRevision,daemonInstanceId,envelope.runtime,envelope.operations,readiness]);
    if(signature!==lastRuntimeSignature){lastRuntimeSignature=signature;render();}
  } catch(error) {
    daemonReady=false;
    lastPollAt=Date.now();
    if(error.status===503){
      daemonOnline=true;
      daemonStateError=error.message;
    }else if(error.status){
      daemonOnline=true;
      daemonStateError=`Не удалось загрузить состояние. ${error.message}`;
      if(lastPollError!==daemonStateError){toast(daemonStateError,true);lastPollError=daemonStateError;}
    }else{daemonOnline=false;daemonStateError='';}
    const signature=daemonOnline?`state-error:${daemonStateError}`:'offline';
    if(lastRuntimeSignature!==signature){lastRuntimeSignature=signature;render();}
  }
  finally{polling=false;lastPollAt=Date.now();}
}

async function loadHistory(append=false){
  const before=append?historyState.nextBefore:null;
  if(append&&(!before||historyState.loading))return;
  const requestId=++historyState.requestId;
  historyState.loading=true;historyState.error='';
  if(!append){historyState.items=[];historyState.nextBefore=null;historyState.loadedAt=0;}
  render();
  try{
    const result=await api(historyQuery(historyState.kind,historyState.profileId,before));
    if(requestId!==historyState.requestId)return;
    historyState.items=mergeHistoryPage(historyState.items,result,append);
    historyState.nextBefore=Number.isSafeInteger(result.nextBefore)&&result.nextBefore>0?result.nextBefore:null;
    historyState.writeFailed=result.writeFailed===true;historyState.loadedAt=Date.now();
  }catch(error){
    if(requestId!==historyState.requestId)return;
    historyState.error=error.status===404?'Для просмотра истории установи новый пакет Hvpn.':daemonOnline?'Не удалось прочитать историю. Повтори обновление.':'Нет связи с демоном. История загрузится после восстановления связи.';
  }finally{if(requestId===historyState.requestId){historyState.loading=false;render();}}
}
function sourceConfigured(c){return sourceSecrets.has(c.id)||configFacts.get(c.id)?.sourceConfigured===true;}
function operationBusy(kind,pid,cid='') {
  return (readiness.operations||[]).some(o=>['queued','running','pending'].includes(o.status)&&o.profileId===pid&&o.action?.startsWith(kind)&&(!cid||!o.configId||o.configId===cid));
}
function toast(message, error = false) {
  const element = document.createElement('div');
  element.className = `toast${error ? ' error' : ''}`;
  element.innerHTML = `${icon(error ? 'info' : 'checkCircle')}<span>${esc(message)}</span>`;
  document.getElementById('toasts').append(element);
  setTimeout(() => element.remove(), 4800);
}
function addEvent(title, detail = '') {
  events.unshift({title,detail,at:Date.now()});
  events.splice(30);
}
let updateInfo = {}, updateTask = '', downloadNote = '';
function updatesPage() {
  const {version,build,available,size,note,checked,failed}=updateInfo;
  const checking=updateTask==='check', downloading=updateTask==='install';
  const date=checked?new Date(checked).toLocaleString('ru-RU',{dateStyle:'medium',timeStyle:'short'}):'';
  return `<div class="heading"><div><h1>Обновления</h1><p>Hubble VPN для macOS · Apple Silicon</p></div></div>
    <section class="settings-panel" id="update-panel">
      <div class="transfer-panel"><div><h2>${available?'Доступна версия '+esc(available):'Текущая версия'}</h2>
      <p>${version?'Установлена '+esc(version)+' · сборка '+esc(build):'Получаем версию…'}</p></div>
      <div class="transfer-tools">
      <button class="button ${available?'':'primary'}" data-action="check-update" ${updateTask?'disabled':''}>${icon('refresh')}${checking?'Проверяем…':'Проверить'}</button>
      ${available?`<button class="button primary" data-action="install-update" ${updateTask?'disabled':''}>${downloading?'Скачиваем…':'Обновить · '+Math.ceil(size/1048576)+' МБ'}</button>`:''}</div></div>
      <div role="status" class="${failed?'form-error':''}" aria-live="polite">${downloading?esc(downloadNote||'Скачиваем и проверяем установщик…'):checking?'Ищем новую версию на GitHub…':esc(note||'')}</div>
      ${date?`<p class="form-note">${icon('clock')}Последняя проверка · ${esc(date)}</p>`:''}
      <p class="form-note">${icon('info')}Когда приложение открыто, оно проверяет GitHub каждые 12 часов. Скачивание начнётся по твоему запросу.</p>
      <p class="form-note">${icon('lock')}Перед запуском установщика проверим подпись релиза и сам файл. При установке VPN временно отключится.</p>
    </section>`;
}
async function requestUpdate(action) {
  const handler=window.webkit?.messageHandlers?.hvpnUpdate;
  if(!handler||updateTask)return;
  if(action!=='auto') {updateTask=action;render();}
  const prior=updateInfo.available;
  const progress=action==='install'?setInterval(async()=>{
    const label=document.querySelector('#update-panel [role="status"]');
    if(!label)return;
    try {
      const {note}=await handler.postMessage('status');
      if(updateTask==='install' && note && note!==downloadNote) {
        downloadNote=note;
        label.textContent=note;
      }
    } catch { /* The install request reports the final result. */ }
  },500):null;
  try { updateInfo=await handler.postMessage(action); }
  catch { updateInfo={...updateInfo,failed:true,note:'Не удалось проверить версию. Повтори попытку.'}; }
  finally {
    if(progress!==null){clearInterval(progress);downloadNote='';}
    if(action!=='auto')updateTask='';
    if(currentRoute.page==='settings' && currentRoute.tab==='updates'||currentRoute.page==='main' && prior!==updateInfo.available)render();
  }
}
function readRoute() {
  const parts = location.hash.replace(/^#\/?/, '').split('/');
  if (parts[0] === 'profile' && /^[a-zA-Z0-9_-]+$/.test(parts[1] || '')) {
    return {page:'profile',id:parts[1],tab:['configs','routing','access','archive','settings'].includes(parts[2]) ? parts[2] : 'configs'};
  }
  if(parts[0]==='sources')return {page:'sources',id:parts[1]||''};
  if(parts[0]==='routing')return {page:'routing',id:/^(new|route-[a-zA-Z0-9_-]+)$/.test(parts[1]||'')?parts[1]:''};
  if(parts[0]==='settings')return {page:'settings',tab:['appearance','network','known','transfer','updates'].includes(parts[1])?parts[1]:settingsSection};
  if(parts[0]==='priority')return {page:'profiles'};
  return {page:['profiles','geodata','settings','history'].includes(parts[0]) ? parts[0] : 'main'};
}
function navigate(hash) {
  if (location.hash === `#${hash}`) render();
  else {
    location.hash = hash;
    currentRoute = readRoute();
  }
}
function pageTitle() {
  return currentRoute.page === 'profile' ? findProfile(currentRoute.id)?.name || 'Профиль' : {main:'Главная',profiles:'Профили',sources:'Источники',routing:'Маршрутизация',geodata:'GeoSite / GeoIP',settings:'Настройки',history:'История'}[currentRoute.page];
}

function desktopNotice(){
  if(!daemonReady&&!lastPollAt&&polling)
    return '<div class="loading-state" role="status"><i class="spin"></i><h2>Загружаем данные</h2><p>Получаем состояние подключений и правил.</p></div>';
  const issue=daemonStateError||(!daemonOnline?'Нет связи с приложением. Повторяем подключение…':readiness.problem);
  const peer=readiness.otherVPN;
  const other=peer?`Обнаружен другой VPN — ${peer}.${enforcementActive?' Основной трафик идёт через Hvpn.':issue?'':' Можно включить маршрутизацию Hvpn.'}`:
    readiness.conflict?'Установленная служба не поддерживает переключение с другого VPN. Обнови службу из Hvpn.pkg.':'';
  const text=[issue,readiness.local?'Локальный режим. Профили можно редактировать. Ждём запуска службы Hvpn. Если она ещё не установлена, запусти Hvpn.pkg.':other].filter(Boolean).join(' ');
  if(!text)return '';
  return `<div class="desktop-notice" role="status">${icon('info')}<span>${esc(text)}</span>${daemonReady?'':'<button class="text-link" data-action="retry-daemon">Повторить</button>'}</div>`;
}
function labelControls(root) {
  root.querySelectorAll('button[aria-label]:not([title])').forEach(b=>b.title=b.getAttribute('aria-label'));
}
const compactWindow = matchMedia('(max-width:1039px)');
const hiddenLists = new Set();
let compactList = false;
let lastMetrics = '';
function syncSurfaces(){
  const rail = document.querySelector('.sidebar'), list = document.querySelector('.directory-sidebar');
  if(!rail)return;
  const style = getComputedStyle(rail);
  const metrics = {rail:rail.offsetWidth, gap:parseFloat(getComputedStyle(rail.parentElement).columnGap),
    list: list && list.offsetWidth && document.querySelector('.directory-detail')?.offsetWidth ? list.offsetWidth : 0,
    secondGap: parseFloat(style.getPropertyValue('--second-gap')), radius:parseFloat(style.borderRadius)};
  const signature=JSON.stringify(metrics);
  if(lastMetrics===signature)return;
  lastMetrics=signature;
  window.webkit?.messageHandlers?.hvpnLayout?.postMessage(metrics).catch(()=>{lastMetrics='';});
}
window.addEventListener('resize', syncSurfaces);
compactWindow.addEventListener('change',()=>{compactList=false;render();});
function renderPage(page) {
  switch(page) {
    case 'routing': return routingProfilesPage();
    case 'profiles': return profilesPage();
    case 'sources': return sourcesPage();
    case 'settings': {
      settingsSection=currentRoute.tab;
      const sections=[['appearance','sliders','Оформление','Прозрачность и фон'],['network','wifi','Сеть','Проверки и обновления'],['known','wifi','Знакомые сети','Условия подключения профилей'],['transfer','layers','Импорт и экспорт','Файл с паролем или без него'],['updates','refresh','Обновления','Версия приложения']];
      return directoryPage({settings:true,title:'Настройки',
        rows:sections.map(([id,symbol,name,description])=>`<a class="directory-item" href="#settings/${id}"${settingsSection===id?' aria-current="page"':''}>${icon(symbol)}<span><strong>${name}</strong><small>${description}</small></span>${icon('chevron')}</a>`).join(''),
        detail:settingsSection==='known'?knownNetworksPage():settingsSection==='updates'?updatesPage():renderGlobalSettings({...state,settings:globalSettingsDraft||state.settings},{esc,icon,background,section:settingsSection,ipModeStatus,
          ipModeSupported:readiness.ipModeControl===true,probeConcurrencySupported:readiness.probeConcurrency===true,geoSupported:readiness.geoUpdates===true,online:daemonOnline})});
    }
    case 'geodata': return renderGeoPage(state,{esc,icon,geodata:geodataStatus,online:daemonOnline&&daemonReady,geoSupported:readiness.geoUpdates===true,
      geoBusy:(readiness.operations||[]).some(o=>o.action==='refresh-geodata'&&['queued','running'].includes(o.status))||busy.has('refresh::'),
      destination:catalogDestination(),routes:routingCatalog?.profiles||[],groups:ruleGroups,selectedGeoId,catalogSearch},editingGeoId,geoFormDraft);
    case 'history': return showCommands ? renderJournal(events,state,selectedCommand,{esc,icon,connectionState}) : renderHistory(state,historyState,{esc,icon});
    default: return mainPage();
  }
}

function catalogDestination() {
  if(catalogTarget?.custom){
    const profile=findProfile(catalogTarget.id);
    if(!profile)return null;
    return {draft:routeDraft(profile),name:profile.name,href:`profile/${profile.id}/routing`,custom:true,general:profile.type==='direct'};
  }
  const id=catalogTarget?.id||findRouting(lastRouting)?.id||routingCatalog?.profiles[0]?.id;
  const profile=findRouting(id);
  if(!profile&&!(id==='new'&&routingEdits.has(id)))return null;
  if(!routingEdits.has(id))routingEdits.set(id,{...newRouteDraft(profile.routing),id,name:profile.name});
  const draft=routingEdits.get(id);
  return {id,draft,name:draft.name||'Новый маршрут',href:'routing/'+id};
}

function render() {
  publishMenu();
  rememberEditor();
  const scrollPositions = new Map([...document.querySelectorAll('[data-server-scroll], [data-work-scroll]')].map(el=>[el.dataset.serverScroll||el.dataset.workScroll,[el.scrollTop,el.scrollLeft]]));
  const routeDetails = new Map([...document.querySelectorAll('[data-work-details]')].map(el=>[el.dataset.workDetails,el.open]));
  const serverDetails = new Map([...document.querySelectorAll('[data-server-details]')].map(el=>[el.dataset.serverDetails,el.open]));
  const navPage = currentRoute.page === 'profile' ? 'profiles' : currentRoute.page;
  const content = renderPage(navPage);
  const split = ['profiles','sources','routing','settings'].includes(navPage);
  const notice = desktopNotice();
  const directory = split && (navPage!=='routing'||!!routingCatalog);
  const body = directory ? content : `<div class="window-heading"><strong class="wordmark">Hubble <span>VPN</span></strong>${navPage==='main'?'Обзор':navPage==='geodata'?'Каталог':navPage==='history'?'Журнал':pageTitle()}</div>${notice}${content}`;
  const sidebarLabel = sidebarCollapsed ? 'Развернуть панель' : 'Свернуть панель';
  renderDOM(app, `<div class="shell${sidebarCollapsed?' is-collapsed':''}">
    <aside class="sidebar" aria-label="Главное меню">
      <a class="brand" href="#main" aria-label="Hubble VPN — главная"><img src="brand.png" alt=""></a>
      <button class="sidebar-toggle" aria-description="Показывать подписи разделов при наведении" data-action="toggle-sidebar" aria-expanded="${!sidebarCollapsed}" title="${sidebarLabel}" aria-label="${sidebarLabel}"><span>HVPN</span>${icon('panel')}</button>
      <nav class="nav">${[['main','grid','Главная'],['profiles','layers','Профили'],['sources','link','Источники'],['routing','routing','Маршрутизация'],['geodata','globe','GeoSite / GeoIP'],['history','history','Журнал'],['settings','settings','Настройки']].map(([id,i,label]) => `<a href="#${id}" class="${navPage === id ? 'active' : ''}"${navPage === id ? ' aria-current="page"' : ''} title="${label}" aria-label="${label}">${icon(i)}<span class="nav-label-text">${label}</span>${id === 'profiles' ? `<span class="nav-count">${state.profiles.length}</span>` : ''}</a>`).join('')}</nav>
    </aside>
    <div class="workspace${directory?' divided':''}">
    <main class="content${split?' split-content':''}" id="page-content" tabindex="-1">${body}</main></div></div>`, split ? navPage : `${currentRoute.page}:${currentRoute.id||''}:${currentRoute.tab||''}`);
  app.querySelectorAll('[data-action]').forEach(button=>{if((!daemonOnline||!daemonReady)&&/^(connect|reconnect|disconnect|auth|stop-routing|ping-|refresh-|load-servers|check-access)/.test(button.dataset.action))button.disabled=true;});
  if(readiness.local||!daemonReady)app.querySelectorAll('[data-action]').forEach(button=>{
    if(/^(connect|reconnect|auth|start-routing|ping-|check-access|refresh-geodata)/.test(button.dataset.action))button.disabled=true;
  });
  labelControls(app);
  syncSurfaces();
  mountEditor();
  const selected = app.querySelector('.directory-list [aria-current]');
  if (selected && selected !== lastSelectedRow) selected.scrollIntoView({block:'nearest'});
  lastSelectedRow = selected;
  syncVlessBatchForm();
  document.title = `${pageTitle()} · Hvpn`;
  document.querySelectorAll('[data-server-scroll], [data-work-scroll]').forEach(el=>{const position=scrollPositions.get(el.dataset.serverScroll||el.dataset.workScroll);if(position){el.scrollTop=position[0];el.scrollLeft=position[1];}});
  document.querySelectorAll('[data-work-details]').forEach(el=>{if(routeDetails.has(el.dataset.workDetails))el.open=routeDetails.get(el.dataset.workDetails);});
  document.querySelectorAll('[data-server-details]').forEach(el=>{if(serverDetails.has(el.dataset.serverDetails))el.open=serverDetails.get(el.dataset.serverDetails);});
}

function heading(title, description, actions = '', eyebrow = '') {
  return `<div class="heading"><div>${eyebrow ? `<div class="eyebrow">${eyebrow}</div>` : ''}<h1>${title}</h1><p>${description}</p></div>${actions ? `<div class="actions">${actions}</div>` : ''}</div>`;
}
function connectionPending(profile) {
  return authSubmitting.has(profile.id)||connectionRequests.has(profile.id)||reconnecting.has(profile.id)||
    ['connect','auth','reconnect','reconnect-profile'].some(kind=>isBusy(kind,profile.id));
}
function showCardAuth(profile) {
  const r=getRuntime(profile);
  return profile.type==='openvpn'&&r.needsLogin!==false&&!connectionPending(profile)&&
    (r.status==='auth_required'||r.recovery?.state==='auth_required'||!['on','connecting'].includes(r.status));
}
function selectionLabel(r) {
  const s=r.selection;
  if(!s||!s.total)return '';
  const stage={saved:'Последний сервер',primary:'Проверка серверов',archive:'Проверка резерва',access:'Проверка доступа',rejected:'Поиск сервера'}[s.stage];
  return stage || '';
}
function connectionState(profile) {
  const r=getRuntime(profile);
  if(!daemonOnline||!daemonReady)return '<span class="connection-state"><span class="status-dot"></span>Состояние неизвестно</span>';
  if(profile.type==='direct')return `<span class="connection-state ${enforcementActive?'live':''}"><span class="status-dot"></span>${enforcementActive?'Правила активны':waitingForNetwork?'Ожидаем сеть':'Маршрутизация не запущена'}</span>`;
  if(r.networkPaused && r.status==='off')return `<span class="connection-state"><span class="status-dot"></span>Пауза по условиям сети</span>`;
  if(selectionLabel(r))return `<span class="connection-state connecting">${icon('refresh','spin')}${esc(selectionLabel(r))}</span>`;
  if(connectionPending(profile))return `<span class="connection-state connecting">${icon('refresh','spin')}${reconnecting.has(profile.id)?'Переподключение…':'Подключение…'}</span>`;
  const recovering=recoveryStatus(r);
  if(recovering)return `<span class="connection-state connecting">${icon(r.recovery.state==='auth_required'?'lock':'refresh',r.recovery.state==='connecting'?'spin':'')}${esc(recovering)}</span>`;
  if(r.status==='connecting')return `<span class="connection-state connecting">${icon('refresh','spin')}${profile.type==='openvpn'&&r.tunnelConnected?'Туннель подключён · настройка маршрутов':'Подключение…'}</span>`;
  if(r.status==='auth_required')return `<span class="connection-state connecting">${icon('lock')}Нужен код или пароль</span>`;
  if(r.status==='on'){
    if(profile.type==='openvpn'){const ready=openvpnReadiness(r);return `<span class="connection-state ${ready.routes?'live':'connecting'}"><span class="status-dot"></span>${ready.routes?'Готов':ready.tunnel?'Туннель подключён · маршруты не готовы':'Готовность не подтверждена'}</span>`;}
    return '<span class="connection-state live"><span class="status-dot"></span>Подключён</span>';
  }
  if(r.status==='unknown')return '<span class="connection-state connecting"><span class="status-dot"></span>Состояние устарело</span>';
  if(r.status==='error')return `<span class="connection-state error">${icon('info')}Ошибка подключения</span>`;
  return '<span class="connection-state"><span class="status-dot"></span>Отключён</span>';
}
function startRoutingButton(extraClass='') {
  const starting=isBusy('start-routing','general');
  const disabled=!daemonOnline||!daemonReady||readiness.local||starting||isBusy('stop-routing','general');
  const hint=readiness.local?'Для запуска нужна системная служба Hvpn.':'Включить маршрутизацию и профили с автоподключением';
  return `<button type="button" class="button${extraClass}" data-action="start-routing" data-profile="general" aria-label="Запустить маршрутизацию" title="${hint}"${disabled?' disabled':''}>${starting?icon('refresh','spin'):icon('power')}${starting?'Включение…':waitingForNetwork?'Повторить сейчас':'Запустить'}</button>`;
}
function connectButton(profile,small=false,inline=false,compact=false) {
  const status=getRuntime(profile).status;
  if(profile.type==='direct'){
    if(!enforcementActive)return startRoutingButton(small?' small':'');
    if(compact)return `<a class="icon-button" href="#profile/${esc(profile.id)}/routing" title="Правила «Общего»" aria-label="Правила «Общего»">${icon('link')}</a>`;
    return `<button class="button${small?' small':''}" disabled>${icon('check')}${daemonOnline&&daemonReady?'Правила активны':'Состояние неизвестно'}</button>`;
  }
  if(connectionPending(profile)||status==='connecting'){
    const submitting=authSubmitting.has(profile.id)||connectionRequests.has(profile.id)||reconnecting.has(profile.id);
    if(compact)return `<span class="connection-progress" role="status" aria-label="Подключение">${icon('refresh','spin')}</span><button class="icon-button" type="button" data-action="disconnect" data-profile="${esc(profile.id)}" aria-label="Отменить подключение"${submitting||!daemonOnline?' disabled':''}>${icon('pause')}</button>`;
    return `<span class="connection-progress" role="status">${icon('refresh','spin')}${esc(selectionLabel(getRuntime(profile))||(reconnecting.has(profile.id)?'Переподключение…':'Подключение…'))}</span><button class="button ghost${small?' small':''}" type="button" data-action="disconnect" data-profile="${esc(profile.id)}"${submitting||!daemonOnline?' disabled':''}>Отменить</button>`;
  }
  const auth=status==='auth_required'||getRuntime(profile).recovery?.state==='auth_required',active=['on','connecting'].includes(status)||getRuntime(profile).requested===true;
  const card=inline&&profile.type==='openvpn'&&getRuntime(profile).needsLogin!==false&&(auth||!active);
  const label=card?(status==='auth_required'?'Подтвердить вход':'Подключиться'):auth?'Ввести код / пароль':active?'Отключиться':'Подключиться';
  if(compact)return `
    ${auth?'':`<button class="icon-button" data-action="reconnect" data-profile="${esc(profile.id)}" aria-label="Переподключиться"${!active||!daemonOnline?' disabled':''}>${icon('restart')}</button>`}
    <button class="icon-button" data-action="${auth?'auth':active?'disconnect':'connect'}" data-profile="${esc(profile.id)}" aria-label="${label}"${!daemonOnline?' disabled':''}>${icon(auth?'lock':active?'pause':'play')}</button>
    ${auth?`<button class="icon-button" data-action="disconnect" data-profile="${esc(profile.id)}" aria-label="Отменить вход">${icon('pause')}</button>`:''}`;
  const reconnectCard=inline&&showCardAuth(profile);
  const reconnect=active&&!auth?`<button class="button ghost${small?' small':''}" type="${reconnectCard?'submit':'button'}"${reconnectCard?` form="card-auth-${esc(profile.id)}"`:''} data-action="${reconnectCard?'reconnect-card':'reconnect'}" data-profile="${esc(profile.id)}"${!daemonOnline?' disabled':''}>${icon('refresh')}Переподключиться</button>`:'';
  return `<button class="button${small?' small':''}${active?' ghost':''}" ${card?`type="submit" form="card-auth-${esc(profile.id)}"`:''} data-action="${card?(auth?'auth-card':'connect-card'):auth?'auth':active?'disconnect':'connect'}" data-profile="${esc(profile.id)}"${!daemonOnline?' disabled':''}>${icon(auth?'lock':'power')}${label}</button>${reconnect}${auth?`<button class="button ghost" type="button" data-action="disconnect" data-profile="${esc(profile.id)}">Отменить</button>`:''}`;
}
function sessionDuration(profile) {
  const r=getRuntime(profile);
  if(!r.connectedAt||profile.type==='direct')return '—';
  const seconds=Math.max(0,Math.floor(((r.disconnectedAt||Date.now())-r.connectedAt)/1000));
  return [Math.floor(seconds/3600),Math.floor(seconds/60)%60,seconds%60].map(n=>String(n).padStart(2,'0')).join(':');
}
function trafficLabel(value) {
  if(!Number.isFinite(value)||value<0)return '—';
  const units=['Б','КБ','МБ','ГБ','ТБ'];let i=0;
  while(value>=1024&&i<units.length-1){value/=1024;i++;}
  return `${new Intl.NumberFormat('ru-RU',{maximumFractionDigits:i?1:0}).format(value)} ${units[i]}`;
}
function selectionReasonLabel(reason) {
  return {connect:'Измеряем задержку выбранного сервера.',within_threshold:'Задержка в пределах порога.',available_above_threshold:'Задержка выше порога. Сохраняем соединение до проверки замены.',archive_within_threshold:'Резерв из архива в пределах порога.',archive_available_above_threshold:'Задержка резерва выше порога. Сохраняем соединение до проверки замены.',next_profile:'Доступных серверов нет: запросы передаются следующему профилю.',manual:'Сервер выбран вручную.'}[reason]||'Выбор сервера обновлён демоном.';
}
function connectedServer(profile) {
  if(profile.type==='direct')return '';
  const r=getRuntime(profile),known=daemonOnline&&daemonReady&&r.statusFresh!==false;
  let label=profile.type==='openvpn'?'Конфигурация':'Сервер',name='Не подключён',active=false,archived=false;
  if(!known||r.status==='unknown')name='Нет свежих данных';
  else if(r.status==='connecting')name='Подключение…';
  else if(r.status==='on'){
    if(isOwn(profile)){
      name=profile.type==='bypass'?'Прямой выход':profile.custom.host;
      label=profile.type==='bypass'?'Маршрут':'Сервер';active=true;
    }else if(profile.type==='subscription'){
      const current=profile.configs.flatMap(c=>c.servers||[]).find(s=>s.id===r.selectedServerId);
      const archive=current?null:(profile.archive||[]).find(s=>s.id===r.selectedServerId);
      name=current?.name||archive?.name||'Название недоступно';active=!!(current||archive);archived=!!archive;
    }else if(r.tunnelConnected===true){
      const config=profile.configs.find(c=>c.id===(r.selectedConfigId||r.workRoutes?.configId));
      name=config?.name||'Название недоступно';active=!!config;
    }
  }
  return `<div class="profile-server${active?' active':''}">${icon(profile.type==='openvpn'?'file':'globe')}<div><span>${label}</span><strong>${esc(name)}</strong>${archived?'<small>Архив</small>':''}</div></div>`;
}
function meanInterval(ms) {
  const seconds = Math.max(1, Math.round(ms / 1000));
  if(seconds < 60)return `${seconds} с`;
  if(seconds < 3600)return `${Math.floor(seconds/60)} мин${seconds%60 ? ` ${seconds%60} с` : ''}`;
  return `${Math.floor(seconds/3600)} ч ${Math.floor(seconds/60)%60} мин`;
}
function exitMetrics(profile) {
  const r=getRuntime(profile);
  const active=daemonOnline&&daemonReady&&enforcementActive&&(profile.type==='direct'||r.status==='on');
  const stats=active?r.egress:null;
  const tracking=!state.settings.disableIPCheck;
  if(!tracking&&profile.type!=='subscription')return {address:'',history:''};
  const interval=(count,mean)=>Number.isFinite(count)
    ? `${count}${mean>0?` · раз в ${meanInterval(mean)}`:''}`:'—';
  const frequency = !Number.isFinite(stats?.changes) ? '—' : stats.observedMs >= 1000
    ? `${stats.changes} за ${meanInterval(stats.observedMs)}` : stats.changes;
  const ip=stats?.ip||(!active?'—':stats?.unavailable?'Нет ответа':'Проверяем…');
  const title=stats?.checkedAt?`Проверено в ${timeLabel(stats.checkedAt)} через ipify`:'Проверка через ipify';
  return {
    address:tracking?`<span title="${esc(title)}">Внешний IP<strong>${esc(ip)}</strong></span>`:'',
    history:`<div class="exit-history">
      ${tracking?`<div title="С первой по последнюю успешную проверку.${stats?.meanChangeMs>0?` Средний интервал до смены IP — ${meanInterval(stats.meanChangeMs)}.`:' Текущий адрес проверяется раз в минуту.'}">Смены IP <span>${frequency}</span></div>`:''}
      ${profile.type==='subscription'?`<div title="Средний интервал между успешными сменами сервера за подключение">Смены сервера <span>${interval(stats?.switches,stats?.meanSwitchMs)}</span></div>`:''}
    </div>`
  };
}
function profileMetrics(profile) {
  const r=getRuntime(profile),known=daemonOnline&&daemonReady,stale=!!r.trafficError;
  const metric=(symbol,title,value,extra='')=>`<div class="profile-metric" title="${title}">
    ${icon(symbol)}<span class="screen-reader-only">${title}</span><strong${extra}>${known?value:'—'}</strong></div>`;
  const session=profile.type==='direct'?'Без отдельного туннеля':r.connectedAt?(r.status==='on'?'Текущий сеанс':'Последний сеанс'):'Сеанс не начат';
  const traffic=!known?'Нет свежих данных от демона.':stale?'Последние полученные значения · счётчики временно не обновляются.':Number.isFinite(r.receivedBytes)&&Number.isFinite(r.sentBytes)?`Трафик за сеанс: ${trafficLabel(r.receivedBytes+r.sentBytes)}`:'Учёт трафика начнётся после запуска маршрута.';
  return {
    compact:`<div class="profile-metrics" aria-label="Статистика профиля ${esc(profile.name)}">
      ${metric('clock','Время подключения',sessionDuration(profile),` data-uptime="${esc(profile.id)}"`)}
      ${metric('receive','Получено',trafficLabel(r.receivedBytes))}
      ${metric('send','Отправлено',trafficLabel(r.sentBytes))}
      ${stale?'<span class="metrics-stale" role="status">Данные трафика устарели</span>':''}
    </div>`,
    details:`<p class="metrics-note">${session} · ${traffic}</p>
      ${profile.type==='openvpn'?renderOpenVPNReadiness(r,known,{esc,icon}):''}
      ${r.selectionReason&&r.selectionReason!=='connect'?`<p class="metrics-note">${esc(selectionReasonLabel(r.selectionReason))}</p>`:''}`
  };
}
function updateSessionClocks() {
  document.querySelectorAll('[data-uptime]').forEach(el=>{const p=findProfile(el.dataset.uptime);if(p)el.textContent=daemonOnline?sessionDuration(p):'—';});
}
// Library entries are independent. Only explicitly linked connections receive snapshots.
const ruleGroups = [['proxy','shield','Через профиль'],['ignore','arrow','Игнор'],['block','block','Блокировать']];
const routingStore = window.webkit?.messageHandlers?.hvpnRoutingProfiles;
const routingEdits = new Map();
const routingSources = new Map();
const savingConnections = new Set();
const linkedProfiles = id => state.profiles.filter(p=>p.routingProfileId===id);
const findRouting = id => routingCatalog?.profiles.find(item=>item.id===id);
let assignmentReturn=null;
let routingCatalog = null, routingLoadError = false, savingRouting = false;

async function readRoutingProfiles() {
  routingLoadError = false;
  try { routingCatalog = JSON.parse(await routingStore.postMessage('read')); }
  catch { routingLoadError = true; }
  if(['routing','profiles','profile','geodata'].includes(currentRoute.page))render();
}
function directoryPage({routing=false, sources=false, settings=false, title, count, query, actions='', filterButton='', filters='', rows, detail, foot=''}) {
  const section=settings?'settings':sources?'sources':routing?'routing':'profiles';
  const index=location.hash.split('/').length===1;
  const listOnly=compactWindow.matches && (compactList || index);
  const collapsed=compactWindow.matches ? !listOnly : hiddenLists.has(section);
  const titleToggle = collapsed?'Показать список':'Скрыть список';
  const toggle = `<button type="button" class="icon-button list-toggle" aria-label="${titleToggle}" aria-expanded="${!collapsed}" data-action="toggle-list" data-section="${section}">${icon('panel')}</button>`;
  const searchID=sources?'sources-search':routing?'routing-search':'profile-search';
  const searchHint=sources?'Найти источник':routing?'Найти маршрут':'Найти профиль';
  const key=`${currentRoute.id||''}-${currentRoute.tab||''}`;
  return `<div class="directory${listOnly?' list-only':collapsed?' no-list':''}${index?' at-index':''}">
    <section class="directory-sidebar" aria-label="${title}">
      <div class="list-tools">${collapsed?'':toggle}</div>
      <div class="directory-title"><h1>${title}${routing||settings?'':` <small>${count}</small>`}</h1>${actions}</div>
      ${settings?'':`<div class="directory-query"><label class="search">${icon('search')}<input class="input" id="${searchID}" type="search" placeholder="${searchHint}" aria-label="${searchHint}" value="${esc(query)}"></label>${filterButton}</div>`}
      ${filters}
      <div class="directory-list ${section}-list" id="${section}-list">${rows}</div>
      ${foot}
    </section>
    <section class="directory-detail" data-render-key="detail-${esc(key)}" aria-label="${settings?'Настройки':sources?'Детали источника':routing?'Правила маршрутизации':'Детали профиля'}">
      ${collapsed?toggle:''}<div class="detail-scroll">${desktopNotice()}${detail}</div>
    </section></div>`;
}
function routeIcon(route) {
  const linked = linkedProfiles(route.id)[0];
  return linked ? profileIcon(linked) : icon(route.routing.block.length?'block':'globe');
}
function routingRows() {
  const list=routingCatalog.profiles.filter(r=>r.name.toLowerCase().includes(routingSearch.trim().toLowerCase()));
  return list.map(r=>`<a class="directory-item routing-step" title="${esc(r.name)}" href="#routing/${esc(r.id)}" data-render-key="${esc(r.id)}"
    ${r.id===currentRoute.id?'aria-current="true"':''}>${routeIcon(r)}
    <span><strong>${esc(r.name)}</strong><small>${rulesLabel(countRules(r))}</small></span>${icon('chevron')}</a>`).join('')||
    `<p class="directory-empty">${routingSearch?'Нет совпадений':'Добавь профиль кнопкой «+»'}</p>`;
}
function routingProfilesPage() {
  if(!routingCatalog)return heading('Маршрутизация','')+(routingLoadError
    ? `<div class="note">Не удалось загрузить профили маршрутизации.<button class="button" data-action="retry-routing">Повторить</button></div>`
    : '<p class="muted">Загружаем профили…</p>');
  const {profiles}=routingCatalog;
  currentRoute.id ||= findRouting(lastRouting)?.id || profiles[0]?.id || '';
  const id=currentRoute.id, profile=findRouting(id);
  if(profile)lastRouting=id;
  let detail=`<div class="routing-empty">${icon('routing')}<strong>Профилей маршрутизации пока нет</strong>
    <p>Собери в одном профиле домены, IP-подсети и наборы GeoSite / GeoIP.</p>
    <a class="button primary" href="#routing/new">${icon('plus')}Создать профиль</a></div>`;
  if(profile||id==='new'){
    if(!routingEdits.has(id))routingEdits.set(id,{...newRouteDraft(profile?.routing||{}),
      id:profile?.id||createId('route'), name:profile?.name||''});
    const draft=routingEdits.get(id);
    detail=routingRules(null,draft);
  } else if(id) detail='<p>Профиль не найден.</p>';
  return directoryPage({routing:true,title:'Маршрутизация',count:profiles.length,query:routingSearch,
    actions:`<a class="icon-button" aria-label="Создать профиль маршрутизации" title="Создать профиль" href="#routing/new">${icon('plus')}</a>`,
    rows:routingRows(),detail,foot:`<button type="button" class="order-foot" data-action="rule-help">${icon('book')}Как работают правила</button>`});
}
function removeRoutingProfile(){
  const item=findRouting(currentRoute.id);
  if(!item||savingRouting)return;
  const revision=routingCatalog.revision;
  const blocked=()=>{
    if(!daemonReady||!daemonOnline||pendingSaves||!lastSaveSucceeded)return 'Дождись связи со службой и сохранения изменений.';
    const users=linkedProfiles(item.id);
    if(users.length)return 'Сначала выбери другой набор в маршрутизации профилей '+users.map(p=>'«'+p.name+'»').join(', ')+'.';
    if(revision!==routingCatalog.revision)return 'Список изменился. Открой набор заново.';
    return '';
  };
  const error=blocked();
  modal.innerHTML=modalHeader('Удалить «'+esc(item.name)+'»?',esc(error||'Все правила набора и несохранённые изменения будут удалены.'))+
    '<div class="modal-foot"><button type="button" class="button" data-action="close-modal">'+(error?'Понятно':'Отмена')+'</button>'+
    (error?'':'<button type="button" class="button danger" id="remove-set">Удалить</button>')+'</div>';
  openModal();
  modal.querySelector('#remove-set')?.addEventListener('click',async()=>{
    if(savingRouting)return;
    const message=blocked();
    if(message){closeModal();return toast(message,true);}
    savingRouting=true;
    try{
      routingCatalog=JSON.parse(await routingStore.postMessage(JSON.stringify({revision,deleteId:item.id})));
      routingEdits.delete(item.id);
      if(catalogTarget?.id===item.id)catalogTarget=null;
      if(assignmentReturn?.route===item.id)assignmentReturn=null;
      lastRouting='';routingSearch='';
      closeModal();
      navigate('routing');
      toast('Набор правил удалён.');
    }catch{closeModal();toast('Не удалось удалить набор. Обнови список и повтори попытку.',true);}
    finally{savingRouting=false;render();}
  });
}
async function saveRoutingProfile() {
  const key=currentRoute.id,draft=routingEdits.get(key);
  if(!draft||savingRouting)return;
  const name=draft.name.trim();
  if(!name){document.getElementById('routing-name').focus();return toast('Укажи название профиля.',true);}
  if(routingCatalog.profiles.some(item=>item.id!==draft.id&&item.name.toLowerCase()===name.toLowerCase()))
    return toast('Профиль маршрутизации с таким названием уже есть.',true);
  const routing=collectRules(draft);
  if(!routing)return;
  if(linkedProfiles(draft.id).length&&(!daemonReady||pendingSaves))
    return toast('Дождись загрузки и сохранения подключений.',true);
  const request=JSON.stringify({revision:routingCatalog.revision,profile:{id:draft.id,name,routing}});
  savingRouting=true;
  render();
  try {
    routingCatalog=JSON.parse(await routingStore.postMessage(request));
    if(linkedProfiles(draft.id).length){
      const next=normalizeState(state);
      for(const p of next.profiles)if(p.routingProfileId===draft.id)p.routing=routing;
      if(!await persist(next)){
        toast('Набор сохранён, но подключения не обновились. Повтори сохранение.',true);
        return;
      }
    }
    routingEdits.delete(key);
    if(assignmentReturn?.route===key)assignmentReturn.route=draft.id;
    if(currentRoute.page==='routing'&&currentRoute.id===key){
      routingSearch='';
      navigate('routing/'+draft.id);
    }
    toast('Профиль маршрутизации сохранён.');
  } catch {toast('Не удалось сохранить профиль. Правки оставлены в редакторе.',true);}
  finally {savingRouting=false;render();}
}
let expandedProfile = null;
function mainPage() {
  const vpnProfiles = state.profiles.filter(p => p.type !== 'direct');
  const connected = daemonOnline?vpnProfiles.filter(p => getRuntime(p).status === 'on'):[];
  const latencies = vpnProfiles.map(p => profileLatencyState(p,getRuntime(p),{online:daemonOnline,ready:daemonReady,supported:readiness.profileLatency===true}).value).filter(Number.isFinite);
  const average = latencies.length ? Math.round(latencies.reduce((a,b) => a+b,0) / latencies.length) : '—';
  const known=daemonOnline&&daemonReady;
  const status=!known?'Состояние неизвестно':enforcementActive?'Маршрутизация активна':waitingForNetwork?'Ожидаем восстановления сети':'Маршрутизация остановлена';
  const control=!enforcementActive&&!waitingForNetwork?startRoutingButton(' summary-stop'):`<button type="button" class="button summary-stop" data-action="stop-routing" data-profile="general"${!known||isBusy('stop-routing','general')?' disabled':''} title="Остановить маршрутизацию и все VPN-подключения">${icon('power')}Остановить</button>`;
  return `<div class="overview-head"><div class="overview-title"><h1><span class="status-dot ${known&&enforcementActive?'live':''}"></span>${status}</h1>${control}</div>
    ${updateInfo.available?`<a class="text-link" href="#settings/updates">${icon('refresh')}Доступно обновление Hubble VPN · ${esc(updateInfo.available)} ${icon('chevron')}</a>`:''}
    <form class="route-test" id="route-test">
      <label class="search">${icon('search')}<input class="input" id="route-query" aria-label="Ссылка, домен или IP" placeholder="Домен или IP-адрес" required spellcheck="false" autocomplete="off" value="${esc(routeQuery)}"></label>
      <button class="button primary" type="submit" title="Проверить маршрут и HTTPS без пути и параметров" ${readiness.local||!daemonReady?'disabled':''}>Проверить</button>
      <output for="route-query" aria-live="polite">${esc(routeAnswer)}</output>
    </form></div>
    <div class="overview-body"><section class="overview-summary" aria-label="Обзор подключений">
    <div class="summary-stats">
      <div>Подключено<div class="summary-value">${connected.length}<small>из ${vpnProfiles.length}</small></div></div>
      <div>Правила<div class="summary-value">${state.profiles.reduce((n,p)=>n+countRules(p),0).toLocaleString('ru-RU')}</div></div>
      <div>Средняя задержка<div class="summary-value">${average}<small>${average==='—'?'нет данных':'мс'}</small></div></div>
    </div>
    <div class="section-heading"><h2>Профили <span>${state.profiles.length}</span></h2><a class="text-link" href="#profiles">Управление ${icon('external')}</a></div>
    <div class="column-head" aria-hidden="true"><span>Профиль</span><span>Статус</span><span>Задержка</span></div>
    <div class="card-grid">${state.profiles.map(profileCard).join('')}</div>
    <a class="overview-routes" href="#routing">${icon('routing')}Наборы маршрутизации<span class="text-link">Открыть ${icon('external')}</span></a>
    </section>
    ${renderRecentActions(events,state,runtime,daemonOnline,{esc,icon,operationDetailsSupported:readiness.operationDetails===true})}</div>`;
}
function aboveThreshold(profile, latency) {
  const limit = state.settings.switchThresholdMs;
  return profile.type==='subscription' && Number.isFinite(limit) && limit>0 && Number.isFinite(latency) && latency>limit;
}
function profileCard(profile) {
  const r = getRuntime(profile);
  const active = profile.type === 'direct' ? daemonOnline && daemonReady && enforcementActive : r.status === 'on';
  const rulePreview = ['proxy','ignore','block'].flatMap(action => [
    ...profile.routing[action].map(rule=>rule.replace(/^domain_suffix:|^domain:/,'')),
    ...(profile.routing.geo?.[action]||[]).map(id=>state.geoCatalog.find(g=>g.id===id)).filter(Boolean).map(g=>`${g.kind}:${g.code}`),
  ].map(label=>({label,action:{proxy:'Через профиль',ignore:'Игнор',block:'Блокировать'}[action]}))).slice(0,2);
  const remainingRules = Math.max(0, countRules(profile) - rulePreview.length);
  const id=esc(profile.id),open=expandedProfile===profile.id;
  const problem=daemonOnline&&daemonReady&&connectionError(r);
  const metrics=profileMetrics(profile),exit=exitMetrics(profile);
  const slow=daemonOnline && daemonReady && active && aboveThreshold(profile,r.latency);
  const hint=slow?`Выше порога ${state.settings.switchThresholdMs} мс. Hvpn сменит сервер, когда найдёт подходящую замену.`:'';
  const inlineAuth=showCardAuth(profile);
  const disclosure=open?'Свернуть':'Развернуть';
  const toggle=`data-action="toggle-profile" data-profile="${id}" aria-controls="details-${id}" aria-expanded="${open}"`;
  return `<article data-render-key="overview-${id}" class="profile-card ${slow?'over-threshold':''} ${profile.type==='direct'?'direct-card':''} ${active?'connected':''} ${open?'expanded':''}">
    <div class="profile-line">
      <button type="button" class="profile-toggle" ${toggle}>
        ${profileIcon(profile)}<span class="profile-name" title="${typeName(profile.type)}">${esc(profile.name)}${exampleBadge(profile)}</span>
        ${connectionState(profile)}${renderProfileLatency(profile,r,{hint,online:daemonOnline,ready:daemonReady,supported:readiness.profileLatency===true},{esc})}
      </button>
      <div class="card-actions">
        ${!open||profile.type==='direct'?connectButton(profile,true,false,true):''}
        <button type="button" class="icon-button disclosure ${open?'collapse':''}" ${toggle} title="${disclosure}" aria-label="${disclosure} профиль ${esc(profile.name)}">${icon(open?'up':'down')}</button>
      </div>
    </div>
    ${r.selection?.reason?`<p class="selection-note">Отклонено ${esc(r.selection.checked)} из ${esc(r.selection.total)} · ${esc(r.selection.reason)}</p>`:''}
    ${problem?`<p class="runtime-error" role="alert">${esc(problem)}</p>`:''}
    <div class="profile-details exit-info" id="details-${id}"${open?'':' hidden'}>
      <div class="profile-facts"><span class="profile-kind">${typeName(profile.type)}</span>
        ${connectedServer(profile)}${exit.address}
        <a class="rule-count" href="#profile/${id}/routing">Правила <strong>${countRules(profile)}</strong></a>
      </div>
      ${metrics.compact}
      ${open&&!inlineAuth&&profile.type!=='direct'?`<div class="actions detail-controls">${connectButton(profile,true,true)}</div>`:''}
      ${slow?`<p class="threshold-note">${icon('info')}${esc(hint)}</p>`:''}
      ${inlineAuth?`<div class="inline-login">${renderCardAuth(profile,cardAuthDraft(profile),{esc,icon})}<div class="actions">${connectButton(profile,true,true)}</div></div>`:''}
      <div class="detail-footer">
        <details class="diagnostics"><summary>Подробности</summary>
          ${metrics.details}${exit.history}
          <p>${esc(profile.type==='direct'?'Последний в цепочке. Блокирует выбранные сайты, остальное пропускает напрямую.':profile.description||'Без описания')}</p>
          <div class="rule-preview">${profile.custom?.all?'<span class="rule-pill">Весь трафик по приоритету</span>':rulePreview.length ? rulePreview.map(r => `<span class="rule-pill" title="${esc(r.action)}">${esc(r.action)} · ${esc(r.label)}</span>`).join('') + (remainingRules ? `<span class="rule-pill">+${remainingRules}</span>` : '') : '<span class="rule-pill">Правила ещё не добавлены</span>'}</div><div class="card-hint">${profile.type === 'direct' ? `${rulesLabel(countRules(profile))} блокировки · ${daemonOnline&&enforcementActive?'применяются':'применение не подтверждено'}` : `${rulesLabel(countRules(profile))} · ${isOwn(profile)?profileSource(profile):'общие для конфигураций'}`}</div>
        </details>
        <div class="detail-tools">
          <a class="text-link" href="#profile/${id}/configs">${profile.type==='direct'?'Маршрутизация':profileSource(profile)} ${icon('arrow')}</a>
          <a class="icon-button" href="#profile/${id}/settings" aria-label="Настройки профиля ${esc(profile.name)}">${icon('settings')}</a>
          ${profile.type !== 'direct' ? `<button class="icon-button" data-action="ping-profile" data-profile="${esc(profile.id)}" aria-label="Измерить задержку профиля ${esc(profile.name)}" title="Измерить задержку"${isBusy('ping',profile.id) ? ' disabled' : ''}>${icon('activity',isBusy('ping',profile.id)?'pulse':'')}</button>` : ''}
        </div>
      </div>
    </div>
  </article>`;
}
function filteredProfiles() {
  return state.profiles.filter(p => (filterType === 'all' || p.type === filterType) && p.name.toLowerCase().includes(filterText.toLowerCase()));
}
function profileRows() {
  return filteredProfiles().map(p=>{
    const index=state.profiles.indexOf(p),general=p.type==='direct',editable=daemonOnline&&daemonReady;
    const tab=currentRoute.tab==='archive'&&p.type!=='subscription'?'configs':currentRoute.tab||'configs';
    const selected=p.id===currentRoute.id;
    return `<article class="profile-row profile-order-row${general?' default':''}" data-profile="${esc(p.id)}" data-render-key="profile-order-${esc(p.id)}"${general?'':' draggable="true"'}>
      <a class="directory-item" draggable="false" href="#profile/${esc(p.id)}/${tab}" ${selected?'aria-current="true"':''}
        title="${esc(p.name)} · ${typeName(p.type)} · ${rulesLabel(countRules(p))}">
        ${profileIcon(p)}<span><strong>${esc(p.name)}</strong><small>${typeName(p.type)}</small></span>${general?icon('lock'):!selected&&getRuntime(p).status==='on'?'<i class="status-dot live" title="Подключён"></i>':icon('chevron')}
      </a>
      <div class="priority-arrows">${general?'':`<button type="button" class="icon-button bordered" data-action="move-up" data-profile="${esc(p.id)}" title="Поднять профиль" aria-label="Поднять профиль ${esc(p.name)}"${!editable||index===0?' disabled':''}>${icon('up')}</button><button type="button" class="icon-button bordered" data-action="move-down" data-profile="${esc(p.id)}" title="Опустить профиль" aria-label="Опустить профиль ${esc(p.name)}"${!editable||index===state.profiles.length-2?' disabled':''}>${icon('down')}</button>`}</div>
    </article>`;
  }).join('')||'<p class="directory-empty">Профили не найдены</p>';
}
function profilesPage() {
  if(currentRoute.page==='profiles'){
    currentRoute.id=findProfile(lastProfile)?.id||state.profiles[0]?.id;
    currentRoute.tab='configs';
  }
  if(daemonReady&&findProfile(currentRoute.id))lastProfile=currentRoute.id;
  return directoryPage({title:'Профили',count:state.profiles.length,query:filterText,
    actions:`<button class="icon-button" data-action="add-profile" aria-label="Добавить профиль">${icon('plus')}</button>`,
    filterButton:`<button class="icon-button directory-filter" data-action="toggle-filter" aria-label="Фильтр по типу" aria-controls="profile-filter" aria-expanded="${showTypeFilter}">${icon('filter')}</button>`,
    filters:`<select id="profile-filter"${showTypeFilter?'':' hidden'} aria-label="Тип профиля"><option value="all"${filterType==='all'?' selected':''}>Все типы</option><option value="openvpn"${filterType==='openvpn'?' selected':''}>OpenVPN</option><option value="subscription"${filterType==='subscription'?' selected':''}>Подписки</option>${ownModes.map(([kind,,title])=>`<option value="${kind}"${filterType===kind?' selected':''}>${title}</option>`).join('')}<option value="direct"${filterType==='direct'?' selected':''}>Напрямую</option></select>`,
    rows:profileRows(),detail:detailPage(),
    foot:`${libraryButton(null,true)}<p class="order-foot">${icon('grip')}Чем выше профиль,<br>тем выше приоритет.</p>`});
}
function detailPage() {
  const p=findProfile(currentRoute.id);
  if(!p)return `${heading('Профиль не найден','Возможно, он был удалён.')}<a class="button" href="#profiles">${icon('back')}К профилям</a>`;
  const general=p.type==='direct';
  const tab=general&&currentRoute.tab==='configs'?'routing':currentRoute.tab;
  const tabs=[...(!general?[['configs','layers',isOwn(p)?'Подключение':'Конфигурации']]:[]),['routing','routing','Маршрутизация'],['access','globe','Проверка доступа'],...(p.type==='subscription'?[['archive','clock','Архив']]:[]),['settings','settings','Настройки']];
  const content=tab==='access'?accessTab(p):general?generalDetail(p):currentRoute.tab==='routing'?routingTab(p):currentRoute.tab==='archive'&&p.type==='subscription'?archiveTab(p):currentRoute.tab==='settings'?settingsTab(p):isOwn(p)?ownTab(p):configurationsTab(p);
  return `<div class="heading"><div class="detail-heading">${profileIcon(p,tab==='settings'?settingsDraft(p).icon:p.icon)}<div><div class="profile-title"><h1>${esc(p.name)}</h1>${connectionState(p)}</div><div class="detail-sub">${badge(p)}${exampleBadge(p)}<p>${general?'Блокировка перед прямым выходом в сеть':profileSource(p)}</p></div></div></div>${general?'':`<div class="actions">${connectButton(p)}<button class="button ghost" data-action="edit-profile" data-profile="${esc(p.id)}">${icon('edit')}Изменить</button></div>`}</div><nav class="detail-tabs" aria-label="Разделы профиля">${tabs.map(([id,i,title])=>`<a class="detail-tab ${tab===id?'active':''}" href="#profile/${esc(p.id)}/${id}"${tab===id?' aria-current="page"':''}>${icon(i)}${title}${id==='configs'?`<small>${p.configs.length}</small>`:id==='archive'?`<small>${p.archive?.length||0}</small>`:''}</a>`).join('')}</nav>${content}`;
}
function generalDetail(p) {
  if(currentRoute.tab==='settings')return `<form id="profile-settings" data-profile="general"><section class="panel settings-panel"><h2>Настройки профиля</h2>${iconPicker(p,settingsDraft(p))}${autoConnectField(p,settingsDraft(p))}<div class="form-error" id="settings-error" role="alert"></div><div class="editor-foot"><small>Общий профиль всегда последний.</small><button class="button primary" type="submit">${icon('check')}Сохранить</button></div></section></form>`;
  return `<div class="note muted-note">${icon('block')}Если трафик дошёл до «Общего», сначала проверяется блок-лист. Остальной трафик идёт напрямую. ${daemonOnline&&enforcementActive?'Маршрутизация активна.':'Применение маршрутизации не подтверждено: сохранённый список сам по себе не защищает трафик.'}</div>${routingTab(p)}`;
}
function archiveTab(p) {
  return `<div class="section-heading"><div><h2>Архив профиля</h2><p>Серверы из предыдущих версий конфигураций собраны здесь как общий резерв.</p></div><span class="chip">${serversLabel(p.archive?.length||0)}</span></div><div class="panel profile-archive">${serverCatalog(p,{id:`archive-${p.id}`,name:'Архив профиля',servers:p.archive||[]},true)}</div>`;
}
function batchButton(kind,p) {
  const inProgress = isBusy(kind,p.id);
  return `<button class="button" data-action="${kind}-profile" data-profile="${esc(p.id)}"${inProgress || !p.configs.some(c=>c.enabled&&(kind!=='refresh'||c.kind==='url')) ? ' disabled' : ''}>${icon(kind==='ping'?'activity':'refresh',inProgress ? kind==='ping'?'pulse':'spin' : '')}${kind==='ping' ? inProgress?'Проверяем…':'Пинг' : inProgress?'Обновляем…':'Обновить'}</button>`;
}
let librarySearch='', libraryServerSearch='', lastSource='';
async function reviewServers(draft,body,output){
  const result=await api('/api/hvpn/preview-source',body);
  if(modalDraft!==draft)return false;
  const {report:r,fingerprint,available}=result;
  if(!r)return true;
  draft.review=fingerprint;
  const issues=r.Skipped||[];
  output.textContent=['Доступно '+available+' из '+r.Total+' · дубликаты '+r.Duplicates+' · пропущено '+issues.length,
    Object.entries(r.Families).map(([k,v])=>k+' · '+v).join('    '),
    ...issues.map(x=>'№ '+x.Index+' · '+x.Reason)].join('\n');
  output.style.cssText='white-space:pre-line;color:inherit;max-height:12em;overflow:auto';
  output.hidden=false;
  output.scrollIntoView({block:'nearest'});
  return false;
}

function staticProtocol(source){
  const types=new Set((source.servers||[]).map(s=>s.type.toLowerCase()));
  if(types.size===1){
    if(types.has('vless'))return 'VLESS';
    if(types.has('hysteria2'))return 'Hysteria2';
  }
  return 'Xray';
}
function sourceRows(selected){
  const q=librarySearch.trim().toLowerCase();
  return sourceLibrary.filter(s=>[s.name,s.host].some(x=>x?.toLowerCase().includes(q))).map(s=>
    `<a class="directory-item" href="#sources/${esc(s.id)}" data-render-key="${esc(s.id)}" ${selected===s.id?'aria-current="page"':''}>
      ${icon(s.kind==='url'?'link':s.kind==='vless'?'key':s.kind==='static'?'file':typeIcon(s.type))}<span><strong>${esc(s.name)}</strong>
      <small>${s.type==='subscription'?((s.kind==='vless'?'VLESS':s.kind==='static'?staticProtocol(s):'Подписка')+' · '+s.count):esc(typeName(s.type))}</small></span>${icon('chevron')}</a>`
  ).join('') || `<p class="directory-empty">${q?'Нет совпадений':'Добавь источник кнопкой «+»'}</p>`;
}
function sourceServerRows(source){
  const q=libraryServerSearch.trim().toLowerCase();
  return (source.servers||[]).filter(n=>(n.name+' '+n.type).toLowerCase().includes(q)).map(n=>{
    const result=serverProbeState(normalizeServerSupport(n),serverProbes.get('source:'+source.id+':'+n.id));
    return `<div class="feed-server" data-render-key="${esc(n.id)}">
      <span>${esc(n.name)}<small>${esc(n.type)}</small></span>
      <span class="feed-delay ${result.status}" title="${esc(result.detail)}">${esc(result.label)}</span>
      <button class="icon-button" data-action="ping-source" data-server="${esc(n.id)}" aria-label="Пинг сервера ${esc(n.name)}"
      ${result.blocked||result.pinging||isBusy('ping','',source.id)||readiness.local?'disabled':''}>${icon('activity',result.pinging?'pulse':'')}</button>
      </div>`;
  }).join('') || '<p class="directory-empty">Нет совпадений</p>';
}
function sourcesPage(){
  const s=sourceLibrary.find(x=>x.id===(currentRoute.id||lastSource))||sourceLibrary[0];
  if(s?.id!==lastSource)libraryServerSearch='';
  lastSource=s?.id||'';
  const actions=`<button class="icon-button" data-action="new-source" aria-label="Добавить источник">${icon('plus')}</button>`;
  const detail=s?sourceDetails(s):`<section class="feed-empty"><h2>Подписки и конфигурации</h2>
    <p>Проверь серверы здесь, затем выбери источник в одном или нескольких профилях.</p>
    <button class="button primary" data-action="new-source">${icon('plus')}Добавить источник</button></section>`;
  return directoryPage({sources:true,title:'Источники',count:sourceLibrary.length,query:librarySearch,actions,rows:sourceRows(lastSource),detail});
}
function sourceDetails(s){
  const single=s.kind!=='url' && s.count===1;
  const refresh=isBusy('refresh','',s.id), ping=isBusy('ping','',s.id), editing=isBusy('save-source','',s.id);
  const links=s.users.map(findProfile).filter(Boolean).map(p=>`<a class="text-link" href="#profile/${esc(p.id)}/configs">${esc(p.name)}</a>`);
  return `<section class="feed-view"><header><div><h1>${esc(s.name)}</h1>
    <p>${esc(s.host||(s.kind==='vless'?'VLESS':s.kind==='static'?staticProtocol(s):typeName(s.type)))}</p></div>
    <div class="actions">
      <button class="button" data-action="edit-source" ${editing?'disabled':''}>${icon('edit')}Изменить</button>
      <button class="icon-button" data-action="delete-source" aria-label="Удалить источник" title="Удалить источник">${icon('trash')}</button>
    </div></header>
    <div class="feed-users">${icon('layers')}${links.length?links.join(' '):'Нет привязанных профилей'}</div>
    ${s.kind==='file'?'<p class="muted">Комплект OpenVPN сохранён. Логин и способ входа задаются в профиле.</p>':''}
    ${s.kind==='bypass'?'<p class="muted">Выбери адреса для прямого подключения в маршрутизации профиля.</p>':''}
    ${s.clientPublicKey?`<label class="field"><span>Публичный ключ клиента</span>
      <input class="input" readonly data-action="select-public" value="${esc(s.clientPublicKey)}"></label>`:''}
    <div class="feed-toolbar">
      ${s.type==='subscription'?`<h2>${single?'Сервер':'Серверы <small>'+s.count+'</small>'}</h2>`:''}
      <div class="actions">
      ${s.kind==='url'?`<button class="button" data-action="refresh-source" ${refresh||editing?'disabled':''}>${icon('refresh',refresh?'spin':'')}${refresh?'Обновляем…':'Обновить'}</button>`:''}
      ${s.count&&!single&&s.type==='subscription'?`<button class="button" data-action="ping-source" ${ping||readiness.local||!s.servers?.some(n=>n.supported)?'disabled':''}>${icon('activity',ping?'pulse':'')}${ping?'Проверяем…':'Пинг всех'}</button>`:''}
      </div>
    </div>
    ${s.type==='subscription'?s.count?`${single?'':`<label class="search">${icon('search')}<input class="input" type="search" id="feed-query" aria-label="Найти сервер" placeholder="Найти сервер" value="${esc(libraryServerSearch)}"></label>`}
      <div id="feed-results">${sourceServerRows(s)}</div>`:'<p class="muted">Обнови подписку, чтобы загрузить серверы.</p>':''}
    </section>`;
}

const sourceKinds=[
  ['url','link','HTTPS-подписка','Автообновление серверов'],
  ['vless','key','VLESS-ключи','Один источник с одним или несколькими серверами'],
  ['hysteria2','key','Hysteria2','Ссылки hy2:// или hysteria2://'],
  ['openvpn','briefcase','OpenVPN','Файл .ovpn или архив ZIP'],
  ['wireguard','routing','WireGuard','Файл .conf или ручная настройка'],
  ['static','file','Серверы','Ключи, прокси, JSON или YAML'],
  ['ssh','lock','SSH-туннель','TCP через свой сервер'],
  ['bypass','globe','Прямой маршрут','Без VPN для выбранных адресов'],
];
function chooseSourceKind(){
  modalDraft={mode:'library'};
  modal.innerHTML=modalHeader('Добавить источник','Сохрани подключение, затем выбери его в одном или нескольких профилях.')+
    `<div class="modal-body source-kinds">${sourceKinds.map(([id,glyph,title,hint])=>
      `<button type="button" class="type-option" data-kind="${id}">${icon(glyph)}
      <span><strong>${title}</strong><small>${hint}</small></span>${icon('chevron')}</button>`).join('')}</div>`;
  modal.querySelectorAll('[data-kind]').forEach(button=>button.onclick=()=>{
    if(button.dataset.kind==='url')editSource();
    else localSourceForm(button.dataset.kind);
  });
  openModal();
}
function keyListField(kind='',index=null){
  const key=index===null?'key':'vlessKey-'+index, skip=index===null?'skipInvalid':'skipInvalid-'+index;
  const protocol=kind==='vless'?'VLESS':kind==='hysteria2'?'Hysteria2':'VLESS или Hysteria2';
  return `<div class="key-list"><label class="field"><span>Ссылки ${protocol}</span>
    <span class="masked-lines"><textarea name="${key}" class="input" rows="4" wrap="off" autocomplete="off" spellcheck="false" autocapitalize="off" autocorrect="off" required placeholder="${kind==='hysteria2'?'hy2://…':kind?'vless://…':'vless://… или hy2://…'}"></textarea><span aria-hidden="true"></span></span>
    <small role="status">До 100 ссылок одного протокола, по одной на строку. Повторы пропустим.</small></label>
    <label class="endpoint-all" hidden><input name="${skip}" type="checkbox"> Пропустить строки с ошибками</label></div>`;
}
function setupKeyList(input){
  const group=input.closest('.key-list'),skip=group.querySelector('[type=checkbox]');
  const status=group.querySelector('[role=status]'),hint=status.textContent;
  // WebKit's text-security masks line breaks too. Only draw bullets over
  // the native multiline editor and keep the caret and selection in sync.
  const mask=input.nextElementSibling;
  input.onscroll=()=>{mask.scrollLeft=input.scrollLeft;mask.scrollTop=input.scrollTop;};
  input.oninput=()=>{
    mask.textContent=input.value.replace(/[^\n]/g,'•');
    input.onscroll();
    skip.checked=false;
    skip.parentElement.hidden=true;
    if(!input.value.trim()){status.textContent=hint;return;}
    try{
      const lines=serverKeyLines(input.value);
      const distinct=new Set(lines.map(({key})=>key.split('#',1)[0])).size;
      status.textContent='Строк · '+lines.length+' из 100'+(distinct<lines.length?' · повторов '+(lines.length-distinct):'');
      skip.parentElement.hidden=lines.length<2;
      if(lines.length===1 && /^vless:\/\//i.test(lines[0].key)){
        const title=group.parentElement.querySelector('[name=title],[name^=vlessName]');
        if(title&&!title.value.trim()&&lines[0].key.includes('#')){
          try{title.value=parseVlessPaste(input.value)[0].name.slice(0,title.maxLength);}catch{}
        }
      }
    }catch(err){status.textContent=err.message;}
  };
  input.oninput();
}
function addSourceQR(form,input,error){
  const reader=window.webkit?.messageHandlers?.hvpnSourceQR;
  if(!reader || !input)return;
  const button=document.createElement('button');
  button.type='button';
  button.className='button small';
  button.textContent='QR-код из изображения';
  input.closest('label').after(button);
  button.onclick=async()=>{
    button.disabled=true;
    try{
      const text=(await reader.postMessage({}))?.trim();
      if(!text || !form.isConnected)return;
      if(/^hvpn:lan:/i.test(text)){
        error.textContent='Это код переноса. Открой «Настройки» → «Отправить».';
        error.hidden=false;return;
      }
      if(input.name==='address'&&!/^https:\/\//i.test(text)){
        error.textContent='Здесь нужна HTTPS-подписка. Для ключа выбери «Серверы».';
        error.hidden=false;return;
      }
      input.value=text;
      input.dispatchEvent(new Event('input',{bubbles:true}));
    }catch{
      error.textContent='Выбери изображение с одним QR-кодом размером до 8 МБ.';
      error.hidden=false;
    }finally{button.disabled=false}
  };
}
function localSourceForm(kind){
  const [, , title]=sourceKinds.find(([id])=>id===kind);
  const draft=modalDraft={mode:'subscription'};
  const selectFile=(accept,multiple=false,required=true)=>`<label class="field"><span>${multiple?'Файлы OpenVPN':'Файл'}</span>
    <input class="input" type="file" name="files" ${multiple?'multiple':''} ${required?'required':''} ${accept?'accept="'+accept+'"':''}></label>`;
  let fields;
  switch(kind){
    case 'vless':
    case 'hysteria2':
      fields=keyListField(kind);
      break;
    case 'static':
      fields=`<label class="field"><span>Серверы · ключи, прокси, JSON, YAML</span><textarea rows="4" name="raw" class="input private-config" spellcheck="false" autocorrect="off" placeholder="JSON или по одному ключу на строку"></textarea>
        <small>HTTPS здесь означает прокси. Для Cisco укажи anyconnect:// и адрес шлюза отдельным источником. Нужен ручной вход. Файлы до 2 МБ.</small></label>${selectFile('.json,.txt,.yaml,.yml',false,false)}`;
      break;
    case 'openvpn':
      fields=`<p class="form-note">Выбери один .ovpn или .conf вместе с нужными сертификатами и ключами либо один ZIP. До 32 МБ.</p>
        ${selectFile('',true)}
        <label class="endpoint-all"><input name="consent" type="checkbox" required> Разрешаю импорт выбранных файлов и сертификатов в Hvpn</label>`;
      break;
    case 'wireguard':
      fields=`<label class="field"><span>Способ настройки</span><select name="method" class="input"><option value="file">Из файла .conf</option><option value="manual">Вручную · OpenWrt</option></select></label>
        <fieldset data-method="file"><label class="field"><span>Ссылка Amnezia или текст .conf</span><textarea rows="2" name="raw" class="input private-config" spellcheck="false" autocorrect="off" placeholder="vpn://…"></textarea></label>${selectFile('.conf,.txt',false,false)}<small>Один пир, адреса IPv4 или IPv6, DNS и AllowedIPs. Поддерживаются PresharedKey и AmneziaWG 1.0–2.0.</small></fieldset>
        <fieldset data-method="manual" hidden disabled>${ownFields({type:kind,standalone:true})}</fieldset>`;
      break;
    case 'ssh':
      fields=ownFields({type:kind,standalone:true});break;
    case 'bypass':
      fields='<p class="form-note">Адреса для прямого подключения задаются при настройке маршрутизации в профиле.</p>';break;
  }
  const batch=kind==='vless'||kind==='hysteria2';
  modal.innerHTML=modalHeader(title,batch?'Все серверы сохранятся в одном источнике.':'Источник сохранится в библиотеке без привязки к профилю.')+
    `<form class="modal-form local-source" autocomplete="off"><div class="modal-body">
    <label class="field"><span>Название источника</span><input class="input" name="title" required maxlength="80" placeholder="Например, личные серверы"></label>
    ${fields}<p class="note amber" role="alert" hidden></p></div><div class="modal-foot">
    <button class="button" type="button" data-back>Назад</button><button class="button primary" type="submit">Добавить</button>
    </div></form>`;
  const form=modal.querySelector('form'),submit=form.querySelector('[type=submit]'),error=form.querySelector('[role=alert]');
  const field=name=>form.elements.namedItem(name);
  form.querySelector('[data-back]').onclick=()=>{if(!draft.saving)chooseSourceKind()};
  if(kind==='static'||kind==='wireguard')addSourceQR(form,field('raw'),error);
  if(batch)setupKeyList(field('key'));
  if(field('method'))field('method').onchange=()=>{
    for(const group of form.querySelectorAll('[data-method]'))group.hidden=group.disabled=group.dataset.method!==field('method').value;
  };
  if(field('files'))field('files').onchange=()=>{
    const file=field('files').files[0];
    if(file && !field('title').value)field('title').value=file.name.replace(/\.[^.]+$/,'').slice(0,80);
    if(file && field('raw'))field('raw').value='';
  };
  if(field('raw'))field('raw').oninput=()=>{field('files').value=''};
  form.onsubmit=async e=>{
    e.preventDefault();
    if(draft.saving)return;
    const id=createId('src'), data=new FormData(form), name=data.get('title').trim();
    const payload={configId:id,kind,name};
    error.hidden=true;
    submit.disabled=draft.saving=true;
    submit.textContent='Сохраняем…';
    try{
      if(!name)throw new Error('Укажи название.');
      const files=Array.from(field('files')?.files||[]);
      if(kind==='openvpn'){
        payload.files=await encodeImportFiles(files);
        payload.consent=field('consent').checked;
      }else if(kind==='static'||data.get('method')==='file'){
        if(files[0]?.size>(kind==='static'?2097152:262144))throw new Error('Файл слишком большой.');
        const raw=files.length?await files[0].text():data.get('raw');
        if(!raw?.trim())throw new Error('Выбери файл или вставь конфигурацию.');
        if(kind==='static')payload.key=raw;
        else payload.file=raw;
      }else if(kind==='ssh'||kind==='wireguard'){
        const keys=kind==='ssh'?['host','user','key']:['host','ip','dns','key'];
        payload.custom=Object.fromEntries(keys.map(k=>[k,data.get(k).trim()]));
        payload.custom.port=Number(data.get('port'));
      }else if(batch){
        payload.key=field('key').value;
        serverKeyLines(payload.key);
        payload.skipInvalid=field('skipInvalid').checked;
      }
      await saveQueue;
      if(kind==='static'){
        if(!draft.review && !await reviewServers(draft,payload,error))return;
        payload.fingerprint=draft.review;
        draft.review=null;
      }
      acceptEnvelope(await api('/api/hvpn/create-source',payload),true);
      if(modalDraft!==draft)return;
      draft.saving=false;
      closeModal();
      librarySearch='';
      compactList=false;
      navigate('sources/'+id);
      render();
      if(batch){
        const source=sourceLibrary.find(s=>s.id===id);
        const total=serverKeyLines(payload.key).length;
        if(source && total>1)toast('Добавлено серверов · '+source.count+(total>source.count?' · пропущено '+(total-source.count):''));
      }
    }catch(err){
      error.textContent=err.message;
      error.hidden=false;
      error.scrollIntoView({block:'nearest'});
    }finally{
      submit.disabled=draft.saving=false;
      submit.textContent=draft.review?'Добавить совместимые':'Добавить';
    }
  };
  form.addEventListener('input',()=>{draft.review=null;error.hidden=true;submit.textContent='Добавить'});
  openModal();
  field('title').focus();
}

function sourceRemoval(s){
  const users=state.profiles.filter(p=>p.customSourceId===s.id||p.configs.some(c=>c.sourceId===s.id)||
    p.archive?.some(node=>node.sourceId===s.id));
  const names=users.map(p=>'«'+p.name+'»').join(', ');
  const detach=users.flatMap(p=>p.configs.filter(c=>c.sourceId===s.id).map(c=>c.id)).sort();
  const empty=users.filter(p=>p.customSourceId===s.id).map(p=>p.id).sort();
  const blocked=users.some(p=>['on','connecting','waiting','stopping'].includes(menuRow(p).status))?
    'Сначала отключи связанные профили.':'';
  return {detach,empty,blocked,names};
}
function editSource(s,remove=false){
  const url=!s||s.kind==='url', id=s?.id||createId('src');
  const draft=modalDraft={mode:'subscription'};
  const deletion=remove?sourceRemoval(s):null;
  if(deletion?.blocked){
    modal.innerHTML=modalHeader('Источник используется',esc(deletion.names)+'<br>'+esc(deletion.blocked))+
      '<div class="modal-foot"><button class="button" data-action="close-modal">Понятно</button></div>';
    return openModal();
  }
  const hint=remove?(deletion.names?'Источник и его конфигурации будут удалены из библиотеки и профилей '+
    esc(deletion.names)+'. '+(deletion.empty.length?
      'Вместо специальной конфигурации останутся пустые профили типа «Подписки» с теми же правилами. Для восстановления понадобятся исходные данные.':
      'Профили и правила останутся.'):'Для восстановления понадобится исходная конфигурация.'):
    url&&s?.users.length?'Замена ссылки обновит серверы во всех связанных профилях. Названия и фильтры в профилях сохранятся.':
    url?'При загрузке проверим ссылку и получим список серверов.':'Название изменится только в библиотеке.';
  modal.innerHTML=modalHeader(remove?'Удалить «'+esc(s.name)+'»?':!s?'Добавить подписку':url?'Изменить подписку':'Переименовать источник',hint)+
    `<form class="modal-form" autocomplete="off"><div class="modal-body">
    ${remove?'':`<label class="field"><span>Название</span><input class="input" name="title" value="${esc(s?.name||'')}" required maxlength="80" placeholder="Например, Durev"></label>
    ${url?`<label class="field"><span>${s?'Новая ссылка · '+esc(s.host||'HTTPS'):'Ссылка на подписку'}</span>
      <input class="input" type="password" name="address" maxlength="8192" autocomplete="new-password" ${s?'':'required'} placeholder="${s?'Оставь пустым, чтобы сохранить текущую':'https://…'}"></label>`:''}`}
    <p role="alert" class="note amber" hidden></p></div><div class="modal-foot">
    <button class="button" type="button" data-action="close-modal">Отмена</button>
    <button class="button ${remove?'danger':'primary'}" type="submit">${remove?'Удалить':s?'Сохранить':'Добавить'}</button></div></form>`;
  const form=modal.querySelector('form'),submit=form.querySelector('button[type=submit]'),error=form.querySelector('[role=alert]');
  if(!remove && url)addSourceQR(form,form.elements.namedItem('address'),error);
  form.onsubmit=async e=>{
    e.preventDefault();
    if(draft.saving)return;
    const name=form.elements.namedItem('title')?.value.trim();
    const address=form.elements.namedItem('address')?.value.trim();
    const original=remove?'Удалить':s?'Сохранить':'Добавить';
    submit.disabled=draft.saving=true;
    submit.textContent=address?'Загружаем…':'Сохраняем…';
    error.hidden=true;
    try{
      if(!remove&&!name)throw new Error('Укажи название.');
      if(!s&&!address)throw new Error('Укажи HTTPS-ссылку.');
      if(address&&!/^https:\/\//i.test(address))throw new Error('Ссылка должна начинаться с https://');
      if(remove){
        const current=sourceLibrary.find(item=>item.id===id);
        if(!current||pendingSaves||current.name!==s.name||JSON.stringify(sourceRemoval(current))!==JSON.stringify(deletion))
          throw new Error('Список изменился. Открой источник заново.');
        const profiles=state.profiles.map(p=>p.customSourceId===id?
          {...p,type:'subscription',customSourceId:'',custom:undefined,configs:[]}:
          {...p,configs:p.configs.filter(c=>c.sourceId!==id)});
        if(!await persist({...state,profiles,libraryChange:{id,remove,detach:deletion.detach,empty:deletion.empty}}))
          throw new Error('Не удалось удалить источник. Проверь подключённые профили.');
        for(const cid of deletion.detach){
          sourceSecrets.delete(cid);serverSearch.delete(cid);catalogErrors.delete(cid);
        }
      }else if(!url){
        if(!await persist({...state,libraryChange:{id,remove,name}}))throw new Error('Не удалось сохранить изменение.');
      }else{
        await saveQueue;
        if(!draft.review && !await reviewServers(draft,{url:address},error))return;
        const fingerprint=draft.review;
        draft.review=null;
        const reply=await api('/api/hvpn/action',{action:'save-source',configId:id,create:!s,name,url:address,fingerprint});
        acceptEnvelope(reply,true,reply.operation?.id);
        if(reply.operation)await waitForOperation(reply.operation.id,daemonInstanceId);
      }
      if(modalDraft!==draft)return;
      draft.saving=false;
      closeModal();
      librarySearch='';
      compactList=false;
      navigate(remove?'sources':'sources/'+id);
      render();
    }catch(err){
      error.textContent=err.message;
      error.hidden=false;
    }finally{
      submit.disabled=draft.saving=false;
      submit.textContent=draft.review?'Добавить совместимые':original;
    }
  };
  form.addEventListener('input',()=>{draft.review=null;error.hidden=true;submit.textContent=remove?'Удалить':s?'Сохранить':'Добавить'});
  openModal();
}

function libraryButton(p,directory=false){
  return `<button type="button" class="button small" data-action="library" ${p?'data-profile="'+esc(p.id)+'"':''}>${icon('layers')}${directory?'Создать из источников':'Из библиотеки'}</button>`;
}

function sharedSourceNotice(p,cid){
  const id=cid?p?.configs.find(c=>c.id===cid)?.sourceId:p?.customSourceId;
  const users=sourceLibrary.find(s=>s.id===id)?.users||[];
  return users.length>1?`<p class="note amber">Источник общий для ${users.length} профилей. Изменения подключения затронут их все.</p>`:'';
}

function openSourceLibrary(p){
  modalDraft={mode:'library'};
  const items=sourceLibrary.filter(s=>!p||s.type===p.type);
  modal.innerHTML=modalHeader('Библиотека источников',p?`Добавить в «${esc(p.name)}». Фильтры и выключатели сохраняются отдельно для каждого профиля.`:'Выбери источники одного типа для нового профиля. Подписки обновляются сразу во всех профилях.')+
    `<form class="modal-form"><div class="modal-body">
    ${!p&&items.length?'<label class="field"><span>Название нового профиля</span><input class="input" name="title" maxlength="80" required placeholder="Например, YouTube"></label>':''}
    <div class="source-options">${items.map((s,i)=>`<div class="library-entry">
      <label><input type="checkbox" value="${i}" ${p&&s.users.includes(p.id)?'disabled':''}>
        <span><strong>${esc(s.name)}</strong><small>${esc(s.host|| (s.kind==='vless'?'VLESS':s.kind==='static'?staticProtocol(s):typeName(s.type)))}${s.count?' · '+serversLabel(s.count):''}</small>
        <small>${s.users.length?esc(s.users.map(id=>findProfile(id)?.name).filter(Boolean).join(', ')):'Свободен'}</small></span></label>
      <button class="icon-button" type="button" data-edit="${i}" aria-label="Переименовать источник ${esc(s.name)}">${icon('edit')}</button>
      <button class="icon-button" data-remove="${i}" type="button" aria-label="Удалить источник ${esc(s.name)}">${icon('trash')}</button></div>`).join('')||
      '<p class="muted">Пока нет подходящих источников. Добавь конфигурацию через «+», и она появится здесь.</p>'}</div>
    </div><div class="modal-foot"><small></small><div class="actions">
    <button class="button" type="button" data-action="close-modal">Отмена</button>
    <button class="button primary" type="submit" disabled>${p?'Добавить':'Создать профиль'}</button></div></div></form>`;
  const form=modal.querySelector('form'),submit=form.querySelector('[type=submit]');
  const choices=()=>Array.from(form.querySelectorAll('input:checked'),el=>items[el.value]);
  form.onchange=()=>{
    const [first]=choices();
    for(const input of form.querySelectorAll('[type=checkbox]')){
      const s=items[input.value];
      input.disabled=Boolean(p&&s.users.includes(p.id)||first&&!input.checked&&
        (first.type!==s.type||!['subscription','openvpn'].includes(first.type)));
    }
    submit.disabled=!first;
  };
  form.onclick=e=>{
    const button=e.target.closest('[data-edit],[data-remove]');
    if(!button)return;
    const remove=button.hasAttribute('data-remove'), s=items[button.dataset.remove??button.dataset.edit];
    if(remove)return editSource(s,true);
    modal.innerHTML=modalHeader('Название в библиотеке','Подписи в профилях сохранятся.')+
      `<form class="modal-form"><div class="modal-body"><input name="title" aria-label="Название источника" class="input" maxlength="80" required value="${esc(s.name)}"></div>
        <div class="modal-foot"><button type="button" class="button">Назад</button>
        <button class="button primary" type="submit">Сохранить</button></div></form>`;
    const edit=modal.querySelector('form');
    edit.querySelector('[type=button]').onclick=()=>openSourceLibrary(p);
    edit.onsubmit=async ev=>{
      ev.preventDefault();ev.stopPropagation();
      if(await persist({...state,libraryChange:{id:s.id,remove,name:edit.elements.namedItem('title')?.value}})&&edit.isConnected)openSourceLibrary(p);
    };
    openModal();
  };
  form.onsubmit=async e=>{
    e.preventDefault();e.stopPropagation();
    const sources=choices(),first=sources[0];
    if(!first||submit.disabled)return;
    const current=p?findProfile(p.id):null;
    if(p&&(!current||current.type!==p.type||current.configs.some(c=>sources.some(s=>s.id===c.sourceId))))
      return toast('Профиль изменился. Открой библиотеку заново.',true);
    const name=current?.name||form.elements.namedItem('title').value.trim();
    if(!name)return toast('Укажи название профиля.',true);
    if(!p && state.profiles.length>=40)return toast('Можно создать до 40 профилей.',true);
    if(!p && state.profiles.some(x=>x.name.toLowerCase()===name.toLowerCase()))return toast('Профиль с таким названием уже есть.',true);
    const profile=current?{...current,configs:[...current.configs]}:{id:createId(),type:first.type,name,configs:[],authMode:'otp'};
    if(['subscription','openvpn'].includes(profile.type)){
      if(profile.configs.length+sources.length>100)return toast('В профиле может быть до 100 конфигураций.',true);
      for(const s of sources)profile.configs.push({id:createId('config'),name:s.name,kind:s.kind,sourceId:s.id,enabled:true,servers:[]});
    }else profile.customSourceId=first.id;
    const profiles=p?state.profiles.map(x=>x.id===p.id?profile:x):state.profiles.slice();
    if(!p)profiles.splice(profile.type==='bypass'?0:profiles.length-1,0,profile);
    submit.disabled=true;
    if(await persist({...state,profiles})&&form.isConnected){
      pickedSources.set(profile.id,profile.configs.at(-1)?.id);
      sourceTables.delete(profile.id);closeModal();navigate('profile/'+profile.id+'/'+(profile.customSourceId?'routing':'configs'));render();
    }
    submit.disabled=false;
  };
  openModal();
}

function openSourceFilters(p,c){
  modalDraft={mode:'source-filters'};
  const fields=['name','x-durev-block','x-durev-type','x-durev-prio','x-durev-fixed','x-durev-sni-change','concurrency','type','security'];
  modal.innerHTML=modalHeader('Фильтры серверов',`«${esc(p.name)}» · ${esc(c.name)}. Сервер должен пройти все условия. Ручные отключения сохраняются.`)+
    `<form class="modal-form"><div class="modal-body"><div class="filter-conditions"></div>
      <button type="button" class="button" id="more-filters">${icon('plus')}Добавить условие</button>
      <output aria-live="polite"></output><div class="filter-preview"></div><p class="form-error" role="alert"></p></div>
      <div class="modal-foot"><button type="button" class="button" data-action="close-modal">Отмена</button>
      <button class="button primary" type="submit">Применить</button></div></form>`;
  const form=modal.querySelector('form'),list=form.querySelector('.filter-conditions'),more=form.querySelector('#more-filters');
  const rules=()=>Array.from(list.children,r=>({field:r.children[0].value,exclude:r.children[1].value==='exclude',value:r.querySelector('input').value.trim()}));
  const params=s=>serverSupport.get(probeKey(p.id,s.id))?.fields||{};
  function matches(s,filters){
    return filters.every(({field,exclude,value})=>(field==='name'?s.name.toLowerCase().includes(value.toLowerCase()):
      (params(s)[field]||'').toLowerCase()===value.toLowerCase())!==exclude);
  }
  function preview(){
    const filters=rules().filter(r=>r.value);
    const servers=c.servers.filter(s=>s.enabled&&matches(s,filters));
    more.disabled=list.children.length>=16;
    form.querySelector('output').textContent='Включено '+servers.length+' из '+c.servers.length;
    form.querySelector('.filter-preview').textContent=servers.slice(0,6).map(s=>s.name).join(' · ')+(servers.length>6?' …':'');
    form.querySelector('.form-error').textContent='';
  }
  function add(rule={}){
    const row=document.createElement('div'),id=createId('options');
    row.className='source-filter';
    row.innerHTML=`<select aria-label="Поле">${fields.map(f=>`<option value="${f}">${f==='name'?'Название':f}</option>`).join('')}</select>
      <select aria-label="Условие"><option value="keep">Оставить</option><option value="exclude">Исключить</option></select>
      <input class="input" aria-label="Значение" list="${id}" maxlength="120" required>
      <button type="button" class="icon-button" aria-label="Удалить условие">${icon('trash')}</button><datalist id="${id}"></datalist>`;
    list.append(row);
    const [field,mode,input,del,options]=row.children;
    field.value=rule.field||'name';mode.value=rule.exclude?'exclude':'keep';input.value=rule.value||'';
    const suggest=()=>{
      input.placeholder=field.value==='name'?'Часть названия':'Точное значение';
      options.replaceChildren(...Array.from(new Set(c.servers.map(s=>params(s)[field.value]).filter(Boolean)),v=>new Option(v,v)));
    };
    field.onchange=()=>{input.value='';suggest();preview();};
    del.onclick=()=>{row.remove();preview();};suggest();preview();
  }
  more.onclick=()=>add();form.oninput=preview;
  (c.filters||[]).forEach(add);preview();
  form.onsubmit=async e=>{
    e.preventDefault();e.stopPropagation();
    const filters=rules(),runtime=getRuntime(p),error=form.querySelector('.form-error');
    const current=findProfile(p.id),binding=current?.configs.find(x=>x.id===c.id);
    if(!binding||binding.sourceId!==c.sourceId){error.textContent='Источник изменился. Открой фильтры заново.';return;}
    if(filters.some(r=>!r.value)){error.textContent='Укажи значение для каждого условия.';return;}
    if(runtime.status==='on'&&c.servers.some(s=>s.id===runtime.selectedServerId&&!matches(s,filters))){
      error.textContent='Фильтр исключает текущий сервер. Сначала отключи профиль.';return;
    }
    const configs=current.configs.map(x=>x===binding?{...binding,filters}:x);
    if(await persist({...state,profiles:state.profiles.map(x=>x===current?{...current,configs}:x)})&&form.isConnected)closeModal();
  };
  openModal();
}

function configurationsTab(p) {
  const canImportVless=daemonOnline&&daemonReady&&readiness.vlessImport===true;
  const add = `<button class="button primary config-add" aria-label="Добавить конфигурацию" title="Добавить конфигурацию" data-action="add-config" data-profile="${esc(p.id)}">${icon('plus')}</button>`;
  const picker = p.type==='openvpn'?add:`<details class="config-picker">
    <summary class="button primary config-add" title="Добавить конфигурацию" aria-label="Добавить конфигурацию">${icon('plus')}</summary>
    <div class="config-options">
      <button type="button" data-action="add-config" data-profile="${esc(p.id)}">${icon('link')}Подписка по ссылке</button>
      <button type="button" data-action="add-vless" data-profile="${esc(p.id)}"${canImportVless?'':' disabled'}>${icon('key')}VLESS и Hysteria2</button>
    </div></details>`;
  const current=p.configs.find(c=>c.id===pickedSources.get(p.id))||p.configs[0];
  const table=sourceTables.get(p.id);
  if(current?.servers?.length>1 && (table===current.id || (table===undefined && !pickedSources.has(p.id)))){
    return `<div class="source-head"><button type="button" class="icon-button" aria-label="Все конфигурации" data-action="sources" data-profile="${esc(p.id)}">${icon('back')}</button>
      <h2>${esc(current.name)}</h2><span>Серверы · ${current.servers.length}</span>
      ${libraryButton(p)}${configControls(p,current,true)}</div>${serverCatalog(p,current)}`;
  }
  const route=findRouting(p.routingProfileId);
  return `<div class="section-heading config-head"><div><h2>Конфигурации</h2>
    <p>${icon('routing')}Общая маршрутизация <a class="text-link" href="#profile/${esc(p.id)}/routing">${route?esc(route.name):p.routingProfileId?'Из профиля':'Кастомный'} ${icon('external')}</a></p></div>
    <div class="actions">${batchButton('refresh',p)}${batchButton('ping',p)}${libraryButton(p)}${picker}</div></div>
    ${p.type==='subscription'&&daemonOnline&&!canImportVless?'<p class="note amber">Для добавления ключей обнови пакет Hvpn.</p>':''}
    ${current?`<section class="source-layout"><div class="source-list">
      <h3 class="caption">${p.type==='openvpn'?'Комплекты OpenVPN':p.configs.some(c=>c.kind==='vless')?'Источники и ключи':'Источники подписок'}</h3>
      ${p.configs.map(c=>configRow(p,c,current)).join('')}
      <div class="source-foot">${icon('lock')}<span>${sourceNote(current)}</span>${configControls(p,current,false)}</div>
      ${catalogErrors.has(current.id)?`<p role="alert" class="runtime-error">${esc(catalogErrors.get(current.id))}</p>`:''}
    </div>${serverInspector(p,current)}</section>`:
    `<div class="empty-state">${icon(p.type==='openvpn'?'file':'link')}<h2>Первая конфигурация</h2><p>${p.type==='openvpn'?'Выбери файл OpenVPN или архив с полным комплектом.':'Добавь ссылку на подписку или отдельный VLESS-ключ кнопкой выше.'}</p></div>`}`;
}
const pickedSources=new Map(), sourceTables=new Map();
function sourceNote(c){
  const facts=configFacts.get(c.id)||{};
  const details=c.kind==='static'?staticProtocol(c)+' · локальная конфигурация':c.kind==='file'?(facts.imported?'Комплект импортирован':'Нужен импорт файлов'):c.kind==='vless'?(sourceConfigured(c)?'Ключ сохранён у демона':'Нужен импорт ключа'):(sourceSecrets.has(c.id)?'Источник ожидает сохранения':sourceConfigured(c)?'Источник сохранён у демона':'Ссылка не задана');
  return `${c.kind==='url'&&c.sourceLabel?esc(c.sourceLabel)+' · ':''}${details}${c.updatedAt?` · обновлено ${timeLabel(c.updatedAt)}`:''}`;
}
function configToggle(p,c){
  return `<button class="switch" role="switch" aria-label="Конфигурация ${esc(c.name)} включена" aria-checked="${c.enabled}" data-action="toggle-config" data-profile="${esc(p.id)}" data-config="${esc(c.id)}"></button>`;
}
function deleteConfigButton(p,c) {
  const label=`Удалить конфигурацию «${esc(c.name)}»`;
  return `<button type="button" class="icon-button remove-config" data-action="delete-config" data-profile="${esc(p.id)}" data-config="${esc(c.id)}" title="${label}" aria-label="${label}">${icon('trash')}</button>`;
}
function configControls(p,c,withToggle){
  const refreshing=isBusy('refresh',p.id,c.id),pinging=isBusy('ping',p.id,c.id);
  const target=`data-profile="${esc(p.id)}" data-config="${esc(c.id)}"`;
  const key=c.kind==='vless';
  return `<div class="actions">
    ${p.type==='subscription'?`<button class="button small" data-action="source-filters" ${target}>Фильтры${c.filters?.length?' · '+c.filters.length:''}</button>`:''}
    ${c.kind==='static'?'':`<button class="icon-button" data-action="${key?'edit-vless':'refresh-config'}" ${target} aria-label="${key?'Заменить ключ':'Обновить'} ${esc(c.name)}"${!key&&(refreshing||!c.enabled)?' disabled':''}>${icon(key?'key':'refresh',refreshing?'spin':'')}</button>`}
    <button class="${withToggle?'button':'icon-button'}" data-action="ping-config" ${target} aria-label="Пинг ${esc(c.name)}"${pinging||!c.enabled?' disabled':''}>${icon('activity',pinging?'pulse':'')}${withToggle?'Пинг':''}</button>
    ${c.kind==='static'?'':`<button class="icon-button" data-action="edit-config" ${target} aria-label="Изменить ${esc(c.name)}"${refreshing?' disabled':''}>${icon('edit')}</button>`}
    ${withToggle?configToggle(p,c)+deleteConfigButton(p,c):''}</div>`;
}
function configRow(p,c,current) {
  const servers=c.servers||[];
  const values=servers.filter(s=>s.enabled&&!s.filtered).map(server=>serverProbes.get(probeKey(p.id,server.id))?.latency).filter(Number.isFinite);
  const hint=c.kind==='file'?c.filename||'Файл не выбран':`${servers.filter(s=>s.enabled&&!s.filtered).length} из ${servers.length} включено`;
  return `<div class="config-group config-row${!c.enabled?' disabled':''}" data-render-key="config-${esc(c.id)}" ${c===current?'aria-current="true"':''}>
    <button class="source-pick" data-action="select-source" data-profile="${esc(p.id)}" data-config="${esc(c.id)}" aria-pressed="${c===current}">
      ${icon(c.kind==='file'?'file':c.kind==='vless'?'key':'link')}<span class="config-title">${esc(c.name)}</span>
      <span class="config-ping">${isBusy('ping',p.id,c.id)?'…':values.length?`${Math.min(...values)} мс`:'—'}</span>
      <small>${esc(hint)}</small>${icon('chevron')}</button>${configToggle(p,c)}${deleteConfigButton(p,c)}</div>`;
}
function serverProtocol(s){
  const id=String(s.type||'').toLowerCase();
  return protocolRegistry.find(x=>x.ID===id || x.Name.toLowerCase().replaceAll(' ','')===id);
}
function protocolLabel(s){return serverProtocol(s)?.Name || s.type.toUpperCase()}
function policyIssue(p,s){
  const cap=serverProtocol(s), rule=p?.protocolPolicy||'auto';
  if(rule==='auto')return cap?.Legacy?'Устаревшая версия. Разреши её явно в настройках профиля.':'';
  if(rule.startsWith('only:')&&cap?.ID===rule.slice(5))return '';
  if(rule.startsWith('priority:')&&rule.slice(9).split(/[;,]/).includes(cap?.ID))return '';
  return 'Этот протокол запрещён в настройках профиля.';
}
function serverControls(p,c,s,archive=false){
  const key=probeKey(p.id,s.id),probe=serverProbes.get(key);
  const support=serverSupport.get(key)||normalizeServerSupport(null);
  const result=serverProbeState(support,probe),pinging=result.pinging;
  const attrs=`data-profile="${esc(p.id)}" data-config="${esc(c.id)}" data-server="${esc(s.id)}" data-scope="${archive?'archive':'config'}"`;
  const step=(up)=>`<button class="icon-button" id="server-${up?'up':'down'}-${esc(c.id)}-${esc(s.id)}" data-action="server-priority-${up?'up':'down'}" ${attrs} aria-label="${up?'Увеличить':'Уменьшить'} приоритет ${esc(s.name)}"${(up?s.priority>=999:s.priority<=-999)?' disabled':''}>${icon(up?'plus':'minus')}</button>`;
  const priority=`<div class="server-priority">${step(false)}<output aria-label="Приоритет ${esc(s.name)}">${s.priority}</output>${step(true)}</div>`;
  const toggle=`<button class="switch" id="server-toggle-${esc(c.id)}-${esc(s.id)}" role="switch" aria-label="Сервер ${esc(s.name)} включён" aria-checked="${s.enabled}" data-action="toggle-server" ${attrs}></button>`;
  const failed=result.status==='error';
  const disabledPing=s.filtered||pinging||result.blocked||!s.enabled||(!archive&&!c.enabled)||isBusy('ping',p.id,c.id);
  const retry=failed?`<button class="button small" data-action="ping-server" ${attrs}${disabledPing?' disabled':''}>${icon('activity')}Повторить пинг</button>`:'';
  const ping=`<button class="icon-button" id="server-ping-${esc(c.id)}-${esc(s.id)}" data-action="ping-server" ${attrs} aria-label="Пинг сервера ${esc(s.name)}"${disabledPing?' disabled':''}>${icon('activity',pinging?'pulse':'')}</button>`;
  const latency=`<span class="server-ping-value ${result.blocked?'amber':failed?'error':''}" role="status">${failed?icon('info'):''}${esc(result.label)}</span>`;
  const detail=`${result.detail?`<p class="server-probe-detail error">${esc(result.detail)}</p>`:''}${renderServerSupport(support,probe,`${p.id}:${c.id}:${s.id}`,{esc})}`;
  const conflict=policyIssue(p,s);
  if(conflict)return {priority,toggle,ping:'',latency:'<small>Запрещён</small>',detail:'<p class="muted">'+esc(conflict)+'</p>',support,failed:false,retry:''};
  if(s.filtered)return {priority,toggle:'—',ping:'',latency:'<small>Исключён</small>',detail:'<p class="muted">Сервер исключён фильтром или источник отвязан.</p>'+detail,support,failed:false,retry:''};
  return {priority,toggle,ping,latency,detail,support,failed,retry};
}
function serverInspector(p,c){
  const s=c.servers?.[0];
  let body;
  if(c.kind==='file')body=`<h3>${esc(c.name)}</h3><p>${esc(c.filename||'Файл не выбран')}</p>${renderOpenVPNReadiness(getRuntime(p),daemonOnline&&daemonReady,{esc,icon})}`;
  else if(!s)body=serverCatalog(p,c);
  else if(c.servers.length>1)body=`<button class="button" data-action="select-source" data-profile="${esc(p.id)}" data-config="${esc(c.id)}">${serversLabel(c.servers.length)} ${icon('chevron')}</button>`;
  else {
    const row=serverControls(p,c,s);
    body=`<div class="inspector-name">${profileIcon(p)}<h3>${esc(s.name)}</h3><code class="server-type">${esc(protocolLabel(s))}</code>${row.toggle}</div>
      <div class="inspector-props">
      <div><span title="Чем больше число, тем выше приоритет">Приоритет</span>${row.priority}</div>
      <div>Задержка <div class="server-probe">${row.latency}${row.ping}</div></div></div>
      ${row.detail}
      <h3 class="caption">Параметры импорта</h3>${serverParameters(row.support)}`;
  }
  return `<aside class="server-inspector" data-render-key="source-${esc(c.id)}"><h3 class="caption">${c.kind==='file'?'Конфигурация':'Сервер'}</h3>${body}
    <a class="inspector-foot text-link" href="#profile/${esc(p.id)}/routing">Маршрутизация ${icon('external')}</a></aside>`;
}

const expandedServers=new Map();
function serverCatalog(p,c,archive=false) {
  const servers=c.servers||[],query=(serverSearch.get(c.id)||'').toLocaleLowerCase();
  const shown=servers.filter(s=>`${s.name} ${s.type} ${(s.sourceNames||[]).join(' ')}`.toLocaleLowerCase().includes(query));
  const included=servers.filter(s=>s.enabled&&!s.filtered).length;
  const error=archive?null:catalogErrors.get(c.id),refreshing=!archive&&isBusy('refresh',p.id,c.id);
  const staticKey=c.kind==='vless';
  const empty=archive?'Здесь появятся серверы из предыдущих версий конфигураций.':staticKey?'Замени VLESS-ключ, чтобы восстановить сервер.':refreshing?'Читаем подписку…':'Список ещё не загружен. Новые серверы будут включены с приоритетом 0.';
  return `<section class="server-catalog" data-render-key="servers-${esc(c.id)}" aria-label="${archive?'Архив профиля':'Серверы конфигурации'} ${esc(archive?p.name:c.name)}">
    ${error?`<div class="note amber" role="alert">${icon('info')}${esc(error)}${servers.length?' Предыдущий список сохранён.':''}</div>`:''}
    ${servers.length?`<div class="server-catalog-head">
      <label class="server-search">${icon('search')}<input class="input" id="server-search-${esc(c.id)}" data-server-search="${esc(c.id)}" type="search" value="${esc(serverSearch.get(c.id)||'')}" placeholder="Найти сервер по названию или типу" aria-label="Найти сервер в ${esc(c.name)}" autocomplete="off"></label>
      <span class="chip">${included} из ${servers.length} включено</span></div>
      <div class="server-table-scroll" data-server-scroll="${esc(c.id)}" tabindex="0" aria-label="Список серверов ${esc(c.name)}">
        <table class="server-table"><thead><tr>${['Сервер','Протокол','Приоритет','Задержка','Пинг','Включён'].map(title=>`<th scope="col">${title}</th>`).join('')}</tr></thead>
        <tbody>${shown.map(s=>serverRow(p,c,s,archive)).join('')||'<tr><td colspan="6"><div class="server-empty">По запросу ничего не найдено.</div></td></tr>'}</tbody></table></div>
        <div class="server-catalog-foot">${archive?'Если сервер вернётся в подписку, его настройки восстановятся. ':''}Чем больше число, тем выше приоритет. Выключенные серверы исключены из выбора. Настройки сохраняются автоматически.</div>`:
      `<div class="server-empty">${icon(archive?'clock':'layers')}<p>${empty}</p>${archive?'':`<button class="button small" data-action="${staticKey?'edit-vless':'load-servers'}" data-profile="${esc(p.id)}" data-config="${esc(c.id)}"${refreshing?' disabled':''}>${icon('refresh',refreshing?'spin':'')}${staticKey?'Заменить ключ':sourceConfigured(c)?'Загрузить серверы':'Вставить ссылку'}</button>`}</div>`}</section>`;
}
function serverParameters(support) {
  const values = new Map(support.parameters.map(({name,value})=>[name,value]));
  const names = new Set([...support.ignoredParameters,...support.unsupportedParameters,...values.keys()]);
  if(!names.size)return '<span class="muted">—</span>';
  return `<div class="unused-parameters" aria-label="Не применяются">${[...names].sort().map(name=>
    `<div><span>${esc(name)}</span> <code>${esc(values.get(name)||'скрыто')}</code></div>`).join('')}</div>`;
}
function serverRow(p,c,s,archive) {
  const row=serverControls(p,c,s,archive),open=expandedServers.get(c.id)===s.id;
  const id=`server-info-${esc(c.id)}-${esc(s.id)}`;
  return `<tr data-render-key="server-${esc(s.id)}" class="server-row${open?' selected':''}${s.enabled&&!s.filtered?'':' disabled'}">
    <td><button type="button" aria-label="Параметры · ${esc(s.name)}" aria-expanded="${open}" aria-controls="${id}" data-action="expand-server" data-profile="${esc(p.id)}" data-config="${esc(c.id)}" data-server="${esc(s.id)}" data-scope="${archive?'archive':'config'}">
      ${icon(open?'down':'chevron')}<span class="server-name" title="${esc(s.name)}">${esc(s.name)}</span></button>
      ${archive?`<small class="archive-source">${esc((s.sourceNames||[]).join(' · ')||'Предыдущая подписка')}</small>`:''}</td>
    <td><span class="server-type">${esc(protocolLabel(s))}</span></td>
    <td>${row.priority}</td><td>${row.latency}</td><td>${row.ping}</td><td>${row.toggle}</td>
    </tr>${open?`<tr id="${id}"><td colspan="6"><div class="server-details">
      <div><strong>${esc(s.name)}</strong>${row.detail}${row.retry}</div><div><h3 class="caption">Параметры импорта</h3>${serverParameters(row.support)}</div></div></td></tr>`:''}`;
}
function newRouteDraft(routing,tab='proxy') {
  return {tab,values:Object.fromEntries(ruleGroups.map(([k])=>[k,(routing[k]||[]).join('\n')])),
    geo:Object.fromEntries(ruleGroups.map(([k])=>[k,[...(routing.geo?.[k]||[])]]))};
}
function routeDraft(p) {
  if(!routeDrafts.has(p.id))routeDrafts.set(p.id,newRouteDraft(p.customRouting||p.routing,p.type==='direct'?'block':'proxy'));
  return routeDrafts.get(p.id);
}
function editorDraft(element) {
  if(element.closest('.routing-preset'))return routingEdits.get(currentRoute.id);
  const p=findProfile(element.dataset.profile);
  return p&&routeDraft(p);
}
function routeSource(p) {
  return routingSources.get(p.id)||{linked:!!p.routingProfileId,id:p.routingProfileId||''};
}
function routingTab(p) {
  const source=routeSource(p),busy=savingConnections.has(p.id);
  const saved=p.routingProfileId?findRouting(p.routingProfileId)?.name||'Сохранённый набор':'Кастомный';
  const modes=[['custom','edit','Кастомный'],['linked','routing','Из профиля']];
  const same=source.linked&&!!source.id&&source.id===p.routingProfileId;
  return `<div class="routing-layout"><div class="route-source">
    <div class="segmented" role="group" aria-label="Источник правил">
    ${modes.map(([key,symbol,title])=>{
      const selected=source.linked===(key==='linked');
      return `<button type="button" data-action="route-source" data-render-key="mode-${key}" data-mode="${key}" data-profile="${esc(p.id)}"
        class="${selected?'active':''}" aria-pressed="${selected}"${busy?' disabled':''}>${icon(symbol)}${title}</button>`;
    }).join('')}</div>
    <span class="source-status" aria-live="polite" title="${busy?'Сохраняем…':'Сохранено · '+esc(saved)}">${busy?'Сохраняем…':`${same?icon('check')+'Сохранено':'Сохранено · '}<strong${same?' class="screen-reader-only"':''}>${esc(saved)}</strong>`}</span>
  </div>${source.linked?linkedRoutingTab(p,source,busy):routingRules(p)}</div>`;
}
function linkedRoutingTab(p,source,busy) {
  const items=routingCatalog?.profiles||[], selected=findRouting(source.id);
  const general=p.type==='direct';
  const missing=source.id&&routingCatalog&&!selected;
  const info=general?'«Общий» использует только блокировки. Остальной трафик проходит напрямую.':
    'Изменения выбранного профиля будут обновлять эти правила. Кастомные правила сохранятся отдельно.';
  const groups=general?ruleGroups.slice(2):ruleGroups;
  const preview=selected?groups.map(([key,symbol,label])=>{
    const rules=selected.routing[key];
    const geo=selected.routing.geo[key].map(id=>state.geoCatalog.find(g=>g.id===id));
    const count=rules.length+geo.length;
    const entries=[...rules.map(rule=>`<code>${esc(rule)}</code>`),...geo.map(g=>g?`<code>${esc(g.kind)}:${esc(g.code)}</code>`:'<span class="runtime-error">Набор не найден</span>')];
    return `<section class="linked-group"><h3>${icon(symbol)}${label} <small>${count}</small></h3>
      <div>${entries.slice(0,4).join('')||'<span class="muted">Нет правил</span>'}
      ${count>4?`<details data-render-key="rules-${esc(selected.id)}-${key}"><summary><span>Ещё ${count-4}</span><span>Свернуть</span> ${icon('down')}</summary>${entries.slice(4).join('')}</details>`:''}</div></section>`;
  }).join(''):'';
  return `<section class="route-editor linked-routing">
    <h2>Профиль маршрутизации</h2><p>${general?info:`Выбранные правила действуют во всех конфигурациях профиля «${esc(p.name)}».`}</p>
    ${routingLoadError?'<div class="runtime-error">Не удалось загрузить профили. <button class="text-link" data-action="retry-routing">Повторить</button></div>':''}
    ${missing?'<p class="runtime-error">Выбранный профиль не найден. Сохранённые правила останутся в силе до смены источника.</p>':''}
    <fieldset class="assignment" aria-label="Выбери один профиль" ${busy?'disabled':''}>
      ${items.map(item=>`<div class="choice${selected===item?' selected':''}">
        <label><input type="radio" name="routing-source" data-profile="${esc(p.id)}" value="${esc(item.id)}"${selected===item?' checked':''}>
        ${routeIcon(item)}<strong>${esc(item.name)}</strong><small>${rulesLabel(countRules(item))}</small></label>
        <a class="text-link" data-action="edit-rules" data-profile="${esc(p.id)}" href="#routing/${esc(item.id)}">К правилам ${icon('external')}</a>
      </div>`).join('')||(!routingCatalog?'Загрузка…':`<a class="text-link" data-action="edit-rules" data-profile="${esc(p.id)}" href="#routing/new">${icon('plus')}Создать профиль маршрутизации</a>`)}
    </fieldset>
    ${selected?`<details class="assignment-preview" data-render-key="preview-${esc(selected.id)}"><summary>${icon('eye')} Просмотреть правила · ${rulesLabel(countRules(selected))}</summary>${preview}</details>`:''}
    ${general?'':`<div class="assignment-order">${icon('order')} Порядок проверки ${ruleOrder()}</div><p class="assignment-hint">«Игнор» передаёт проверку следующему профилю.<br>Блокировка останавливает обработку запроса.</p>`}
    <div class="editor-foot">
      <small title="${info}">${icon('link')}Сейчас используется «${p.routingProfileId?esc(findRouting(p.routingProfileId)?.name||'Сохранённый набор'):'Кастомный'}»</small>
      <div class="actions"><button class="text-link" data-action="undo-assignment" data-profile="${esc(p.id)}"${busy?' disabled':''}>Отмена</button>
      <button class="button primary" data-action="save-routes" data-profile="${esc(p.id)}"${!selected||busy||savingRouting?' disabled':''}>${icon('check')}Применить</button></div>
    </div></section>
    ${p.type==='openvpn'?renderOpenVPNRoutes(p,configFacts,getRuntime(p),daemonOnline&&daemonReady,{esc,icon,timeLabel:workRouteTimeLabel}):''}`;
}
function accessContext(p) {return daemonOnline&&(p.type==='direct'||getRuntime(p).status==='on');}
function accessResult(p,item) {
  const result=accessResults.get(probeKey(p.id,item.id));
  return result&&(!result.url||result.url===item.url)?result:null;
}
function accessFlag(result) {
  const status=result?.status||'unknown';
  const labels={unknown:'Не проверено',checking:'Проверяем',available:'Доступен',partial:'Частично',unverified:'Не удалось проверить видео',error:'Недоступен',stale:'Проверка устарела'};
  return `<span class="access-state ${status}" role="status">${icon(status==='available'?'checkCircle':status==='checking'?'refresh':'info',status==='checking'?'spin':'')}${labels[status]}</span>`;
}
const policyLabels={required:'Обязательный',preferred:'Желательный',diagnostic:'Диагностический'};
let serviceCatalog=/* embedded service catalog */ null;
let browserBusy='',catalogBusy=false,routePreview=null;
const browserChecks=new Map();
function serviceFor(item){return serviceCatalog?.services?.find(s=>s.id===item.service);}
function checkDraft(p){return accessDrafts.get(p.id)||{id:'',url:'',mode:'required',service:''};}
function routeLabel(p,step) {
  if(step.Route==='block')return 'Заблокирован';
  if(step.Route==='direct')return 'Напрямую';
  if(step.Route==='ignore')return 'Напрямую · исключение';
  return findProfile(step.Profile)?.name||'';
}
function eligibleDomains(p,results){
  if(p.type==='direct'||p.type==='bypass')return [];
  return [...new Set(results.flatMap(x=>x?.steps||[]).filter(x=>x.Route==='direct'&&
    /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(x.Host)&&!(p.routing.proxy||[]).includes('domain:'+x.Host)).map(x=>x.Host))];
}
async function addServiceRoutes(p) {
  const preview=routePreview;
  if(!preview||preview.id!==p.id||savingRouting||pendingSaves)return;
  const hosts=eligibleDomains(p,p.accessChecks.map(item=>accessResult(p,item)));
  if(preview.revision!==daemonRevision||preview.hosts.some(h=>!hosts.includes(h))) {
    routePreview=null;render();return toast('Маршруты изменились. Проверь сайты ещё раз.',true);
  }
  if(window.hvpnHasDrafts())return toast('Сначала сохрани правки маршрутизации.',true);
  const linked=p.routingProfileId&&findRouting(p.routingProfileId);
  if(p.routingProfileId&&!linked)return toast('Набор правил недоступен.',true);
  const draft=newRouteDraft(linked?linked.routing:p.routing);
  draft.values.proxy+='\n'+preview.hosts.map(host=>'domain:'+host).join('\n');
  const routing=collectRules(draft);
  if(!routing)return;
  savingRouting=true;
  try{
    const next=normalizeState(state);
    if(linked){
      const request=JSON.stringify({revision:routingCatalog.revision,profile:{id:linked.id,name:linked.name,routing}});
      routingCatalog=JSON.parse(await routingStore.postMessage(request));
      routingEdits.delete(linked.id);
    }
    for(const profile of next.profiles)if(profile.id===p.id||linked&&profile.routingProfileId===linked.id){
      profile.routing=routing;
      if(!linked)routeDrafts.delete(profile.id);
    }
    if(await persist(next)){
      routePreview=null;
      toast('Маршруты сохранены. Повторно проверяем доступ.');
      await command('check-access-all',p.id);
    }
  }catch{toast('Не удалось применить правила. Проверь набор маршрутизации.',true);}
  finally{savingRouting=false;render();}
}
async function browserDiagnostic(p,id){
  if(browserBusy)return;
  const key=probeKey(p.id,id);
  browserBusy=key;browserChecks.delete(key);render();
  try{
    const {ticket}=await api('/api/hvpn/browser-diagnostic',{profileId:p.id,checkId:id});
    browserChecks.set(key,await window.webkit.messageHandlers.hvpnBrowser.postMessage(ticket));
  }catch(e){browserChecks.set(key,e.status?e.message:'Браузерная проверка недоступна.');}
  finally{
    try{await api('/api/hvpn/close-diagnostic',{profileId:p.id});}catch{}
    browserBusy='';render();
  }
}
async function refreshServiceCatalog(p){
  if(catalogBusy)return;
  catalogBusy=true;render();
  try{
    const data=await api('/api/hvpn/refresh-services',{profileId:p.id});
    serviceCatalog=data.catalog;
    toast('Каталог проверок актуален · версия '+serviceCatalog.revision);
  }catch(e){toast(e.message,true);}
  finally{catalogBusy=false;render();}
}
function accessTab(p){
  const checks=p.accessChecks||[],draft=checkDraft(p),context=accessContext(p);
  const results=checks.map(item=>accessResult(p,item)),hosts=eligibleDomains(p,results);
  const preview=routePreview?.id===p.id?routePreview:null;
  const selected=serviceFor(draft);
  const choices=(serviceCatalog?.services||[]).map(s=>'<option value="'+esc(s.id)+'" '+(draft.service===s.id?'selected':'')+'>'+esc(s.name)+'</option>').join('');
  const modes=Object.entries(policyLabels).map(([k,v])=>'<option value="'+k+'" '+((draft.mode||'required')===k?'selected':'')+'>'+v+'</option>').join('');
  const rows=checks.map((item,i)=>{
    const r=results[i],key=probeKey(p.id,item.id);
    const service=serviceFor(item),target=service?.url||item.url;
    const attrs=`data-profile="${esc(p.id)}" data-check="${esc(item.id)}"`;
    const different=r?.steps?.some(s=>s.Route && (s.Route==='block'||s.Profile!==p.id));
    const steps=(r?.steps||[]).map(s=>{
      const path=routeLabel(p,s),mismatch=(path&&s.Profile!==p.id)||s.Route==='block';
      return `<div class="service-step ${s.State}">
        <span>${esc(s.Label)}</span><span>${esc(s.Host)}${path?`<small class="${mismatch?'check-warn':'muted'}">${esc(path)}</small>`:''}</span>
        <span>${s.Status?'HTTP '+s.Status+' · ':''}${s.Host||s.MS?s.MS+' мс':''}${s.Note?`<small>${esc(s.Note)}</small>`:''}</span></div>`;
    }).join('');
    return `<article class="service-check">
      <div class="service-head"><div class="service-name"><strong>${esc(service?.name||target)}</strong>
         <small>${esc(policyLabels[item.mode||'required'])}${r?.checkedAt?' · '+timeLabel(r.checkedAt):''}</small></div>
       ${accessFlag(r)}${different?'<small class="check-warn">Маршрут отличается</small>':''}
       <div class="actions">
         <button class="button small" ${attrs} data-action="check-access" ${!context||r?.status==='checking'?'disabled':''}>${icon('activity')}Проверить</button>
         <button class="icon-button" ${attrs} data-action="edit-access-site" aria-label="Изменить проверку">${icon('edit')}</button>
         <button class="icon-button" ${attrs} data-action="remove-access-site" aria-label="Удалить проверку">${icon('trash')}</button>
       </div>
      </div>
      ${steps?`<details class="service-detail" id="health-${esc(item.id)}" ${different||['error','partial','unverified'].includes(r.status)?'open':''}><summary>Результаты и маршруты</summary>${steps}</details>`:r?.error?`<p class="runtime-error">${esc(r.error)}</p>`:''}
      ${!['direct','bypass'].includes(p.type)&&target.startsWith('https://')?`<button class="text-link" data-action="browser-diagnostic" ${attrs} ${!context||browserBusy?'disabled':''}>${icon('globe')}${browserBusy===key?'Открываем в изолированном браузере…':'Проверить в браузере'}</button>` : ''}
      ${browserChecks.has(key)?`<p class="form-note">${esc(browserChecks.get(key))}</p>`:''}
    </article>`;
  }).join('');
  return `<section class="panel access-panel">
    <div class="panel-head"><div><h2>Проверка доступа</h2><p>Запросы идут через «${esc(p.name)}». Под доменами указан маршрут обычного трафика.</p></div>
    ${checks.length?`<button class="button" data-action="check-access-all" data-profile="${esc(p.id)}" ${!context||results.some(x=>x?.status==='checking')?'disabled':''}>${icon('activity')}Проверить все</button>`:''}</div>
    <form id="access-form" class="service-form" data-profile="${esc(p.id)}">
      <label class="field"><span>Сервис</span><select data-service-choice="${esc(p.id)}"><option value="">Свой адрес</option>${choices}</select></label>
      <label class="field"><span>При выборе сервера</span><select data-service-mode="${esc(p.id)}">${modes}</select></label>
      ${!selected?`<input class="input" id="access-url-${esc(p.id)}" data-access-url="${esc(p.id)}" type="url" name="url" aria-label="Адрес сайта" value="${esc(draft.url)}" placeholder="https://example.org/" maxlength="2048" required autocomplete="off">`:''}
      <div class="actions">${draft.id?`<button class="button ghost" data-action="cancel-access-edit" data-profile="${esc(p.id)}" type="button">Отмена</button>`:''}
      <button class="button primary" type="submit">${icon(draft.id?'check':'plus')}${draft.id?'Сохранить':'Добавить'}</button></div>
      <div class="form-error" id="access-error" role="alert"></div>
    </form>
    <p class="form-note">${p.type!=='subscription'?'В этом профиле проверки используются для диагностики.':draft.mode==='preferred'?'Предпочитаем серверы, где доступен этот сервис.':draft.mode==='diagnostic'?'Результат не влияет на выбор сервера.':'Нужен результат «Доступен». При повторном сбое исключаем сервер на 15 минут.'} ${!context?'Для запуска подключи профиль.':''}</p>
    ${rows}
    ${hosts.length&&!preview?`<button class="button" data-action="preview-service-routes" data-profile="${esc(p.id)}">Добавить недостающие маршруты · ${hosts.length}</button>`:''}
    ${preview?`<div class="service-preview"><strong>Направить через профиль</strong>
      ${preview.hosts.map(h=>'<code>domain:'+esc(h)+'</code>').join('')}
      <p class="form-note">${p.routingProfileId?'Изменится общий набор для профилей '+esc(linkedProfiles(p.routingProfileId).map(v=>v.name).join(', ')):'Правила будут добавлены только в этот профиль.'} Блокировки и исключения сохранятся.</p>
      <div class="actions"><button class="button" data-action="cancel-service-routes">Отмена</button><button class="button primary" data-profile="${esc(p.id)}" data-action="apply-service-routes">Применить</button></div></div>`:''}
    <div class="service-foot"><span>Каталог проверок · ${serviceCatalog?.revision||1}</span><button class="text-link" data-profile="${esc(p.id)}" data-action="refresh-services" ${catalogBusy?'disabled':''}>${icon('refresh')}${catalogBusy?'Обновляем…':'Обновить каталог'}</button></div>
    </section>`;
}
async function saveAccessSite(form) {
  const p=findProfile(form.dataset.profile);if(!p)return;
  const draft=checkDraft(p),url=normalizeAccessUrl(serviceFor(draft)?.url||String(new FormData(form).get('url')||''));
  const error=message=>{document.getElementById('access-error').textContent=message;};
  if(!url)return error('Укажи корректный HTTP/HTTPS-адрес без логина, пароля, параметров запроса и фрагмента.');
  p.accessChecks||=[];
  if(p.accessChecks.some(x=>x.id!==draft.id&&x.url===url))return error('Этот сайт уже есть в списке.');
  if(!draft.id&&p.accessChecks.length>=50)return error('Можно добавить до 50 сайтов в профиль.');
  const item={id:draft.id||createId('check'),url,mode:draft.mode||'required',service:draft.service||''},index=p.accessChecks.findIndex(x=>x.id===item.id);
  if(index>=0)p.accessChecks[index]=item;else p.accessChecks.push(item);
  browserChecks.delete(probeKey(p.id,item.id));accessResults.delete(probeKey(p.id,item.id));if(await persist()){accessDrafts.delete(p.id);render();toast('Сайт сохранён для проверки доступа.');}
}
// WebKit owns text, selection, clipboard, composition and undo. Only paint
// visible lines beneath the transparent glyphs, even for a large paste.
let mounted;
function rememberEditor(){
  if(!mounted?.input.offsetWidth)return;
  const {input,draft,tab}=mounted;
  (draft.positions??={})[tab]=[input.scrollTop,input.scrollLeft,input.selectionStart,input.selectionEnd];
}
function paintEditor(input){
  if(input!==mounted?.input)return;
  const surface=input.parentElement;
  const text=input.value, lines=text.split('\n');
  const lineHeight=parseFloat(getComputedStyle(input).lineHeight);
  const caret=input.selectionDirection==='backward'?input.selectionStart:input.selectionEnd;
  const active=text.slice(0,caret).split('\n').length-1;
  const start=Math.max(0,Math.floor(input.scrollTop/lineHeight)-1);
  const end=Math.min(lines.length,start+Math.ceil(input.clientHeight/lineHeight)+3);
  const mirror=surface.querySelector('.code-lines');
  mirror.style.transform=`translateY(${start*lineHeight-input.scrollTop}px)`;
  mirror.innerHTML=lines.slice(start,end).map((line,i)=>{
    const prefix=/^(\s*[a-zA-Z_]+:)/.exec(line)?.[1]||'';
    return `<div class="code-row${i+start===active?' current':''}"><span>${start+i+1}</span><div><span style="transform:translateX(${-input.scrollLeft}px)"><b>${esc(prefix)}</b>${esc(line.slice(prefix.length))}</span></div></div>`;
  }).join('');
  const editor=surface.closest('.route-editor');
  const first=Math.min(lines.length,Math.floor(input.scrollTop/lineHeight)+1);
  editor.querySelector('.line-position').textContent=`Строка ${active+1}`;
  editor.querySelector('.line-range').textContent=text ? `${first}–${Math.min(lines.length, first+Math.floor(input.clientHeight/lineHeight)-1)} / ${lines.length}` : '0';
  surface.classList.toggle('blank',!text);
}
const editorSize=new ResizeObserver(()=>{if(mounted)paintEditor(mounted.input);});
function mountEditor(){
  const input=document.getElementById('route-input');
  if(!input?.offsetWidth){editorSize.disconnect();mounted=null;return;}
  const tab=input.dataset.tab,draft=editorDraft(input);
  if(mounted?.input!==input){
    editorSize.disconnect();
    input.onscroll=()=>paintEditor(input);
    editorSize.observe(input);
  }
  if(mounted?.input!==input||mounted.tab!==tab||mounted.draft!==draft){
    const [top,left,start,end]=draft.positions?.[tab]||[0,0,0,0];
    input.setSelectionRange(start,end);
    input.scrollTop=top;input.scrollLeft=left;
  }
  mounted={input,tab,draft};
  paintEditor(input);
}
document.addEventListener('selectionchange',()=>{
  if(mounted && document.activeElement===mounted.input)paintEditor(mounted.input);
});
function draftChanged(draft,routing={}){
  return ruleGroups.some(([key])=>draft.values[key] !== (routing[key]||[]).join('\n') ||
    JSON.stringify(draft.geo[key])!==JSON.stringify(routing.geo?.[key]||[]));
}
window.hvpnHasDrafts=()=>{
  for(const [id,draft] of routingEdits){
    const original=findRouting(id);
    if(draft.name!==(original?.name||'')||draftChanged(draft,original?.routing))return true;
  }
  for(const [id,draft] of routeDrafts){
    const p=findProfile(id);
    if(p&&draftChanged(draft,p.customRouting||p.routing))return true;
  }
  return [...routingSources].some(([id,source])=>{
    const p=findProfile(id);
    return p && (source.linked!==!!p.routingProfileId || (source.linked && source.id!==p.routingProfileId));
  });
};
function ruleOrder(){
  return `<div class="rule-order">${[...ruleGroups].reverse().map(([, ,label],i)=>`<span><code>0${i+1}</code>${label}</span>`).join(icon('chevron'))}</div>`;
}
function ruleHelp(){
  modal.innerHTML=`${modalHeader('Как работают правила','')}
    <div class="modal-body rule-help">
      <div class="help-item">Домен и поддомены <code>domain_suffix:example.com</code></div>
      <div class="help-item">Для всего трафика добавь <code>0.0.0.0/0</code> и <code>::/0</code> в «Через профиль». Исключения задай в «Игнор».</div>
      <div class="help-item">Точный домен <code>domain:example.com</code></div>
      <div class="help-item">IP или подсеть <code>10.0.0.0/8</code></div>
      <h3 class="caption">Порядок проверки</h3>${ruleOrder()}
      <p>Явная блокировка останавливает обработку. При «Игноре» или отсутствии совпадения проверяется следующий профиль. Если выбранный туннель подключается или дал сбой, его трафик блокируется.</p>
      <p>«Общий» проверяет только блокировки. Остальной трафик идёт напрямую. Если имя неизвестно из DNS или SNI, добавь IP или подсеть.</p>
    </div><div class="modal-foot"><button class="button primary" data-action="close-modal">Понятно</button></div>`;
  openModal();
}
function routeHeader(draft){
  const linked=linkedProfiles(draft.id);
  const note=linked.length?`Изменения затронут ${linked.length===1?'подключение':'подключения'} ${linked.map(p=>esc(p.name)).join(', ')}.`:
    'Набор можно назначить в профиле подключения.';
  return `<header class="preset-head"><div>
    ${assignmentReturn?.route===currentRoute.id&&findProfile(assignmentReturn.id)?`<a class="back-link" href="#profile/${esc(assignmentReturn.id)}/routing">${icon('back')}${esc(findProfile(assignmentReturn.id).name)}</a><br>`:''}
    <label class="preset-name" data-name="${esc(draft.name)||'Новый профиль'}">
      <input type="text" aria-label="Название профиля" id="routing-name" value="${esc(draft.name)}" placeholder="Новый профиль" maxlength="100" required autocomplete="off">${icon('edit')}
    </label><p>${note}</p></div>
    <div class="actions">${findRouting(draft.id)?'<button class="icon-button" aria-label="Удалить набор правил" title="Удалить набор правил" data-action="delete-routing-profile">'+icon('trash')+'</button>':''}
      <button class="button" data-action="cancel-routing">Отмена</button>
      <button class="button primary" data-action="save-routing-profile">${icon('check')}${savingRouting?'Сохраняем…':'Сохранить'}</button></div>
  </header>`;
}
const defaultRoutes=['0.0.0.0/0','::/0'];
function defaultRouteValue(line) {
  return line.trim().replace(/^ip_cidr:/,'');
}
function hasDefaultRoutes(value) {
  const rules=new Set(value.split('\n').map(defaultRouteValue));
  return defaultRoutes.every(route=>rules.has(route));
}
function toggleDefaultRoutes(value,enabled) {
  const lines=value.split('\n');
  if(!enabled)return lines.filter(line=>!defaultRoutes.includes(defaultRouteValue(line))).join('\n');
  const existing=new Set(lines.map(defaultRouteValue));
  return [value,...defaultRoutes.filter(route=>!existing.has(route))].filter(Boolean).join('\n');
}
function routingRules(p,draft=routeDraft(p)) {
  const standalone=!p,general=p?.type==='direct',tab=general?'block':draft.tab;
  const choices=general?ruleGroups.slice(2):ruleGroups;
  const selected=new Set(draft.geo[tab]);
  const target=standalone?'':`data-profile="${esc(p.id)}"`;
  const label=choices.find(x=>x[0]===tab)[2];
  const foot=standalone?`<span class="order-caption caption">Порядок проверки</span>${ruleOrder()}`:
    `<div class="editor-foot"><small>${general?'Только блокировки':profileSource(p)+' · общие правила'}</small><button class="button primary" data-action="save-routes" ${target}>${icon('check')}Сохранить правила</button></div>`;
  return `<fieldset class="route-editor${standalone?' routing-preset':''}${draft.expanded?' enlarged':''}"${(standalone?savingRouting:savingConnections.has(p.id))?' disabled':''}>
    ${standalone?routeHeader(draft):''}
    <div class="rule-fields">
      <div class="code-column">
        <section class="code-editor">
          <header>${icon('code')}Домены и IP-адреса
            <label for="route-input">Править текст ${icon('edit')}</label>
            <button type="button" class="icon-button" data-action="expand-editor" ${target} aria-pressed="${!!draft.expanded}" aria-label="${draft.expanded?'Вернуть панели':'Развернуть редактор'}">${icon(draft.expanded?'close':'expand')}</button>
          </header>
          <div class="code-area" data-render-key="area-${tab}">
            <div class="code-lines" aria-hidden="true" data-editor-mirror></div>
            <div class="no-lines" aria-hidden="true">${icon('file')}<strong>Пока нет правил</strong>Добавь домены или IP-адреса по одному в строке.</div>
            <textarea id="route-input" ${target} aria-label="Домены и IP-адреса · ${label}" data-tab="${tab}" spellcheck="false" autocorrect="off" autocapitalize="none" autocomplete="off" wrap="off" maxlength="100000">
${esc(draft.values[tab])}</textarea>
          </div>
          <footer>По одному домену, IP-адресу или подсети в строке <span class="line-range"></span></footer>
        </section>
        ${foot}
        <div class="editor-status"><span class="line-position"></span>${label}</div>
      </div>
      <aside class="rule-inspector">
        <h3 class="caption">Действие</h3>
        <div class="rule-actions" role="tablist" aria-orientation="vertical" aria-label="Действие правила">
        ${choices.map(([key,i,title])=>`<button type="button" role="tab" aria-selected="${tab===key}" data-render-key="category-${key}" data-action="route-tab" ${target} data-tab="${key}">${icon(i)}${title}<small>${parseRules(draft.values[key]).length+draft.geo[key].length}</small></button>`).join('')}</div>
        ${tab==='proxy'?`<label class="geo-choice"><input type="checkbox" data-all-routes ${hasDefaultRoutes(draft.values.proxy)?'checked':''}><span><strong>Весь трафик</strong><small>Кроме правил «Игнор» и блокировок</small></span></label>`:''}
        <div class="geo-top"><h3>GeoSite / GeoIP</h3><a class="text-link" href="#geodata" data-action="open-catalog" ${target} aria-label="Открыть каталог"><span>Каталог</span> ${icon('external')}</a></div>
        <div class="geo-choices">${state.geoCatalog.map(g=>`<label class="geo-choice"><input type="checkbox" id="geo-choice-${esc(standalone?draft.id:p.id)}-${tab}-${esc(g.id)}" data-geo-choice="${esc(g.id)}" ${target} data-tab="${tab}"${selected.has(g.id)?' checked':''}><span><strong>${esc(g.name)}</strong><code>${esc(g.kind)}:${esc(g.code)}</code></span></label>`).join('')||'<p class="muted">Добавь набор в каталоге.</p>'}</div>
        <button class="text-link inspector-foot" data-action="rule-help">Справка ${icon('external')}</button>
      </aside>
    </div>
  </fieldset>${p?.type==='openvpn'?renderOpenVPNRoutes(p,configFacts,getRuntime(p),daemonOnline&&daemonReady,{esc,icon,timeLabel:workRouteTimeLabel}):''}`;
}

const protocolRegistry=(/* embedded protocols */ []).filter(x=>!x.Separate);
function protocolFields(p,d){
  if(p.type!=='subscription')return '';
  const [mode,raw='']=(d.protocolPolicy||'auto').split(':');
  const ranks=new Map();
  raw.split(';').forEach((row,i)=>row.split(',').forEach(k=>ranks.set(k,i+1)));
  const choice=(value,label,sel)=>'<option value="'+esc(value)+'" '+(sel?'selected':'')+'>'+esc(label)+'</option>';
  const list=protocolRegistry.map(x=>choice(x.ID,x.Name,x.ID===raw)).join('');
  const rows=protocolRegistry.map(x=>'<label class="field"><span>'+esc(x.Name)+'</span><select class="input" data-rank="'+x.ID+'">'+choice('0','Исключить',!ranks.has(x.ID))+protocolRegistry.map((_,i)=>choice(String(i+1),'Группа '+(i+1),ranks.get(x.ID)===i+1)).join('')+'</select></label>').join('');
  return '<div class="settings-divider"></div><h3>Протоколы</h3><label class="field"><span>Выбор сервера</span><select class="input" data-mode-policy>'+choice('auto','Автоматически',mode==='auto')+choice('priority','По приоритету',mode==='priority')+choice('only','Только один протокол',mode==='only')+'</select></label>'+
    (mode==='only'?'<label class="field"><span>Разрешённый протокол</span><select class="input" data-only-policy>'+choice('','Выберите протокол',!raw)+list+'</select></label>':
     mode==='priority'?'<p>Сначала группа 1. Внутри группы действуют приоритеты серверов.</p><div class="field-grid">'+rows+'</div>':'');
}
function editProtocolPolicy(input){
  if(!input.matches('[data-mode-policy],[data-only-policy],[data-rank]'))return false;
  const form=input.form,d=settingsDraft(findProfile(form.dataset.profile));
  if(input.hasAttribute('data-mode-policy')){
    d.protocolPolicy=input.value==='auto'?'':input.value+':';render();
    document.querySelector('[data-mode-policy]')?.focus();
  }else if(input.hasAttribute('data-only-policy'))d.protocolPolicy='only:'+input.value;
  else{
    const groups=new Map();
    form.querySelectorAll('[data-rank]').forEach(e=>{const rank=Number(e.value);if(rank){if(!groups.has(rank))groups.set(rank,[]);groups.get(rank).push(e.dataset.rank)}});
    d.protocolPolicy='priority:'+Array.from(groups.keys()).sort((a,b)=>a-b).map(k=>groups.get(k).join(',')).join(';');
  }
  return true;
}
function settingsDraft(p) {
  if (!settingsDrafts.has(p.id)) settingsDrafts.set(p.id,{protocolPolicy:p.protocolPolicy||"",name:p.name,icon:p.icon||'',description:p.description,authMode:p.authMode,networkFilters:[...(p.networkFilters||[])],autoConnect:p.autoConnect===true,username:p.username||'',password:credentials.get(p.id)?.password||''});
  return settingsDrafts.get(p.id);
}
function iconPicker(p, draft) {
  const fallback = typeIcon(p.type);
  const selected = profileIconId(draft.icon) || fallback;
  const options = Object.entries(PROFILE_ICONS).map(([id, {label}]) => {
    const title = id === fallback ? label + ' (по умолчанию)' : label;
    return `<label class="icon-choice" title="${esc(title)}">
      <input type="radio" id="profile-icon-${id}" name="icon" value="${id === fallback ? '' : id}"
        aria-label="${esc(title)}"${id === selected ? ' checked' : ''}>
      <span>${icon(id)}</span>
    </label>`;
  });
  return `<div class="icon-picker ${p.type}">
    <div class="field-label"><span id="icon-picker-label">Иконка профиля <span class="icon-selection">· ${esc(PROFILE_ICONS[selected].label)}</span></span>
      <button type="button" class="text-link" data-action="reset-icon"${selected === fallback ? ' disabled' : ''}>${icon('refresh')}По умолчанию</button>
    </div>
    <div class="icon-options" role="radiogroup" aria-labelledby="icon-picker-label">${options.join('')}</div>
  </div>`;
}
const networkTraits = [
  ['ssid','Название Wi-Fi (SSID)'],['mac','MAC-адрес шлюза'],
  ['gateway','IP шлюза и подсеть'],['certificate','SHA-256 сертификата роутера']
];
function traitValue(n,key) {
  return key==='gateway' && n.gateway ? n.gateway+' · '+n.subnet : n[key]||'';
}
function sameNetwork(a,b) {
  return networkTraits.every(([key])=>traitValue(a,key)===traitValue(b,key));
}
function networkSummary(n) {
  return networkTraits.map(([key])=>traitValue(n,key)).filter(Boolean).join(' · ');
}
function knownNetworksPage() {
  const nets=state.knownNetworks||[];
  return `<div class="heading"><h1>Знакомые сети</h1>
    <button class="button primary" data-action="add-network" ${pendingSaves?'disabled':''}>${icon('plus')}Добавить текущую</button></div>
    <section class="panel settings-panel"><p>Выбери признаки сети, затем укажи в настройках профиля, где он должен подключаться.</p>
    ${nets.length?nets.map((n,i)=>{
      const users=state.profiles.filter(p=>p.networkFilters?.some(f=>sameNetwork(n,f)));
      return `<div class="settings-divider"></div><div class="editor-foot"><h3>${esc(n.name)}</h3>
        <button class="button" data-action="remove-network" data-index="${i}" ${users.length||pendingSaves?'disabled':''}>${icon('trash')}Удалить</button></div>
        ${networkTraits.filter(([k])=>n[k]).map(([k,label])=>`<p style="overflow-wrap:anywhere">${label} · ${esc(traitValue(n,k))}</p>`).join('')}
        ${users.length?`<small>Для удаления сначала сними фильтр в профилях · ${users.map(p=>`<a href="#profile/${esc(p.id)}/settings">${esc(p.name)}</a>`).join(', ')}</small>`:''}`;
    }).join(''):'<p class="auto-connect-help">Пока нет знакомых сетей.</p>'}</section>`;
}
async function addNetwork(button,allowSSID=false) {
  button.disabled=true;
  const previous=modal.querySelector('#network-name')?.value;
  try {
    const {network:n}=await api('/api/hvpn/current-network',{allowSSID});
    if(!button.isConnected && (allowSSID || currentRoute.tab!=='known'))return;
    if(!n)throw new Error('Служба не вернула данные сети.');
    modalDraft={mode:'network'};
    modal.innerHTML=modalHeader('Добавить текущую сеть','Для совпадения нужны все отмеченные признаки. SSID и адреса могут повторяться в разных сетях.')+
      `<form class="modal-form"><div class="modal-body">
      <label class="field"><span>Название сети</span><input id="network-name" class="input" required maxlength="80" name="title" value="${esc(previous??n.ssid??'')}" placeholder="Например, Офис"></label>
      ${networkTraits.map(([k,label])=>`<label class="auto-connect-setting"><span><strong>${label}</strong>
        <small style="overflow-wrap:anywhere">${esc(traitValue(n,k)||'Недоступно')}</small></span>
        <input type="checkbox" role="switch" name="${k}" ${!n[k]?'disabled':k==='gateway'||k==='certificate'?'checked':''}></label>`).join('')}
      ${!n.ssid?'<small>Для SSID подключись к Wi-Fi и разреши геолокацию Hubble в macOS.</small><button type="button" class="button" data-action="request-ssid">Запросить доступ и обновить</button>':''}
      <div role="alert" class="form-error"></div></div><div class="modal-foot">
      <button type="button" class="button" data-action="close-modal">Отмена</button>
      <button class="button primary" type="submit">Добавить</button></div></form>`;
    const form=modal.querySelector('form');
    form.onsubmit=async event=>{
      event.preventDefault();
      const data=new FormData(form),item={name:data.get('title').trim()};
      const error=message=>form.querySelector('[role=alert]').textContent=message;
      for(const [k] of networkTraits)if(data.has(k))item[k]=n[k];
      if(item.gateway)item.subnet=n.subnet;
      if(!item.name||Object.keys(item).length===1)return error('Укажи название и выбери хотя бы один признак.');
      const nets=state.knownNetworks||[];
      if(nets.some(net=>sameNetwork(net,item)))return error('Сеть с такими признаками уже есть.');
      if(nets.some(net=>net.name===item.name))return error('Выбери другое название.');
      const submit=form.querySelector('[type=submit]');
      submit.disabled=true;
      if(await persist({...state,knownNetworks:[...nets,item]})){if(form.isConnected)closeModal();}
      else error('Сеть не сохранена. Проверь связь со службой.');
      submit.disabled=false;
    };
    openModal();
  } catch(error){toast(error.message,true);}
  finally{button.disabled=false;}
}
function networkFields(p,d) {
  return `<div class="settings-divider"></div><h2>Условия подключения</h2>
    <p class="auto-connect-help">Автоподключение действует во всех сетях или только в выбранных. Исключения имеют приоритет.</p>
    ${(state.knownNetworks||[]).map((n,i)=>{
      const filter=d.networkFilters.find(f=>sameNetwork(f,n));
      const mode=filter?(filter.exclude?'exclude':'include'):'';
      return `<label class="auto-connect-setting"><span><strong>${esc(n.name)}</strong><small style="overflow-wrap:anywhere">${esc(networkSummary(n))}</small></span>
        <select data-network="${i}" style="width:185px;flex-shrink:0">${[['','Без условия'],['include','Применять'],['exclude','Не применять']].map(([key,title])=>`<option value="${key}" ${mode===key?'selected':''}>${title}</option>`).join('')}</select></label>`;
    }).join('')}
    <a class="button" href="#settings/known">Знакомые сети ${icon('chevron')}</a>`;
}
function autoConnectField(p,d){
  const supported=readiness.autoConnect===true&&!readiness.safeMode;
  return `<div class="settings-divider"></div><label class="auto-connect-setting"><span><strong>Подключаться автоматически</strong><small>${p.type==='direct'?'Включать маршрутизацию и блокировку при запуске Hvpn.':'Подключать этот профиль при открытии приложения и по кнопке «Запустить».'}</small></span><input id="settings-auto-connect" name="autoConnect" type="checkbox" role="switch"${d.autoConnect?' checked':''}${!supported||!daemonOnline?' disabled':''}></label><p class="auto-connect-help">${!supported?'Для настройки автоподключения установи новый пакет Hvpn. ':''}${readiness.activated?'Изменение вступит в силу при следующем запуске.':'Для активации один раз включи маршрутизацию в приложении.'}${p.type==='openvpn'?' Логин сохраняется. Код или пароль потребуется ввести при подключении.':''}</p>`;
}
function settingsTab(p) {
  const d = settingsDraft(p);
  return `<form id="profile-settings" data-profile="${esc(p.id)}"><section class="panel settings-panel"><div class="panel-head"><h2>Настройки профиля</h2><button class="button" type="button" data-action="copy-profile" data-profile="${esc(p.id)}">${icon('copy')}Создать копию</button></div><div class="field-grid"><label class="field"><span>Название профиля</span><input class="input" id="settings-name" name="name" value="${esc(d.name)}" required maxlength="80" autocomplete="off"></label><label class="field"><span>Тип подключения</span><input class="input" value="${typeName(p.type)}" disabled></label></div>${protocolFields(p,d)}<div class="settings-divider"></div><label class="field"><span>Описание <span class="optional">необязательно</span></span><input class="input" id="settings-description" name="description" value="${esc(d.description)}" maxlength="180" placeholder="Для чего нужен этот профиль"></label>${iconPicker(p,d)}${autoConnectField(p,d)}${networkFields(p,d)}${p.type === 'openvpn' ? `<div class="settings-divider"></div><h2>Авторизация</h2><label class="field"><span>Способ входа</span><select id="settings-auth" name="authMode"><option value="otp"${d.authMode==='otp'?' selected':''}>Логин и одноразовый код</option><option value="password"${d.authMode==='password'?' selected':''}>Логин и постоянный пароль</option></select><small>${d.authMode==='otp'?'Одноразовый код запрашивается при каждом подключении.':'Если логин и пароль заполнены, повторно спрашивать их не будем.'}</small></label><div class="field-grid"><label class="field"><span>Логин</span><input class="input" id="settings-username" name="username" value="${esc(d.username)}" maxlength="128" placeholder="username" autocomplete="off"></label>${d.authMode==='password' ? `<label class="field"><span>Пароль</span><div class="credential-field"><input class="input" id="settings-password" name="password" type="password" value="${esc(d.password)}" placeholder="Запрашивать при подключении" autocomplete="new-password" maxlength="512"><button type="button" class="icon-button" data-action="reveal" data-target="settings-password" aria-label="Показать пароль">${icon('eye')}</button></div></label>` : `<div class="field"><span>Одноразовый код</span><input class="input" placeholder="Вводится при подключении" disabled><small>Код не сохраняется.</small></div>`}</div><div class="form-note">${icon('lock')}Логин сохраняется локальным демоном и останется после перезагрузки. Постоянный пароль хранится только в памяти вкладки; одноразовый код не сохраняется.</div>` : ''}<div class="form-error" id="settings-error" role="alert"></div><div class="editor-foot"><small>Изменения относятся только к этому профилю.</small><button class="button primary" type="submit">${icon('check')}Сохранить</button></div></section></form><section class="panel settings-panel danger-zone"><div><h3>Удалить профиль</h3><p>Будут удалены его настройки и список конфигураций.</p></div><button class="button danger" data-action="delete-profile" data-profile="${esc(p.id)}">${icon('trash')}Удалить</button></section>`;
}
function openModal() {
  if (!modal.open) { returnFocus = document.activeElement; modal.showModal(); }
  labelControls(modal);
}
function closeModal() {
  if(['copy-profile','delete-config','subscription'].includes(modalDraft?.mode)&&modalDraft.saving)return;
  modal.close();
  modal.innerHTML = '';
  modalDraft = null;
  returnFocus?.isConnected && returnFocus.focus({preventScroll:true});
}
function modalHeader(title, description) {
  return `<div class="modal-head"><div><h2 id="modal-title">${title}</h2><p>${description}</p></div><button type="button" class="icon-button" data-action="close-modal" aria-label="Закрыть окно">${icon('close')}</button></div>`;
}
function createDraft(profile = null, config = null, mode = 'new') {
  return {mode,profileId:profile?.id||null,configId:config?.id||null,name:mode==='edit-config'?config.name:profile?.name||'',type:profile?.type||'openvpn',sourceKind:mode==='add-vless'?'vless':'url',vlessConfigs:[{id:createId('config'),name:'',key:''}],files:[],certificates:[],consent:false,sources:[{name:config?.name||'',url:config?sourceSecrets.get(config.id)||'':''}]};
}
function showProfileModal(profile = null, config = null, mode = 'new') {
  if(config?.kind==='vless')return showVlessModal(profile,config);
  modalDraft = createDraft(profile,config,mode);
  renderProfileModal();
  openModal();
}
function showVlessModal(profile,config=null){
  if(!profile||profile.type!=='subscription')return;
  if(!daemonOnline||!daemonReady)return toast('Сначала восстанови связь с демоном.',true);
  if(!config)return showProfileModal(profile,null,'add-vless');
  if(readiness.vlessImport!==true)return toast('Для добавления VLESS-ключей установи новый пакет Hvpn в удобный момент.',true);
  modalDraft={mode:'vless',profileId:profile.id,configId:config?.id||createId('config'),existing:!!config,saving:false};
  modal.innerHTML=`${modalHeader(config?'Изменить VLESS-ключ':'Добавить VLESS-ключ','Отдельный сервер с общей маршрутизацией профиля.')}<form id="vless-form" class="modal-form" autocomplete="off"><div class="modal-body">${sharedSourceNotice(profile,config?.id)}<label class="field"><span>Название конфигурации</span><input class="input" id="vless-name" name="name" value="${esc(config?.name||'')}" maxlength="200" placeholder="Например, личный сервер" required autofocus autocomplete="off"></label><label class="field"><span>VLESS-ключ</span><div class="credential-field"><input class="input" id="vless-key" name="key" type="password" placeholder="${config?'Оставить сохранённый ключ':'vless://…'}" maxlength="8192"${config?'':' required'} autocomplete="new-password" spellcheck="false" autocapitalize="off"><button type="button" class="icon-button" data-action="reveal" data-target="vless-key" aria-label="Показать VLESS-ключ">${icon('eye')}</button></div><small>${config?'Сохранённый ключ не показывается. Пустое поле сохранит его. Если вставить список, откроется добавление отдельных конфигураций, а исходная останется без изменений.':'Вставь один ключ vless://. Он сохранится только в защищённом хранилище демона.'}</small></label><div class="form-note">${icon('lock')}Ключ не попадёт в хранилище браузера. Его не нужно обновлять как подписку; при замене прежний сервер сохранится в архиве.</div><div class="form-error" id="modal-error" role="alert"></div></div><div class="modal-foot"><small>Локальный импорт<br>Без подключения к VPN</small><div class="actions"><button type="button" class="button ghost" data-action="close-modal">Отмена</button><button type="submit" class="button primary">${icon('check')}Сохранить ключ</button></div></div></form>`;
  openModal();
}
async function saveVlessForm(form){
  const draft=modalDraft;
  if(!draft||draft.mode!=='vless'||draft.saving)return;
  const data=new FormData(form),name=String(data.get('name')||'').trim(),key=String(data.get('key')||'').trim();
  if(!name)return showFormError('Укажи название конфигурации.');
  if(!key&&!draft.existing)return showFormError('Вставь VLESS-ключ.');
  if(key&&(!/^vless:\/\//i.test(key)||/[\u0000-\u001f\u007f]/.test(key)))return showFormError('Нужен один VLESS-ключ, начинающийся с vless://, без переносов строк.');
  draft.saving=true;const submit=form.querySelector('[type="submit"]');submit.disabled=true;
  try{
    await saveQueue;
    if(!daemonOnline||!daemonReady||!lastSaveSucceeded)throw new Error('Сначала восстанови связь с демоном и сохрани настройки.');
    const envelope=await api('/api/hvpn/vless',{profileId:draft.profileId,configId:draft.configId,key,name,revision:daemonRevision});
    acceptEnvelope(envelope,pendingSaves===0);
    if(modalDraft===draft){closeModal();navigate(`profile/${draft.profileId}/configs`);}
    render();toast('VLESS-ключ сохранён у демона.');
  }catch(error){if(modalDraft===draft)showFormError(error.status===409?'Настройки изменились в другом окне. Повтори сохранение.':error.status===404?'Для добавления VLESS-ключа установи новый пакет Hvpn.':daemonOnline?error.message:'Нет связи с демоном. Ключ не сохранён.');}
  finally{draft.saving=false;if(submit.isConnected)submit.disabled=false;}
}
function renderProfileModal() {
  const d = modalDraft, add = ['add-config','add-vless'].includes(d.mode), edit = d.mode==='edit-config';
  const profile = findProfile(d.profileId),vless=d.type==='subscription'&&d.sourceKind==='vless';
  const changing=d.mode==='edit-endpoint';
  const title = changing?'Изменить подключение':add ? 'Добавить конфигурации' : edit ? 'Изменить конфигурацию' : 'Новый профиль';
  const description = changing?typeName(d.type):add ? `Новые конфигурации получат маршрутизацию профиля «${esc(profile.name)}».` : edit ? 'Название и источник конфигурации.' : 'Выбери способ подключения и укажи параметры профиля.';
  modal.innerHTML = `${modalHeader(title,description)}<form id="profile-form" class="modal-form"><div class="modal-body">${d.mode==='new'?libraryButton(null):sharedSourceNotice(profile,d.configId)}${!add ? `<label class="field"><span>${edit?'Название конфигурации':'Название профиля'}</span><input class="input" name="profileName" value="${esc(d.name)}" placeholder="${edit?'Например, Дом':'Например, Рабочий или Личный'}" maxlength="80" required autofocus autocomplete="off"></label>` : ''}${!add&&!edit&&!changing ? `<span class="field-label">Тип подключения</span><div class="type-picker" role="group" aria-label="Тип профиля"><button type="button" class="type-option ${d.type==='openvpn'?'selected':''}" data-action="choose-type" data-type="openvpn" aria-pressed="${d.type==='openvpn'}">${icon('file')}<span><strong>OpenVPN</strong><small>Файл или архив</small></span><span class="type-check"></span></button><button type="button" class="type-option ${d.type==='subscription'&&!vless?'selected':''}" data-action="choose-type" data-type="subscription" aria-pressed="${d.type==='subscription'&&!vless}">${icon('link')}<span><strong>Вставить ссылку</strong><small>Durev и другие подписки</small></span><span class="type-check"></span></button><button type="button" class="type-option ${vless?'selected':''}" data-action="choose-type" data-type="vless" aria-pressed="${vless}">${icon('lock')}<span><strong>VLESS и Hysteria2</strong><small>Один или несколько серверов без подписки</small></span><span class="type-check"></span></button>${ownModes.map(([kind,glyph,title,hint])=>`<button type="button" class="type-option ${d.type===kind?'selected':''}" data-action="choose-type" data-type="${kind}" aria-pressed="${d.type===kind}">${icon(glyph)}<span><strong>${title}</strong><small>${hint}</small></span><span class="type-check"></span></button>`).join('')}</div>` : ''}${isOwn(d)?ownFields(d,profile):d.type==='openvpn'?fileFields(d,edit):vless?newVlessFields(d):subscriptionFields(d,edit)}<div class="form-note">${icon('info')}${isOwn(d)?(changing?'Параметры применятся при следующем подключении.':d.type==='bypass'?'Профиль встанет первым. Порядок можно изменить.':'После сохранения скопируй публичный ключ из вкладки «Подключение».'):vless?'Ключи сохранятся только в защищённом хранилище демона. Импорт проверяет формат и не подключается к VPN.':d.type==='subscription'?'После сохранения демон загрузит список серверов. Ссылки будут сохранены локально у демона и не попадут в данные страницы или журнал.':'Выбранные файлы будут скопированы в защищённое хранилище демона. После успешного импорта исходный комплект можно удалить.'}</div><div class="form-error" id="modal-error" role="alert"></div></div><div class="modal-foot"><small>${isOwn(d)?'Локальное сохранение':vless?'Локальный импорт<br>Без подключения к VPN':d.type==='subscription'?'Чтение подписки по HTTPS<br>Без подключения к VPN':'Импорт комплекта<br>Без подключения к VPN'}</small><div class="actions"><button type="button" class="button ghost" data-action="close-modal">Отмена</button><button type="submit" class="button primary">${icon('check')}${vless?(add?'Добавить конфигурации':'Создать профиль'):d.type==='subscription'?'Сохранить и загрузить':'Сохранить'}</button></div></div></form>`;
  if(vless)d.vlessConfigs.forEach((c,i)=>{
    const input=modal.querySelector(`[name="vlessKey-${i}"]`);
    input.value=c.key;
    setupKeyList(input);
    input.closest('.key-list').querySelector('[type=checkbox]').checked=!!c.skipInvalid;
  });
  syncVlessBatchForm();
}

function newVlessFields(d) {
  return `<p class="form-note">Вставь список ссылок. Все серверы из одного поля сохранятся в одном источнике.</p>
    <div class="subscription-fields">${d.vlessConfigs.map((c,i)=>`<div class="subscription-field">
      <div class="subscription-field-head"><span>${icon('lock')}Источник ${i+1}</span>
      ${d.vlessConfigs.length>1?`<button type="button" class="icon-button danger" data-action="remove-vless-row" data-index="${i}" aria-label="Убрать источник ${i+1}">${icon('trash')}</button>`:''}</div>
      <label class="field"><span>Название источника</span><input class="input" name="vlessName-${i}" value="${esc(c.name)}" placeholder="Например, личные серверы" maxlength="80" required autocomplete="off"></label>
      ${keyListField('',i)}</div>`).join('')}</div>
    <button type="button" class="add-source" data-action="add-vless-row">${icon('plus')}Ещё один источник</button>
    <div class="note muted-note" id="vless-create-status" role="status" hidden></div>`;
}
function syncVlessBatchForm(){
  if(!['new','add-vless'].includes(modalDraft?.mode)||modalDraft.type!=='subscription'||modalDraft.sourceKind!=='vless')return;
  const form=document.getElementById('profile-form');
  if(!form)return;
  const available=daemonOnline&&daemonReady&&readiness.vlessBatchImport===true;
  form.querySelector('[type="submit"]').disabled=modalDraft.saving===true||!available;
  const note=document.getElementById('vless-create-status');
  note.hidden=available;
  note.textContent=available?'':!daemonOnline||!daemonReady?'Сначала восстанови связь с демоном.':'Для сохранения серверов установи новый пакет Hvpn кнопкой на Main.';
  const existing=modalDraft.mode==='add-vless'?(findProfile(modalDraft.profileId)?.configs.length||0):0;
  form.querySelector('[data-action="add-vless-row"]').disabled=modalDraft.saving===true||existing+modalDraft.vlessConfigs.length>=100;
}
function pasteVlessKeys(event){
  // A single-key replacement must never flatten or truncate a pasted list.
  if(event.target.id!=='vless-key'||modalDraft?.mode!=='vless')return;
  const value=event.clipboardData?.getData('text/plain');
  if(!value)return;
  event.preventDefault();
  if(modalDraft.saving)return;
  try{
    if(serverKeyLines(value).length!==1)throw new Error('Для списка создай новый источник. Текущий ключ не изменён.');
    const [row]=parseVlessPaste(value);
    event.target.value=row.key;
    const name=document.getElementById('vless-name');
    if(!name.value.trim())name.value=row.name;
  }catch(error){showFormError(error.message);}
}
async function saveVlessBatchForm(d){
  if(d.saving)return;
  const creating=d.mode==='new',profileName=d.name.trim(),existing=creating?null:findProfile(d.profileId);
  if(creating&&!profileName)return showFormError('Укажи название профиля.');
  if(!creating&&existing?.type!=='subscription')return showFormError('Профиль не найден.');
  const configs=[];
  for(const [i,c] of d.vlessConfigs.entries()){
    if(!c.name.trim())return showFormError(`Укажи название источника ${i+1}.`);
    try{
      const lines=serverKeyLines(c.key);
      const kind=lines.some(({key})=>/^vless:\/\//i.test(key))?'vless':'hysteria2';
      if(kind==='vless' && lines.some(({key})=>/^(?:hy2|hysteria2):\/\//i.test(key)))
        throw new Error('Раздели VLESS и Hysteria2 по разным источникам.');
      configs.push({id:c.id,name:c.name.trim(),key:c.key,kind,skipInvalid:c.skipInvalid});
    }catch(err){return showFormError(`Источник ${i+1}. ${err.message}`);}
  }
  if(!configs.length||configs.length+(existing?.configs.length||0)>100)return showFormError('В профиле может быть от 1 до 100 конфигураций.');
  if(creating&&state.profiles.length>=40)return showFormError('Можно создать до 40 профилей.');
  d.saving=true;syncVlessBatchForm();
  try{
    await saveQueue;
    if(!daemonOnline||!daemonReady||!lastSaveSucceeded)throw new Error('Сначала восстанови связь с демоном и сохрани настройки.');
    if(readiness.vlessBatchImport!==true)throw new Error('Для сохранения серверов установи новый пакет Hvpn в удобный момент.');
    if(creating)d.newProfileId ||= createId();
    const profileId=creating?d.newProfileId:d.profileId;
    const envelope=await api('/api/hvpn/vless/batch',{profileId,configs,...(creating?{createProfileName:profileName}:{}),revision:daemonRevision});
    acceptEnvelope(envelope,pendingSaves===0);
    if(modalDraft===d){closeModal();navigate(`profile/${profileId}/configs`);}
    render();toast(creating?'Профиль с локальными серверами создан.':'Серверы добавлены в профиль.');
  }catch(error){if(modalDraft===d)showFormError(error.status===409?'Настройки изменились в другом окне. Повтори сохранение.':error.status===404?'Для сохранения серверов установи новый пакет Hvpn.':daemonOnline?error.message:'Нет связи с демоном. Сохранение конфигураций не подтверждено.');}
  finally{d.saving=false;if(modalDraft===d)syncVlessBatchForm();}
}

function ownFields(d,profile) {
  const ssh=d.type==='ssh', bypass=d.type==='bypass';
  const data=d.endpoints?.[d.type]||profile?.custom||{};
  const field=(name,title,hint,value='',type='text')=>`<label class="field"><span>${title}</span><input class="input" name="${name}" value="${esc(data[name]??value)}" placeholder="${esc(hint)}" ${type==='number'?'type="number" min="1" max="65535"':'maxlength="253"'} autocomplete="off" spellcheck="false" required></label>`;
  const addresses=profile||d.standalone?'':`<label class="field"><span>Адреса для маршрутизации</span>
    <textarea class="input" rows="3" name="targets" spellcheck="false" placeholder="${bypass?'server.example.org':'Домен, IP или подсеть'}" ${bypass?'required':''}>${esc(data.targets??(d.type==='wireguard'?'192.168.1.0/24':''))}</textarea>
    <small>По одному адресу на строку. ${bypass?'Добавь адрес SSH-сервера, чтобы обращаться к нему напрямую.':'Список можно изменить во вкладке «Маршрутизация».'}</small></label>`;
  if(bypass)return `<p class="form-note">Выбранные адреса пойдут через обычную сеть без промежуточного сервера. Действует для всех портов.</p>${addresses}`;
  return `<div class="field-grid endpoint">
    ${field('host',ssh?'Адрес сервера':'Публичный адрес роутера','vpn.example.org')}
    ${field('port',ssh?'Порт SSH':'Порт UDP','',ssh?22:51820,'number')}
    ${ssh?field('user','Пользователь SSH','hubble'):field('ip','IPv4 клиента в туннеле','','10.77.0.2')+field('dns','DNS внутри туннеля','','10.77.0.1')}
    </div>
    ${field('key',ssh?'Отпечаток SSH-сервера':'Публичный ключ роутера',ssh?'SHA256:…':'WireGuard · публичный ключ')}
    <p class="form-note">${ssh?'Сверь отпечаток Ed25519 на сервере командой <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code>. SSH на указанный адрес и порт идёт напрямую. Через SSH передаётся только TCP.':'В LuCI установи luci-proto-wireguard и wireguard-tools. Создай интерфейс WireGuard, задай адрес 10.77.0.1/24 и сгенерируй пару ключей. Скопируй сюда только публичный ключ. Поддерживается IPv4.'}</p>
    ${addresses}
    ${d.standalone?'':`<label class="endpoint-all"><input type="checkbox" name="all" ${data.all?'checked':''}> Направлять весь ${ssh?'TCP-трафик':'IPv4-трафик'} через этот профиль</label>
    <small>С учётом порядка профилей, игнора и блокировок. ${ssh?'UDP для совпавших адресов будет недоступен.':''}</small>`}`;
}

function ownTab(p) {
  const key=getRuntime(p).clientPublicKey,ssh=p.type==='ssh',bypass=p.type==='bypass';
  const info=p.custom||{},busy=getRuntime(p).requested||['on','connecting'].includes(getRuntime(p).status);
  return `<section class="panel settings-panel own-connection">
    <div class="section-heading"><h2>${typeName(p.type)}</h2>${bypass?'':`<button class="button" data-profile="${esc(p.id)}" data-action="edit-endpoint" ${busy?'disabled':''}>Изменить</button>`}</div>
    ${bypass?'<p>Hvpn отправляет трафик к выбранным адресам через обычную сеть. Расположи профиль выше VPN, которые перехватывают эти адреса.</p>':`
    <p>${esc(ssh?info.user+'@':'')}${esc(info.host)} · ${ssh?'TCP':'UDP'} ${esc(info.port)} · ${profileSource(p)}</p>
    ${busy?'<small>Для изменения параметров отключи этот профиль.</small>':''}
    <label class="field"><span>Публичный ключ Hvpn</span>${key?`<input class="input" readonly value="${esc(key)}" data-action="select-public" aria-label="Публичный ключ Hvpn">`:'<small>Для получения ключа нужна работающая служба Hvpn.</small>'}</label>
    <h3>${ssh?'Подготовка SSH-сервера':'Настройка OpenWrt в LuCI'}</h3>
    ${ssh?`<p>Добавь публичный ключ в authorized_keys отдельного пользователя ${esc(info.user)}. Разреши локальное перенаправление TCP (AllowTcpForwarding local). Доступ к командной оболочке для туннеля не нужен.</p>
      <p>Hvpn проверяет отпечаток сервера до авторизации. Для доменных имён внутри туннеля адрес определяет сервер. UDP и ICMP не поддерживаются.</p>`:`<ol>
      <li>В разделе «Сеть → Интерфейсы» открой WireGuard. Убедись, что роутер слушает UDP ${esc(info.port)} или на этот порт настроена переадресация.</li>
      <li>Добавь пир с ключом выше. В Allowed IPs укажи только <code>${esc(info.ip)}/32</code> и включи маршрут к этому адресу.</li>
      <li>Создай отдельную зону для туннеля. Разреши пересылку в LAN, а также доступ к DNS ${esc(info.dns)} по TCP и UDP 53. Для выхода в интернет разреши пересылку в WAN с маскарадингом.</li>
      <li>Разреши входящий UDP на порт WireGuard из WAN. Проверь домашнюю подсеть в правилах и подключись из внешней сети.</li>
    </ol>`}`}
    <a class="text-link" href="#profile/${esc(p.id)}/routing">Маршрутизация · ${rulesLabel(countRules(p))} ${icon('arrow')}</a>
  </section>`;
}

async function saveOwnProfile(d,existing) {
  if(d.saving)return;
  if(d.mode!=='new'&&!existing)return showFormError('Профиль не найден.');
  const fields=d.endpoints[d.type],targets=parseRules(fields.targets||'');
  const profile=existing?{...existing}:{id:createId(),type:d.type,configs:[],routing:{proxy:targets,ignore:[],block:[]}};
  profile.name=d.name.trim();
  if(!existing&&!fields.all&&!targets.length)return showFormError('Добавь хотя бы один адрес для маршрутизации.');
  if(targets.length>500||targets.some(v=>v.length>512||!validTarget(v)))return showFormError('Укажи до 500 доменов, IP или подсетей без протокола и пути, по одному на строку.');
  if(d.type!=='bypass'){
    const {host,port,key,user,ip,dns,all}=fields;
    profile.custom={host:host.trim(),port:Number(port),key:key.trim(),user,ip,dns,all:!!all};
  }
  const profiles=state.profiles.slice();
  if(existing)profiles[profiles.indexOf(existing)]=profile;
  else profiles.splice(d.type==='bypass'?0:profiles.length-1,0,profile);
  d.saving=true;
  const submit=document.querySelector('#profile-form [type=submit]');
  submit.disabled=true;
  try{
    if(!await persist({...state,profiles}))return;
    if(modalDraft===d){closeModal();navigate(`profile/${profile.id}/configs`);render();}
  }finally{d.saving=false;submit.disabled=false;}
}

function validTarget(value) {
  const [host,bits,...rest]=value.split('/');
  if(rest.length||host.includes('%'))return false;
  if(host.includes(':')){
    try{return (bits===undefined||/^\d+$/.test(bits)&&Number(bits)<=128)&&!!new URL(`http://[${host}]/`).hostname;}catch{return false;}
  }
  if(/^[\d.]+$/.test(host))return host.split('.').length===4&&host.split('.').every(v=>/^(0|[1-9]\d{0,2})$/.test(v)&&Number(v)<=255)&&(bits===undefined||/^\d+$/.test(bits)&&Number(bits)<=32);
  return bits===undefined&&host.length<=253&&host.split('.').every(v=>/^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(v));
}

function fileFields(d,edit) {
  const previous = findProfile(d.profileId)?.configs.find(c=>c.id===d.configId);
  return `<div class="upload-area">${icon('upload')}<h3>${edit?'Заменить файл конфигурации':'Добавь конфигурацию OpenVPN'}</h3><p>Файл .ovpn, .conf или ZIP с сертификатами и ключом</p><button type="button" class="button" data-action="choose-files">${icon('plus')}${edit?'Выбрать новый конфиг':'Выбрать конфиг'}</button><input class="hidden-file" type="file" id="config-files" accept=".ovpn,.conf,.zip" ${edit?'':'multiple'} tabindex="-1" aria-label="Файл конфигурации OpenVPN"></div><div class="selected-files" id="selected-files">${d.files.map(f=>`<div class="selected-file">${icon('file')}<span>${esc(f.name)}</span><small>${Math.max(1,Math.round(f.size/1024))} КБ</small></div>`).join('')}${!d.files.length&&previous?`<div class="selected-file">${icon('file')}<span>${esc(previous.filename)}</span><small>текущий файл</small></div>`:''}</div><div class="certs-line"><button type="button" class="button ghost small" data-action="choose-certs">${icon('lock')}Выбрать сертификаты</button><small id="cert-count">${d.certificates.length?`Выбрано файлов: ${d.certificates.length}`:'Если они находятся отдельно'}</small><input class="hidden-file" type="file" id="cert-files" accept=".crt,.key,.pem,.cer,.p12,.pfx" multiple tabindex="-1" aria-label="Файлы сертификатов и ключей"></div><label class="consent"><input name="consent" type="checkbox" ${d.consent?'checked':''}><span>Разрешить использование сертификатов из выбранного комплекта.<br><small class="dim">Прочитаем только выбранные файлы и сохраним комплект у демона.</small></span></label>`;
}
function subscriptionFields(d,edit) {
  return `<div class="subscription-fields">${d.sources.map((s,i)=>`<div class="subscription-field"><div class="subscription-field-head"><span>${icon('link')}Конфигурация ${String(i+1).padStart(2,'0')}</span>${d.sources.length>1?`<button type="button" class="icon-button danger" data-action="remove-source" data-index="${i}" aria-label="Удалить ссылку ${i+1}">${icon('trash')}</button>`:''}</div>${!edit?`<label class="field"><span>Название конфигурации</span><input class="input" name="sourceName-${i}" value="${esc(s.name)}" placeholder="Например, основная подписка" required maxlength="80" autocomplete="off"></label>`:''}<label class="field"><span>Ссылка на подписку</span><div class="credential-field"><input class="input" type="password" id="source-url-${i}" name="sourceUrl-${i}" value="${esc(s.url)}" placeholder="https://…" ${edit?'':'required'} maxlength="4096" autocomplete="new-password" spellcheck="false"><button type="button" class="icon-button" data-action="reveal" data-target="source-url-${i}" aria-label="Показать ссылку ${i+1}">${icon('eye')}</button></div>${edit?'<small>Оставь пустым, чтобы использовать сохранённый источник. Новая ссылка заменит предыдущую.</small>':''}</label></div>`).join('')}</div>${!edit?`<button type="button" class="add-source" data-action="add-source">${icon('plus')}Добавить ссылку</button>`:''}`;
}
function captureProfileDraft() {
  if (!modalDraft || !document.getElementById('profile-form')) return;
  const d=modalDraft;
  const data=new FormData(document.getElementById('profile-form'));
  if(data.has('profileName'))d.name=String(data.get('profileName'));
  if(isOwn(d)){
    d.endpoints??={};
    d.endpoints[d.type]=Object.fromEntries(data.entries());
  }
  if(d.type==='openvpn')d.consent=data.has('consent');
  if(d.type==='subscription'&&d.sourceKind==='vless')d.vlessConfigs.forEach((c,i)=>{c.name=String(data.get(`vlessName-${i}`)||'');c.key=String(data.get(`vlessKey-${i}`)||'');c.skipInvalid=data.has(`skipInvalid-${i}`);});
  if(d.type==='subscription'&&d.sourceKind!=='vless')d.sources.forEach((s,i)=>{s.name=d.mode==='edit-config'?d.name:String(data.get(`sourceName-${i}`)||'');s.url=String(data.get(`sourceUrl-${i}`)||'');});
}
function showFormError(message) {
  const target=document.getElementById('modal-error');
  if(target){target.textContent=message;target.scrollIntoView({block:'nearest'});}
}
function parseSubscription(url) {
  try { const parsed=new URL(url.trim()); return parsed.protocol==='https:' && parsed.hostname.includes('.') && !parsed.username && !parsed.password ? parsed : null; } catch { return null; }
}
async function saveProfileForm() {
  captureProfileDraft();
  const d=modalDraft;
  if(!d)return;
  if(d.type==='subscription'&&d.sourceKind==='vless')return saveVlessBatchForm(d);
  if(d.staged&&findProfile(d.staged.profileId)){
    if(await persist())await finishProfileSave(d,d.staged);
    return;
  }
  const existing=findProfile(d.profileId);
  let loadTarget=existing;
  let loadIds=[];
  const imports=[];
  if(d.mode!=='add-config'&&!d.name.trim())return showFormError('Укажи название.');
  if(d.mode==='new'&&state.profiles.length>=40)return showFormError('Можно создать до 40 профилей.');
  if(isOwn(d))return saveOwnProfile(d,existing);
  let configs=[];
  if(d.type==='openvpn'){
    if(d.mode!=='edit-config'&&!d.files.length)return showFormError('Сначала выбери файл конфигурации.');
    if(d.certificates.length&&!d.files.length)return showFormError('Для обновления сертификатов выбери также файл .ovpn или .conf из этого комплекта.');
    if((d.files.length||d.certificates.length)&&!d.consent)return showFormError('Подтверди использование сертификатов из выбранного комплекта.');
    if([...d.files,...d.certificates].reduce((total,file)=>total+file.size,0)>32*1024*1024)return showFormError('Размер выбранного комплекта не должен превышать 32 МБ.');
    if(d.files.some(f=>! /\.(ovpn|conf|zip)$/i.test(f.name)))return showFormError('Выбери файл .ovpn, .conf или .zip.');
    configs=d.files.map(f=>({id:createId('config'),name:f.name.replace(/\.(ovpn|conf|zip)$/i,''),kind:'file',filename:f.name,sourceLabel:'',enabled:true,latency:null,updatedAt:null}));
  }else{
    for(const [index,s] of d.sources.entries()){
      if(!s.name.trim())return showFormError(`Укажи название конфигурации ${index+1}.`);
      if(d.mode==='edit-config'&&!s.url.trim())continue;
      if(!parseSubscription(s.url))return showFormError(`В конфигурации ${index+1} нужна корректная ссылка, начинающаяся с https://.`);
    }
    configs=d.sources.map(s=>({id:createId('config'),name:s.name.trim(),kind:'url',filename:'',sourceLabel:parseSubscription(s.url)?.hostname||'',enabled:true,latency:null,updatedAt:null}));
  }
  if((d.mode==='add-config' ? existing.configs.length : 0)+configs.length>100)return showFormError('В одном профиле может быть до 100 конфигураций.');
  if(d.mode==='edit-config'){
    const config=existing.configs.find(c=>c.id===d.configId);
    config.name=d.name.trim();
    if(d.type==='openvpn'&&d.files[0]){config.filename=d.files[0].name;config.updatedAt=null;imports.push({configId:config.id,files:[d.files[0],...d.certificates]});}
    if(d.type==='subscription'){
      if(d.sources[0].url.trim()){sourceSecrets.set(config.id,d.sources[0].url.trim());config.sourceLabel=parseSubscription(d.sources[0].url).hostname;loadIds=[config.id];}
    }
    addEvent('Конфигурация изменена',existing.name);
  }else{
    if(d.type==='subscription'){configs.forEach((c,i)=>sourceSecrets.set(c.id,d.sources[i].url.trim()));loadIds=configs.map(c=>c.id);}
    if(d.mode==='add-config') {existing.configs.push(...configs);addEvent('Конфигурации добавлены',existing.name);}
    else{
      const p={id:createId(),name:d.name.trim(),type:d.type,description:'',configs,archive:[],accessChecks:[],routing:{proxy:[],ignore:[],block:[],geo:{proxy:[],ignore:[],block:[]}},username:'',authMode:d.type==='openvpn'?'otp':'password',example:false};
      state.profiles.splice(state.profiles.length-1,0,p);
      loadTarget=p;
      addEvent(`Создан профиль «${p.name}»`,`${configLabel(configs.length)} · ${typeName(p.type)}`);
    }
  }
  if(d.type==='openvpn'&&d.mode!=='edit-config')configs.forEach((config,index)=>imports.push({configId:config.id,files:[d.files[index],...d.certificates]}));
  d.staged={profileId:loadTarget.id,imports,loadIds};
  const submit=document.querySelector('#profile-form [type="submit"]');if(submit)submit.disabled=true;
  if(!await persist()){if(submit?.isConnected)submit.disabled=false;return;}
  await finishProfileSave(d,d.staged);
}

async function finishProfileSave(d,{profileId,imports,loadIds}) {
  closeModal();navigate(d.mode==='new'?'profiles':`profile/${profileId}/configs`);render();
  let imported=true;
  for(const item of imports)imported=(await importFiles(profileId,item.configId,item.files))&&imported;
  if(imported)toast(imports.length?'Комплект импортирован и сохранён у демона.':'Настройки сохранены.');
  if(loadIds.length&&findProfile(profileId))await refreshCatalogs(findProfile(profileId),loadIds);
}
async function encodeImportFiles(files) {
    if(!files.length||files.length>100||files.reduce((sum,f)=>sum+f.size,0)>32*1024*1024)
      throw new Error('Выбери до 100 файлов общим размером до 32 МБ.');
    const payload=[];
    for(const file of files){
      const bytes=new Uint8Array(await file.arrayBuffer());let binary='';
      for(let offset=0;offset<bytes.length;offset+=16384)binary+=String.fromCharCode(...bytes.subarray(offset,offset+16384));
      payload.push({name:file.name,contentBase64:btoa(binary)});
    }
    return payload;
}
async function importFiles(profileId,configId,files) {
  try {
    const payload=await encodeImportFiles(files);
    acceptEnvelope(await api('/api/hvpn/import',{profileId,configId,files:payload,consent:true}),pendingSaves===0);
    render();return true;
  }catch(error){toast(daemonOnline?error.message:'Импорт не подтверждён: нет связи с демоном.',true);return false;}
}
async function loadCatalog(p,c) {
  if(!sourceConfigured(c)){catalogErrors.set(c.id,'Открой «Изменить» и укажи ссылку на подписку.');render();return false;}
  await saveQueue;
  if(!daemonReady||!daemonOnline||!lastSaveSucceeded)return false;
  const url=sourceSecrets.get(c.id);
  try {
    if(url){acceptEnvelope(await api('/api/hvpn/source',{profileId:p.id,configId:c.id,url}),pendingSaves===0);sourceSecrets.delete(c.id);}
    catalogErrors.delete(c.id);
    return await command('refresh-config',p.id,{configId:c.id});
  }catch(error){catalogErrors.set(c.id,daemonOnline?error.message:'Демон недоступен.');render();return false;}
}
async function refreshCatalogs(p,ids=null) {
  const items=p.configs.filter(c=>c.kind==='url'&&(ids?ids.includes(c.id):c.enabled));
  if(!items.length)return toast('Нет конфигураций для обновления.',true);
  for(const c of items)await loadCatalog(p,c);
}
function probeKey(profileId,itemId) {return `${profileId}:${itemId}`;}
function cardAuthDraft(p) {
  let draft=cardAuthDrafts.get(p.id);
  if(!draft||draft.authMode!==p.authMode){
    draft={authMode:p.authMode,username:p.username||'',secret:p.authMode==='password'?credentials.get(p.id)?.password||'':'',usernameDirty:false,error:''};
    cardAuthDrafts.set(p.id,draft);
  }else if(!draft.usernameDirty)draft.username=p.username||'';
  return draft;
}
function authError(p,auth) {
  if(!auth.username||!auth.secret)return 'Заполни логин и код или пароль.';
  if(auth.username.length>128||auth.secret.length>512)return 'Логин — до 128 символов, пароль — до 512.';
  if(p.authMode==='otp'&&!/^[0-9]{6,8}$/.test(auth.secret))return 'Введи одноразовый код из 6–8 цифр.';
  return '';
}
function clearOneTimeCode(p) {
  if(p.authMode!=='otp')return;
  cardAuthDraft(p).secret='';
  // The renderer deliberately leaves focused inputs untouched. Clear the native
  // value explicitly as well, including when Enter submits the focused OTP field.
  for(const form of [document.getElementById(`card-auth-${p.id}`),document.getElementById('auth-form')]){
    if(form?.dataset.profile!==p.id)continue;
    const input=form.elements.namedItem('secret');
    if(input){input.value='';input.removeAttribute('value');}
  }
}
async function sendProfileAuth(p,auth,reportError,reconnect=false) {
  if(authSubmitting.has(p.id))return false;
  const error=authError(p,auth);
  if(error){reportError(error);return false;}
  authSubmitting.add(p.id);render();
  try{
    await saveQueue;
    if(!daemonReady||!daemonOnline||!lastSaveSucceeded){reportError('Сначала восстанови связь с демоном и сохрани настройки.');return false;}
    const current=findProfile(p.id);
    if(!current||current.authMode!==p.authMode){reportError('Настройки профиля изменились. Проверь данные авторизации и повтори попытку.');return false;}
    p=current;
    const gateway=ciscoServer(p)?.name;
    if(gateway){
      if(auth.gateway!==gateway){reportError('Сервер изменился. Повтори вход.');return false;}
      const login={username:auth.username+'@'+gateway,secret:auth.secret};
      return await (reconnect?reconnectProfile(p,login):startConnection(p,login));
    }
    const awaiting=!reconnect&&getRuntime(p).status==='auth_required';
    if(!awaiting&&!isOwn(p)&&!p.configs.some(eligibleConfig)){reportError('Включи хотя бы одну конфигурацию и сервер в ней.');return false;}
    const draft=cardAuthDraft(p);
    draft.username=auth.username;draft.usernameDirty=true;draft.secret=auth.secret;draft.error='';
    credentials.set(p.id,{password:p.authMode==='password'?auth.secret:''});
    settingsDrafts.delete(p.id);
    // A request can reach the daemon even if its HTTP response is lost. Never
    // offer the same OTP again after an attempted send, including failed sends.
    clearOneTimeCode(p);
    const accepted=await (reconnect?reconnectProfile(p,auth):awaiting?command('auth',p.id,auth):startConnection(p,auth));
    if(accepted){if(draft.username===auth.username)draft.usernameDirty=findProfile(p.id)?.username!==auth.username;}
    else reportError(p.authMode==='otp'?'Отправка не подтверждена. Проверь статус и введи новый код перед повторной попыткой.':'Отправка не подтверждена. Проверь связь с демоном и повтори попытку.');
    return accepted;
  }finally{authSubmitting.delete(p.id);render();}
}
async function submitCardAuth(form,reconnect=false) {
  const p=findProfile(form.dataset.profile);
  if(!p||p.type!=='openvpn')return;
  const data=new FormData(form),draft=cardAuthDraft(p);
  const auth={username:String(data.get('username')||'').trim(),secret:String(data.get('secret')||'')};
  draft.username=auth.username;draft.usernameDirty=true;draft.secret=auth.secret;draft.error='';
  const accepted=await sendProfileAuth(p,auth,message=>{draft.error=message;render();},reconnect);
  if(!accepted&&draft.error){
    const input=document.getElementById(`card-${!auth.username?'username':'secret'}-${p.id}`);
    if(input?.isConnected)input.focus();
  }
}
function ciscoServer(p){
  return p?.configs?.flatMap(c=>c.servers||[]).find(s=>s.type==='cstp');
}
async function connectWithDraft(p) {
  if(ciscoServer(p))return askCredentials(p);
  if(p.type!=='openvpn'||getRuntime(p).needsLogin===false)return startConnection(p);
  const draft=cardAuthDraft(p),auth={username:draft.username.trim(),secret:draft.secret};
  if(authError(p,auth))return askCredentials(p);
  return sendProfileAuth(p,auth,message=>toast(message,true));
}
async function startConnection(p,auth=null) {
  if(!isOwn(p)&&!p.configs.some(eligibleConfig)){toast('Включи хотя бы одну конфигурацию и сервер в ней.',true);return false;}
  const saved=credentials.get(p.id)||{};
  connectionRequests.add(p.id);render();
  try{return await command('connect',p.id,auth||{username:p.username||'',secret:p.authMode==='password'?saved.password||'':''});}
  finally{connectionRequests.delete(p.id);render();}
}
async function reconnectProfile(p,auth=null) {
  if(reconnecting.has(p.id))return false;
  if(!isOwn(p)&&!p.configs.some(eligibleConfig)){toast('Включи хотя бы одну конфигурацию и сервер в ней.',true);return false;}
  reconnecting.add(p.id);render();
  try{
    if(p.type==='subscription')return await command('reconnect',p.id);
    // Queue acknowledgement alone is insufficient: never start a new session
    // until the daemon confirms that this profile's disconnect completed.
    if(!await command('disconnect',p.id,{}, {waitForCompletion:true}))return false;
    const current=findProfile(p.id);
    return current?await startConnection(current,auth):false;
  }finally{reconnecting.delete(p.id);render();}
}
async function reconnectWithDraft(p) {
  if(ciscoServer(p))return askCredentials(p,true);
  if(connectionPending(p))return;
  if(p.type!=='openvpn'||getRuntime(p).needsLogin===false)return reconnectProfile(p);
  if(p.authMode==='otp'){clearOneTimeCode(p);return askCredentials(p,true);}
  const draft=cardAuthDraft(p),auth={username:draft.username.trim(),secret:draft.secret};
  if(authError(p,auth))return askCredentials(p,true);
  return sendProfileAuth(p,auth,message=>toast(message,true),true);
}
function askCredentials(p,reconnect=false) {
  const draft=cardAuthDraft(p);
  const cisco=ciscoServer(p);
  modalDraft={mode:'auth',profileId:p.id,reconnect,gateway:cisco?.name};
  modal.innerHTML=`${modalHeader(`${reconnect?'Переподключить':'Подключить'} «${esc(p.name)}»`,p.authMode==='otp'?'Укажи логин и одноразовый код.':'Укажи логин и пароль для подключения.')}<form id="auth-form" class="modal-form" data-profile="${esc(p.id)}" data-reconnect="${reconnect}"><div class="modal-body">${reconnect?'<p class="muted">После подтверждения текущий профиль отключится и подключится заново.</p>':''}<div class="note muted-note">${icon('info')}${cisco?'Cisco CSTP · '+esc(cisco.name)+' · Разовый вход. Проверь адрес шлюза.':'Логин сохранится в профиле после отправки. Код или пароль используется для входа в OpenVPN.'}</div><label class="field"><span>Логин</span><input class="input" name="username" value="${esc(draft.username)}" placeholder="username" required maxlength="128" autocomplete="off" autofocus></label><label class="field"><span>${p.authMode==='otp'?'Одноразовый код':'Пароль'}</span><input class="input ${p.authMode==='otp'?'otp-input':''}" name="secret" type="password" ${p.authMode==='otp'?'inputmode="numeric" pattern="[0-9]{6,8}" minlength="6" maxlength="8"':'maxlength="512"'} value="${esc(draft.secret)}" placeholder="${p.authMode==='otp'?'••••••':'Пароль'}" required autocomplete="new-password"><small>${p.authMode==='otp'?'Код используется для одной попытки и не сохраняется.':'Пароль остаётся в памяти вкладки до её перезагрузки.'}</small></label><div class="form-error" id="modal-error" role="alert"></div></div><div class="modal-foot"><small>Авторизация в OpenVPN</small><div class="actions"><button class="button ghost" type="button" data-action="close-modal">Отмена</button><button class="button primary" type="submit">${icon(reconnect?'refresh':'power')}${reconnect?'Переподключиться':'Подключиться'}</button></div></div></form>`;
  openModal();
}
function parseRules(value) {return [...new Set(value.split('\n').map(v=>v.trim()).filter(Boolean))];}
function normalizeRoutingRule(raw) {
  if(raw.length>512)return null;
  if(/^(geoip|geosite):/.test(raw))
    return /^(geoip|geosite):[a-zA-Z0-9][a-zA-Z0-9_.:@!-]{0,119}$/.test(raw)?raw:null;
  const address=raw.replace(/^ip_cidr:/,'');
  const [ip,mask,...extra]=address.split('/');
  let bits=0;
  if(ip.includes(':')&&/^[a-fA-F0-9:.]+$/.test(ip)){
    try {
      const host=new URL('http://['+ip+']/').hostname;
      if(host.startsWith('[::ffff:'))return null;
      bits=128;
    } catch {return null;}
  } else if(ip.split('.').length===4&&ip.split('.').every(x=>/^(0|[1-9]\d{0,2})$/.test(x)&&Number(x)<=255))bits=32;
  if(bits){
    if(extra.length||mask!==undefined&&(!/^(0|[1-9]\d{0,2})$/.test(mask)||Number(mask)>bits))return null;
    return mask===undefined&&raw.startsWith('ip_cidr:')?raw+'/'+bits:raw;
  }
  const rule=raw.replace(/\/$/,'');
  const host=rule.replace(/^(domain:|domain_suffix:|full:|\*\.)/,'').replace(/\.$/,'');
  if(host.length>253||/^[0-9.]+$/.test(host)||!host.split('.').every(
    part=>/^(?!-)[a-zA-Z0-9_-]{1,63}$/.test(part)&&!part.endsWith('-')))return null;
  return rule;
}
function collectRules(draft,general=false) {
  const routing={geo:{}};
  for(const [key,,title] of ruleGroups) {
    const keep=!general||key==='block';
    const unique=new Set();
    if(keep)for(const [index,line] of draft.values[key].split('\n').entries()){
      if(!line.trim())continue;
      const rule=normalizeRoutingRule(line.trim());
      if(!rule){
        draft.tab=key;
        render();
        toast('«'+title+'», строка '+(index+1)+'. Проверь домен без пути и порта, IP, маску или код геонабора.',true);
        return null;
      }
      unique.add(rule);
    }
    const rules=[...unique];
    if(rules.length>500||rules.some(r=>r.length>512)){
      toast('До 500 правил на вкладку, каждое — до 512 символов.',true);
      return null;
    }
    const selected=keep?draft.geo[key]:[];
    if(selected.some(id=>!state.geoCatalog.some(g=>g.id===id))){
      toast('Не удалось найти выбранный геонабор. Проверь каталог.',true);
      return null;
    }
    routing[key]=rules;
    routing.geo[key]=[...selected];
  }
  return routing;
}
async function saveRoutes(p) {
  if(savingConnections.has(p.id)||savingRouting)return;
  const source=routeSource(p),item=source.linked?findRouting(source.id):null;
  if(source.linked&&!item)return toast('Выбери один профиль маршрутизации.',true);
  const routing=collectRules(item?newRouteDraft(item.routing):routeDraft(p),p.type==='direct');
  if(!routing)return;
  // Saves queue complete catalog snapshots. A second edit must see the
  // pending routes, otherwise it can silently restore the old rules.
  const previous={routing:p.routing,customRouting:p.customRouting,routingProfileId:p.routingProfileId};
  if(item)p.customRouting=p.customRouting||p.routing;
  else delete p.customRouting;
  p.routingProfileId=item?.id||'';
  p.routing=routing;
  savingConnections.add(p.id);
  render();
  try {
    if(!await persist()){
      if(findProfile(p.id)===p)Object.assign(p,previous);
      return;
    }
    routingSources.delete(p.id);
    if(!item)routeDrafts.delete(p.id);
    addEvent('Маршрутизация сохранена',`${p.name} · ${rulesLabel(countRules({routing}))}`);
    toast('Правила сохранены.');
  } finally {savingConnections.delete(p.id);render();}
}
async function saveSettings(form) {
  const p=findProfile(form.dataset.profile),d=settingsDraft(p);
  if(!d.name.trim()){document.getElementById('settings-error').textContent='Укажи название профиля.';return;}
  if(p.type==='subscription'){
    if(d.protocolPolicy?.endsWith(':')){document.getElementById('settings-error').textContent='Разреши хотя бы один протокол.';return;}
    p.protocolPolicy=d.protocolPolicy||'';
  }
  p.name=d.name.trim();p.description=d.description.trim();p.authMode=d.authMode;
  p.icon=profileIconId(d.icon);
  if(readiness.autoConnect===true)p.autoConnect=d.autoConnect===true;
  if(p.type!=='direct')p.networkFilters=d.networkFilters;
  if(p.type==='openvpn'){p.username=d.username.trim();credentials.set(p.id,{password:d.authMode==='password'?d.password:''});cardAuthDrafts.delete(p.id);}
  if(await persist()){addEvent('Настройки профиля сохранены',p.name);render();toast('Настройки сохранены.');}
}
async function saveGeoForm(form) {
  const data=new FormData(form),id=form.dataset.id||createId('geo');
  const entry={id,name:String(data.get('name')||'').trim(),kind:String(data.get('kind')),code:String(data.get('code')||'').trim().toLowerCase(),sourceUrl:String(data.get('sourceUrl')||'').trim()};
  const error=message=>{document.getElementById('geo-error').textContent=message;};
  if(!entry.name)return error('Укажи название набора.');
  if(!form.dataset.id&&state.geoCatalog.length>=200)return error('Можно сохранить до 200 наборов.');
  const normalized=normalizeState({...state,geoCatalog:[entry]}).geoCatalog[0];
  if(!normalized)return error('Проверь тип и код категории: латинские буквы, цифры, _, -, ., :, @.');
  if(!normalized.sourceUrl)return error('Нужна публичная HTTPS-ссылка без логина, пароля, параметров запроса и фрагмента.');
  if(state.geoCatalog.some(g=>g.id!==id&&g.kind===entry.kind&&g.code===entry.code))return error('Набор с таким типом и кодом уже есть в каталоге.');
  const existing=state.geoCatalog.findIndex(g=>g.id===id);
  if(existing>=0)state.geoCatalog[existing]=normalized;else state.geoCatalog.push(normalized);
  if(await persist()){selectedGeoId=id;catalogSearch="";editingGeoId=null;geoFormDraft=null;render();toast('Набор сохранён. Его можно выбрать в профилях.');}
}
async function deleteGeo(id) {
  const entry=state.geoCatalog.find(g=>g.id===id);if(!entry)return;
  const usedBy=state.profiles.filter(p=>['proxy','ignore','block'].some(k=>[p.routing,p.customRouting].some(r=>r?.geo?.[k]?.includes(id)||r?.[k]?.includes(`${entry.kind}:${entry.code}`))||routeDrafts.get(p.id)?.geo[k]?.includes(id)||parseRules(routeDrafts.get(p.id)?.values[k]||'').includes(`${entry.kind}:${entry.code}`)));
  if(!routingCatalog)return toast('Сначала загрузи профили маршрутизации, чтобы проверить использование набора.',true);
  const referenced=routes=>ruleGroups.some(([key])=>routes.geo[key].includes(id));
  if(routingCatalog.profiles.some(item=>referenced(item.routing))||[...routingEdits.values()].some(referenced))
    return toast('Этот набор выбран в профиле маршрутизации. Сначала убери его из правил.',true);
  if(usedBy.length)return toast(`Набор используется: ${usedBy.map(p=>p.name).join(', ')}. Сначала убери его из правил этих профилей.`,true);
  state.geoCatalog=state.geoCatalog.filter(g=>g.id!==id);
  if(editingGeoId===id){editingGeoId=null;geoFormDraft=null;}
  if(await persist()){render();toast('Набор удалён из каталога.');}
}
async function saveGlobalSettings(form) {
  const data=new FormData(form),next={};
  next.disableIPCheck=!data.has("checkIP");
  next.ipMode=readiness.ipModeControl===true?data.get('ipMode'):state.settings.ipMode||'auto';
  if(!['auto','ipv4','ipv6'].includes(next.ipMode)){document.getElementById('global-settings-error').textContent='Выбери Auto, IPv4 или IPv6.';return;}
  next.probeConcurrency=readiness.probeConcurrency===true?Number(data.get('probeConcurrency')):state.settings.probeConcurrency??8;
  if(![4,8,16].includes(next.probeConcurrency)){document.getElementById('global-settings-error').textContent='Выбери 4, 8 или 16 одновременных проверок.';return;}
  const bounds={subscriptionRefreshMinutes:[5,1440],geoRefreshHours:[1,168],pingIntervalSeconds:[10,3600],switchThresholdMs:[20,5000],switchCooldownSeconds:[0,3600]};
  for(const [key,[min,max]] of Object.entries(bounds)){
    const raw=String(data.get(key)||'').trim(),value=Number(raw);
    if(!raw||!Number.isInteger(value)||value<min||value>max){document.getElementById('global-settings-error').textContent='Укажи целые значения в допустимых диапазонах.';return;}
    next[key]=value;
  }
  state.settings=next;if(await persist()){globalSettingsDraft=null;render();toast('Настройки переданы демону.');}
}
let transferring = false;
window.hvpnCanSync = () => !pendingSaves && !globalSettingsDraft && !modal.open && !window.hvpnHasDrafts();
window.hvpnAfterSync = async () => {
  try {
    await readRoutingProfiles();
    acceptEnvelope(await api('/api/hvpn/reload-catalog'));
    render();
    toast('Данные синхронизированы.');
  } catch { toast('Данные сохранены. Обнови каталог.',true); }
};
function exportOptions(nearby=false) {
  const revision = daemonRevision, libraryRevision = routingCatalog.revision;
  const profiles = state.profiles, routes = routingCatalog.profiles;
  const free = new Set(sourceLibrary.filter(s=>!s.users.length).map(s=>s.id));
  const sources = [...sourceLibrary].sort((a,b)=>Number(free.has(b.id))-Number(free.has(a.id)));
  const row = (group,id,name,parent='',hint='') => `<label class="transfer-entry${parent?' child':''}">
    <input type="checkbox" name="${group}" value="${esc(id)}" data-parent="${esc(parent)}" checked>
    <span>${esc(name)}</span><small>${esc(hint)}</small></label>`;
  const group = (title,items) => items.length ? `<section class="transfer-group"><h3>${title}</h3>${items.join('')}</section>` : '';
  modal.innerHTML = (nearby ? modalHeader('Что передать','Выбери данные. На следующем шаге укажи получателя в локальной сети.') : modalHeader('Экспорт данных','Источники можно перенести без профилей. На следующем шаге выбери, защищать ли файл паролем.')) + `
    <div class="transfer-tools"><button class="button" data-all="yes">Выбрать всё</button><button class="button" data-all="no">Снять выбор</button>
      ${free.size?'<button class="button" data-all="free">Только без профиля</button>':''}<small id="transfer-count" role="status"></small></div>
    <div class="transfer-options">
      ${group('Источники',sources.map(s=>row('sourceIds',s.id,s.name,'',
        ({url:'Подписка',vless:'VLESS',static:staticProtocol(s)}[s.kind]||typeName(s.type))+(free.has(s.id)?' · без профиля':''))))}
      ${group('Профили и конфигурации',profiles.map(p=>row('profiles',p.id,p.name)+
        p.configs.map(c=>row('configs',c.id,c.name,p.id)).join('')+
        (p.archive?.length?row('archives',p.id,'Архив серверов',p.id,String(p.archive.length)):'')))}
      ${group('Профили маршрутизации',routes.map(r=>row('routes',r.id,r.name)))}
      ${group('GeoIP и GeoSite',state.geoCatalog.map(g=>row('geo',g.id,g.name,'',g.kind+':'+g.code)))}
      ${group('Прочее',[row('settings','settings','Общие настройки'),geodataStatus?.version?row('databases','databases','Файлы баз GeoIP и GeoSite'):''])}
    </div>
    <p class="form-note">${icon('lock')}Связанные источники, правила и геонаборы включены автоматически.</p>
    <div class="form-error" role="alert"></div>
    <div class="modal-foot"><button class="button" data-action="close-modal">Отмена</button>
    <button class="button primary" id="export-file">Продолжить</button></div>`;
  const boxes = [...modal.querySelectorAll('input')], next = modal.querySelector('#export-file');
  if (nearby) for (const box of boxes) box.checked=false;
  const explicit = new Set(nearby?[]:boxes.filter(box=>box.name!=='sourceIds'||free.has(box.value)));
  const chosen = group => boxes.filter(el=>el.name===group && el.checked).map(el=>el.value);
  function refresh() {
    const ids = chosen('profiles'), neededRoutes = new Set(), neededGeo = new Set();
    const includeGeo = rules => Object.values(rules?.geo||{}).flat().forEach(id=>neededGeo.add(id));
    for (const p of profiles) if (ids.includes(p.id)) {
      neededRoutes.add(p.routingProfileId);
      includeGeo(p.routing);
      includeGeo(p.customRouting);
    }
    for (const box of boxes) {
      if (box.dataset.parent) {
        box.disabled = !ids.includes(box.dataset.parent);
        box.checked = !box.disabled && explicit.has(box);
      }
      if (box.name==='routes') {
        box.disabled = neededRoutes.has(box.value);
        box.checked = box.disabled || explicit.has(box);
      }
    }
    const selectedConfigs = new Set(chosen('configs')), linked = new Set();
    for (const p of profiles) if (ids.includes(p.id)) {
      linked.add(p.customSourceId);
      for (const c of p.configs) if (selectedConfigs.has(c.id)) linked.add(c.sourceId);
    }
    for (const box of boxes) if (box.name==='sourceIds') {
      box.disabled = linked.has(box.value);
      box.checked = box.disabled || explicit.has(box);
    }
    const selected = chosen('routes');
    for (const r of routes) if (selected.includes(r.id)) includeGeo(r.routing);
    for (const box of boxes) if (box.name==='geo') {
      box.disabled = neededGeo.has(box.value);
      box.checked = box.disabled || explicit.has(box);
    }
    const count = boxes.filter(box=>box.checked).length;
    modal.querySelector('#transfer-count').textContent = `Выбрано ${count} из ${boxes.length}`;
    next.disabled = !count;
  }
  for (const button of modal.querySelectorAll('[data-all]')) button.onclick = () => {
    explicit.clear();
    for (const box of boxes) {
      const standalone = box.name==='sourceIds' && free.has(box.value);
      box.checked = button.dataset.all==='yes' || (button.dataset.all==='free' && standalone);
      if (box.checked && (box.name!=='sourceIds'||standalone)) explicit.add(box);
    }
    refresh();
  };
  for (const box of boxes) box.onchange = () => {
    if (box.checked) explicit.add(box);
    else explicit.delete(box);
    if (box.name==='profiles') for (const child of boxes) if (child.dataset.parent===box.value) {
      if (box.checked) explicit.add(child);
      else explicit.delete(child);
    }
    refresh();
  };
  next.onclick = () => transferFile('export', {revision,libraryRevision,profiles:chosen('profiles'),
    sourceIds:chosen('sourceIds'),configs:chosen('configs'),archives:chosen('archives'),routes:chosen('routes'),geo:chosen('geo'),
    settings:!!chosen('settings').length,databases:!!chosen('databases').length},nearby);
  refresh();
  openModal();
}

async function transferFile(op,choice,nearby=false) {
  if (transferring) return;
  if (pendingSaves || globalSettingsDraft) return toast('Сначала сохрани изменения настроек.',true);
  transferring = true;
  let committed = false;
  try {
    if (op==='export' && !choice) {
      await readRoutingProfiles();
      if (routingLoadError) throw new Error('Не удалось прочитать профили маршрутизации.');
      return exportOptions(nearby);
    }
    if (choice) {
      modal.querySelector('.form-error').textContent = '';
      modal.querySelector('#export-file').disabled = true;
    }
    const result = await window.webkit.messageHandlers.hvpnTransfer.postMessage({op,...(choice?{choice}:{}),...(nearby?{nearby:true}:{})});
    if (result==='sent') { closeModal();toast('Данные переданы. Заверши импорт на втором устройстве.');return; }
    if (result==='cancel') return;
    if (result==='saved' || result==='savedPlain') {
      closeModal();
      toast(result==='savedPlain'?'Файл сохранён без пароля.':'Зашифрованный файл сохранён.');
    } else if (result==='imported') {
      committed = true;
      await readRoutingProfiles();
      acceptEnvelope(await api('/api/hvpn/reload-catalog'));
      render();
      toast('Данные импортированы.');
    }
  } catch (err) {
    const message = committed ? 'Импорт завершён. Не удалось обновить экран. Открой Hvpn заново.' : err.message;
    if (modal.open) modal.querySelector('.form-error').textContent = message;
    else toast(message,true);
  } finally {
    transferring=false;
    const next = modal.querySelector('#export-file');
    if (choice && next) next.disabled = !modal.querySelector('input:checked');
  }
}

function copyNameTaken(name) {
  return state.profiles.some(p=>p.name.trim().toLowerCase()===name.toLowerCase());
}
function showProfileCopy(p) {
  if(!daemonReady)return toast('Дождись синхронизации профилей.',true);
  if(!readiness.profileCopy)return toast('Для копирования профилей обнови службу через Hvpn.pkg.',true);
  if(state.profiles.length>=40)return toast('Можно создать до 40 профилей.',true);
  if(pendingSaves)return toast('Дождись сохранения настроек.',true);
  let name, index=1;
  do {
    const suffix=' · копия'+(index===1?'':' '+index);
    name=p.name.slice(0,80-suffix.length).replace(/[\uD800-\uDBFF]$/,'').trimEnd()+suffix;
    index++;
  } while(copyNameTaken(name));
  modalDraft={mode:'copy-profile',profileId:p.id,newProfileId:createId(),revision:daemonRevision};
  modal.innerHTML=`${modalHeader('Копировать профиль',`Исходный профиль «${esc(p.name)}»`)}
    <form id="copy-profile-form" class="modal-form">
      <div class="modal-body">
        <label class="field"><span>Название копии</span><input class="input" name="name" value="${esc(name)}" maxlength="80" required autocomplete="off" autofocus></label>
        <p class="muted">Подключим те же источники. Фильтры, ручные отключения и правила можно менять отдельно. Автоподключение будет выключено.</p>
        <div id="modal-error" class="form-error" role="alert"></div>
      </div>
      <div class="modal-foot"><small>Копия появится сразу под оригиналом.</small><div class="actions">
        <button class="button ghost" type="button" data-action="close-modal">Отмена</button>
        <button class="button primary" type="submit">${icon('copy')}Создать копию</button>
      </div></div>
    </form>`;
  openModal();
  modal.querySelector('input').select();
}
async function saveProfileCopy(form) {
  const d=modalDraft;
  if(d?.mode!=='copy-profile'||d.saving)return;
  const name=form.elements.namedItem('name').value.trim();
  if(!name||copyNameTaken(name))return showFormError('Укажи новое название профиля.');
  if(!daemonReady||pendingSaves)return showFormError('Дождись синхронизации профилей.');
  d.saving=true;
  modal.querySelectorAll('button,input').forEach(el=>el.disabled=true);
  try {
    const {profileId,newProfileId,revision}=d;
    acceptEnvelope(await api('/api/hvpn/copy-profile',{profileId,newProfileId,name,revision}));
    if(!findProfile(newProfileId))throw new Error('Не удалось получить копию. Обнови список профилей.');
    d.saving=false;
    closeModal();
    filterText='';filterType='all';
    navigate(`profile/${newProfileId}/routing`);
    toast('Копия создана. Теперь у неё свои правила.');
  } catch(error) {
    if(error.status===409){
      try {acceptEnvelope(await api('/api/hvpn/state'));d.revision=daemonRevision;render();} catch {}
    }
    showFormError(daemonOnline?error.message:'Нет связи с демоном. Проверь список профилей.');
  } finally {
    d.saving=false;
    modal.querySelectorAll('button,input').forEach(el=>el.disabled=false);
  }
}
function configRemovalError(p,c) {
  if(!daemonOnline||!daemonReady)return 'Сначала восстанови связь с демоном.';
  const r=getRuntime(p);
  if(connectionPending(p)||r.status==='connecting'||isBusy('refresh',p.id,c.id))
    return 'Дождись завершения подключения или обновления и повтори удаление.';
  if(r.status!=='on')return '';
  const selected=r.selectedConfigId||r.workRoutes?.configId;
  const node=r.selectedServerId;
  const providesNode=source=>source.enabled&&source.servers?.some(s=>s.id===node&&s.enabled&&!s.filtered);
  const inUse=p.type==='openvpn'?(!selected||c.id===selected):
    (!node||providesNode(c)&&!p.configs.some(other=>other!==c&&providesNode(other)));
  return inUse?'Конфигурация используется для подключения. Сначала отключи профиль.':'';
}
function confirmConfigRemoval(p,c) {
  const error=configRemovalError(p,c);
  modalDraft={mode:'delete-config',profileId:p.id,configId:c.id,saving:false};
  const text=p.configs.length===1?'Это последняя конфигурация. Профиль и его правила сохранятся.':'Остальные конфигурации и правила профиля сохранятся.';
  const archive=p.type==='subscription'&&c.servers?.length?' Серверы, которых нет в других источниках, перейдут в архив выключенными.':'';
  modal.innerHTML=`${modalHeader('Удалить конфигурацию?',`«${esc(c.name)}» из профиля «${esc(p.name)}»`)}
    <form id="delete-config-form" class="modal-form">
      <div class="modal-body"><p class="muted">${text}${archive}${c.sourceId?' Источник останется в библиотеке.':''}</p><div id="modal-error" class="form-error" role="alert">${error}</div></div>
      <div class="modal-foot"><small></small><div class="actions">
        <button type="button" class="button ghost" data-action="close-modal">Отмена</button>
        <button type="submit" class="button danger"${error?' disabled':''}>${icon('trash')}Удалить</button>
      </div></div>
    </form>`;
  openModal();
}
async function removeConfig() {
  const draft=modalDraft;
  if(draft?.mode!=='delete-config'||draft.saving)return;
  const p=findProfile(draft.profileId),c=p?.configs.find(row=>row.id===draft.configId);
  if(!c||p.type==='direct')return showFormError('Список конфигураций изменился. Открой его заново.');
  const error=configRemovalError(p,c);
  if(error)return showFormError(error);
  if(pendingSaves)return showFormError('Дождись сохранения изменений и повтори удаление.');
  const configs=p.configs.filter(row=>row!==c);
  const next={...state,profiles:state.profiles.map(row=>row===p?{...p,configs}:row)};
  draft.saving=true;
  modal.querySelectorAll('button').forEach(button=>button.disabled=true);
  const saved=await persist(next);
  draft.saving=false;
  if(!saved){
    modal.querySelectorAll('button').forEach(button=>button.disabled=false);
    return showFormError('Не удалось удалить конфигурацию. Проверь список и повтори попытку.');
  }
  sourceSecrets.delete(c.id);
  serverSearch.delete(c.id);
  catalogErrors.delete(c.id);
  if(!configs.some(row=>row.id===pickedSources.get(p.id))){
    const neighbor=configs[Math.min(p.configs.indexOf(c),configs.length-1)];
    if(neighbor)pickedSources.set(p.id,neighbor.id);
    else pickedSources.delete(p.id);
  }
  sourceTables.set(p.id,'');
  closeModal();
  render();
  toast('Конфигурация удалена.');
}
function confirmDelete(p) {
  modalDraft={mode:'delete',profileId:p.id};
  modal.innerHTML=`${modalHeader('Удалить профиль?',`«${esc(p.name)}» будет удалён из локальной службы.`)}<form id="delete-form" class="modal-form"><div class="modal-body"><p class="muted">Будут удалены настройки профиля, его правила и список конфигураций.</p></div><div class="modal-foot"><small>Удаление будет сохранено у демона.</small><div class="actions"><button class="button ghost" type="button" data-action="close-modal">Отмена</button><button class="button danger" type="submit">${icon('trash')}Удалить</button></div></div></form>`;openModal();
}

document.addEventListener('keydown',event=>{
  const picker=document.querySelector('.config-picker[open]');
  if(!modal.open && event.target.matches('[data-action=route-tab]') && ['ArrowDown','ArrowUp','Home','End'].includes(event.key)){
    const tabs=[...event.target.parentElement.querySelectorAll('button')];
    const index=event.key==='Home'?0:event.key==='End'?tabs.length-1:(tabs.indexOf(event.target)+(event.key==='ArrowUp'?-1:1)+tabs.length)%tabs.length;
    event.preventDefault();
    tabs[index].focus();tabs[index].click();
    return;
  }
  if(!modal.open && event.key==='Escape' && mounted?.draft.expanded){
    mounted.draft.expanded=false;render();
  }
  if(!modal.open && (event.metaKey || event.ctrlKey) && event.key.toLowerCase()==='s' && app.querySelector('.route-editor')?.offsetWidth){
    event.preventDefault();
    app.querySelector('[data-action=save-routing-profile],[data-action=save-routes]')?.click();
  }
  if(picker&&event.key==='Escape'){picker.open=false;picker.querySelector('summary').focus();}
});
document.addEventListener('click',async event=>{
  const picker=document.querySelector('.config-picker[open]');
  if(picker&&!event.target.closest('.config-picker summary'))picker.open=false;
  if(event.target.closest('.skip-link')){
    event.preventDefault();
    document.getElementById('page-content')?.focus();
    return;
  }
  if(event.target.closest('.nav a[href="#geodata"]'))catalogTarget=null;
  const rowLink = event.target.closest('.directory-item');
  if(rowLink && compactWindow.matches){
    compactList=false;
    if(rowLink.hash===location.hash)render();
  }
  const button=event.target.closest('[data-action]');
  if(!button||button.disabled)return;
  const action=button.dataset.action;
  const p=findProfile(button.dataset.profile);
  const c=p?.configs.find(c=>c.id===button.dataset.config);
  const serverContainer=button.dataset.scope==='archive'&&p?{servers:p.archive}:c;
  if(action==='check-update'||action==='install-update')return requestUpdate(action==='check-update'?'check':'install');
  if(action==='new-source')return chooseSourceKind();
  if(['edit-source','delete-source','refresh-source','ping-source'].includes(action)){
    const source=sourceLibrary.find(s=>s.id===lastSource);
    if(!source)return;
    if(action==='edit-source'||action==='delete-source')return editSource(source,action==='delete-source');
    return command(action,'',{configId:source.id,serverId:button.dataset.server||''});
  }
  if(action==='add-network'||action==='request-ssid')return addNetwork(button,action==='request-ssid');
  if(action==='remove-network'){
    const n=state.knownNetworks[Number(button.dataset.index)];
    if(!n||state.profiles.some(p=>p.networkFilters?.some(f=>sameNetwork(n,f))))return;
    if(await persist({...state,knownNetworks:state.knownNetworks.filter(v=>v!==n)})){
      for(const d of settingsDrafts.values())d.networkFilters=d.networkFilters.filter(f=>!sameNetwork(f,n));
    }
    return;
  }
  if(action==='reset-appearance'){
    for(const [kind,percent] of Object.entries(defaults))saveBackground(kind,percent);
    toast('Восстановлено оформление по умолчанию.');return;
  }
  if(action==='step-appearance'){
    const slider=document.getElementById('background-'+button.dataset.kind);
    slider.value=slider.valueAsNumber+Number(button.dataset.step);
    slider.dispatchEvent(new Event('input',{bubbles:true}));return;
  }
  if(action==='open-catalog'){
    catalogTarget={id:p?.id||currentRoute.id,custom:!!p};
    catalogSearch='';
    return;
  }
  if(action==='select-geo'){selectedGeoId=button.dataset.geo;render();return;}
  if(action==='assign-geo'){
    const target=catalogDestination(),id=button.dataset.geo;
    if(!target||!state.geoCatalog.some(g=>g.id===id))return;
    const {draft,href}=target, list=draft.geo[draft.tab];
    const remove=list.includes(id);
    draft.geo[draft.tab]=remove?list.filter(item=>item!==id):[...list,id];
    navigate(href);
    toast(remove?'Набор убран из черновика.':'Набор добавлен в черновик.');
    return;
  }
  if(action==='show-commands'){showCommands=true;if(currentRoute.page==='history')render();return;}
  if(action==='select-command'){selectedCommand=button.dataset.key;render();return;}
  if(action==='retry-daemon'){void pollDaemon();return;}
  if(action==='toggle-list'){
    const section=button.dataset.section;
    if(compactWindow.matches){
      if(button.closest('.directory-sidebar')){
        compactList=false;
        if(location.hash.split('/').length===1)navigate(section==='settings'?'settings/'+settingsSection:section==='sources'?'sources/'+(lastSource||'empty'):section==='routing'?'routing/'+(currentRoute.id||'new'):`profile/${currentRoute.id}/configs`);
      }else compactList=true;
    }else if(hiddenLists.has(section))hiddenLists.delete(section);else hiddenLists.add(section);
    render();
    app.querySelector('.list-toggle')?.focus({preventScroll:true});
    return;
  }
  if(action==='edit-rules'&&p){
    assignmentReturn={id:p.id,route:button.hash.slice('#routing/'.length)};
    return;
  }
  if(action==='undo-assignment'&&p){routingSources.delete(p.id);render();return;}
  if(action==='expand-server'&&serverContainer){
    const id=button.dataset.config;
    expandedServers.set(id,expandedServers.get(id)===button.dataset.server?'':button.dataset.server);
    render();
    const detail=document.getElementById(button.getAttribute('aria-controls'));
    if(detail)detail.scrollIntoView({block:'nearest'});
    return;
  }
  if(action==='select-source'&&c){
    pickedSources.set(p.id,c.id);
    if(c.servers?.length>1)sourceTables.set(p.id,c.id);
    else sourceTables.delete(p.id);
    render();return;
  }
  if(action==='sources'&&p){
    sourceTables.set(p.id,'');render();
    app.querySelector('.config-row[aria-current] .source-pick')?.focus();
    return;
  }
  if(action==='rule-help')return ruleHelp();
  if(action==='expand-editor'){
    const draft=editorDraft(button);
    draft.expanded=!draft.expanded;render();
    document.getElementById('route-input')?.focus();
    return;
  }
  if(action==='toggle-filter'){
    showTypeFilter=!showTypeFilter;
    if(!showTypeFilter)filterType='all';
    render();
    if(showTypeFilter)document.getElementById('profile-filter').focus();
    return;
  }
  if(action==='nearby-send')return transferFile('export',null,true);
  if(action==='nearby-receive')return transferFile('import',null,true);
  if(action==='nearby-devices')return transferFile('devices',null,true);
  if(action==='export-backup')return transferFile('export');
  if(action==='import-backup')return transferFile('import');
  if(action==='toggle-profile'&&p){
    expandedProfile=expandedProfile===p.id?null:p.id;
    render();
    if(!expandedProfile)document.getElementById(`details-${p.id}`)?.closest('article')?.querySelector('.profile-toggle')?.focus({preventScroll:true});
  }
  else if(action==='select-public')button.select();
  else if(action==='toggle-sidebar'){sidebarCollapsed=!sidebarCollapsed;render();sidebar?.postMessage(sidebarCollapsed).catch(()=>{});}
  else if(action==='history-refresh')void loadHistory();
  else if(action==='history-more')void loadHistory(true);
  else if(action==='history-tab'){showCommands=false;historyState.kind=button.dataset.kind==='measurements'?'measurements':'switches';void loadHistory();}
  else if(action==='add-profile')showProfileModal();
  else if(action==='library')openSourceLibrary(p);
  else if(action==='source-filters'&&p&&c)openSourceFilters(p,c);
  else if(action==='edit-endpoint'&&p&&isOwn(p))showProfileModal(p,null,'edit-endpoint');
  else if(action==='reset-icon')button.form.querySelector('input[name="icon"][value=""]').click();
  else if(action==='close-modal')closeModal();
  else if(action==='choose-type'){if(modalDraft?.saving)return;captureProfileDraft();modalDraft.type=button.dataset.type==='vless'?'subscription':button.dataset.type;modalDraft.sourceKind=button.dataset.type==='vless'?'vless':'url';renderProfileModal();}
  else if(action==='add-vless-row'){
    if(modalDraft?.saving)return;
    captureProfileDraft();
    const existing=modalDraft.mode==='add-vless'?(findProfile(modalDraft.profileId)?.configs.length||0):0;
    if(existing+modalDraft.vlessConfigs.length>=100)return toast('До 100 конфигураций в профиле.',true);
    modalDraft.vlessConfigs.push({id:createId('config'),name:'',key:''});
    renderProfileModal();modal.querySelector(`[name="vlessName-${modalDraft.vlessConfigs.length-1}"]`)?.focus();
  }
  else if(action==='remove-vless-row'){
    if(modalDraft?.saving)return;
    captureProfileDraft();const index=Number(button.dataset.index);
    if(modalDraft.vlessConfigs.length>1&&Number.isInteger(index)&&index>=0&&index<modalDraft.vlessConfigs.length){modalDraft.vlessConfigs.splice(index,1);renderProfileModal();}
  }
  else if(action==='choose-files')document.getElementById('config-files').click();
  else if(action==='choose-certs')document.getElementById('cert-files').click();
  else if(action==='add-source'){captureProfileDraft();if(modalDraft.sources.length>=100)return toast('До 100 конфигураций в профиле.',true);modalDraft.sources.push({name:'',url:''});renderProfileModal();modal.querySelector(`[name="sourceName-${modalDraft.sources.length-1}"]`)?.focus();}
  else if(action==='remove-source'){captureProfileDraft();modalDraft.sources.splice(Number(button.dataset.index),1);renderProfileModal();}
  else if(action==='reveal'){const input=document.getElementById(button.dataset.target);input.type=input.type==='password'?'text':'password';button.setAttribute('aria-label',input.type==='password'?'Показать значение':'Скрыть значение');button.title=button.getAttribute('aria-label');}
  else if(action==='edit-profile'&&p)navigate(`profile/${p.id}/settings`);
  else if(action==='add-config'&&p)showProfileModal(p,null,'add-config');
  else if(action==='add-vless'&&p)showVlessModal(p);
  else if(action==='edit-vless'&&p&&c)showVlessModal(p,c);
  else if(action==='edit-config'&&c)showProfileModal(p,c,'edit-config');
  else if(action==='edit-geo'){editingGeoId=button.dataset.geo;geoFormDraft=null;render();document.getElementById('geo-name')?.focus();}
  else if(action==='delete-geo')deleteGeo(button.dataset.geo);
  else if(action==='refresh-geodata'){
    if(readiness.geoUpdates!==true)return toast('Для обновления GeoIP/GeoSite установи новый пакет Hvpn.',true);
    await command('refresh-geodata','');
  }
  else if(action==='cancel-geo'){editingGeoId=null;geoFormDraft=null;render();}
  else if((action==='connect'||action==='auth')&&p)await connectWithDraft(p);
  else if(action==='reconnect'&&p)await reconnectWithDraft(p);
  else if(action==='disconnect'&&p)await command('disconnect',p.id);
  else if(action==='start-routing')await command('start-routing','general');
  else if(action==='stop-routing')await command('stop-routing','general');
  else if(['refresh-profile','refresh-config','load-servers'].includes(action)&&p?.type==='subscription'){
    if(c&&!sourceConfigured(c))showProfileModal(p,c,'edit-config');
    else refreshCatalogs(p,c?[c.id]:null);
  }
  else if(['refresh-profile','refresh-config'].includes(action)&&p?.type==='openvpn'){if(c)showProfileModal(p,c,'edit-config');else toast('Для обновления выбери «Изменить» у нужного комплекта.');}
  else if(['ping-profile','ping-config'].includes(action)&&p)await command(action,p.id,c?{configId:c.id}:{});
  else if(['server-priority-up','server-priority-down'].includes(action)&&serverContainer){if(adjustServerPriority(serverContainer,button.dataset.server,action==='server-priority-up'?1:-1)){persist();render();}}
  else if(action==='ping-server'&&serverContainer){const server=serverContainer.servers?.find(s=>s.id===button.dataset.server),key=server&&probeKey(p.id,server.id);if(server?.enabled&&!server.filtered&&!serverProbeState(serverSupport.get(key),serverProbes.get(key)).blocked)await command('ping-server',p.id,{serverId:server.id,...(button.dataset.scope==='archive'?{}:{configId:c.id})});}
  else if(action==='toggle-server'&&serverContainer){if(toggleServer(serverContainer,button.dataset.server)){persist();render();}}
  else if(action==='toggle-config'&&c){c.enabled=!c.enabled;persist();render();}
  else if(action==='browser-diagnostic'&&p)await browserDiagnostic(p,button.dataset.check);
  else if(action==='refresh-services'&&p)await refreshServiceCatalog(p);
  else if(action==='preview-service-routes'&&p){
    routePreview={id:p.id,revision:daemonRevision,hosts:eligibleDomains(p,p.accessChecks.map(item=>accessResult(p,item)))};render();
  }
  else if(action==='apply-service-routes'&&p)await addServiceRoutes(p);
  else if(action==='cancel-service-routes'){routePreview=null;render();}
  else if(action==='check-access'&&p)await command('check-access',p.id,{checkId:button.dataset.check});
  else if(action==='check-access-all'&&p)await command('check-access-all',p.id);
  else if(action==='edit-access-site'&&p){const item=p.accessChecks.find(x=>x.id===button.dataset.check);if(item){accessDrafts.set(p.id,{...item});render();document.getElementById(`access-url-${p.id}`)?.focus();}}
  else if(action==='cancel-access-edit'&&p){accessDrafts.delete(p.id);render();}
  else if(action==='remove-access-site'&&p){p.accessChecks=p.accessChecks.filter(x=>x.id!==button.dataset.check);accessResults.delete(probeKey(p.id,button.dataset.check));if(accessDrafts.get(p.id)?.id===button.dataset.check)accessDrafts.delete(p.id);persist();render();}
  else if(action==='route-source'&&p){
    routingSources.set(p.id,{...routeSource(p),linked:button.dataset.mode==='linked'});
    render();
  }
  else if(action==='route-tab'){const draft=editorDraft(button);if(draft){draft.tab=button.dataset.tab;render();}}
  else if(action==='retry-routing')void readRoutingProfiles();
  else if(action==='cancel-routing'){routingEdits.delete(currentRoute.id);navigate('routing');}
  else if(action==='delete-routing-profile')removeRoutingProfile();
  else if(action==='save-routing-profile')await saveRoutingProfile();
  else if(action==='save-routes'&&p)saveRoutes(p);
  else if(action==='copy-profile'&&p&&p.type!=='direct')showProfileCopy(p);
  else if(action==='delete-profile'&&p&&p.type!=='direct')confirmDelete(p);
  else if(action==='delete-config'&&c)confirmConfigRemoval(p,c);
  else if(['move-up','move-down'].includes(action)&&p){if(moveProfile(state,p.id,action==='move-up'?-1:1)&&await persist()){addEvent('Приоритет изменён',p.name);render();const row=document.querySelector(`.profile-order-row[data-profile="${p.id}"]`);const moved=row?.querySelector(`[data-action="${action}"]:not(:disabled)`)||row?.querySelector('.priority-arrows button:not(:disabled)');moved?.focus({preventScroll:true});toast('Порядок профилей сохранён.');}}
});
document.addEventListener('paste',pasteVlessKeys);
document.addEventListener('input',event=>{
  const input=event.target;
  if(input.id==='route-query'){
    routeQuery=input.value;
    routeRequest++;
    routeAnswer='';
    input.form.querySelector('output').textContent='';
    return;
  }
  const authForm=input.closest('.card-auth-form');
  if(authForm&&['username','secret'].includes(input.name)){
    const p=findProfile(authForm.dataset.profile);
    if(p){const draft=cardAuthDraft(p);draft[input.name]=input.value;if(input.name==='username')draft.usernameDirty=true;draft.error='';authForm.querySelector('.form-error').textContent='';}
  }
  if(input.id==='background-opacity'||input.id==='background-blur'){
    const kind=input.dataset.background;
    saveBackground(kind,kind==='opacity'?100-input.valueAsNumber:input.valueAsNumber);
    return;
  }
  if(input.id==='catalog-search'){catalogSearch=input.value;render();}
  if(input.id==='sources-search'){librarySearch=input.value;document.getElementById('sources-list').innerHTML=sourceRows(lastSource);}
  if(input.id==='feed-query'){
    libraryServerSearch=input.value;
    const source=sourceLibrary.find(s=>s.id===lastSource);
    if(source)document.getElementById('feed-results').innerHTML=sourceServerRows(source);
  }
  if(input.id==='routing-search'){routingSearch=input.value;document.getElementById('routing-list').innerHTML=routingRows();}
  if(input.id==='profile-search'){filterText=input.value;document.getElementById('profiles-list').innerHTML=profileRows();}
  if(input.dataset.serverSearch){serverSearch.set(input.dataset.serverSearch,input.value);render();}
  if(input.dataset.accessUrl){const draft=accessDrafts.get(input.dataset.accessUrl)||{id:'',url:''};accessDrafts.set(input.dataset.accessUrl,{...draft,url:input.value});}
  if(input.id==='routing-name'){
    routingEdits.get(currentRoute.id).name=input.value;
    input.parentElement.dataset.name=input.value||input.placeholder;
  }
  if(input.id==='route-input'){
    const draft=editorDraft(input),tab=input.dataset.tab;
    if(draft){
      draft.values[tab]=input.value;
      const all=input.closest('.route-editor').querySelector('[data-all-routes]');
      if(all)all.checked=hasDefaultRoutes(input.value);
      paintEditor(input);
      input.closest('.route-editor').querySelector('[aria-selected=true] small').textContent=parseRules(input.value).length+draft.geo[tab].length;
    }
  }
  const settings=input.closest('#profile-settings');
  if(settings&&input.name){const p=findProfile(settings.dataset.profile);if(p)settingsDraft(p)[input.name]=input.type==='checkbox'?input.checked:input.value;}
  if(input.closest('#global-settings')&&input.name){globalSettingsDraft||={...state.settings};if(input.name==='checkIP')globalSettingsDraft.disableIPCheck=!input.checked;else globalSettingsDraft[input.name]=input.value;}
  if(input.closest('#geo-form'))geoFormDraft=Object.fromEntries(new FormData(input.closest('#geo-form')));
});
document.addEventListener('change',event=>{
  if(event.target.matches('[data-all-routes]')){
    const input=event.target.closest('.route-editor').querySelector('#route-input');
    input.value=toggleDefaultRoutes(input.value,event.target.checked);
    input.dispatchEvent(new Event('input',{bubbles:true}));
    return;
  }
  if(editProtocolPolicy(event.target))return;
  const {serviceChoice,serviceMode}=event.target.dataset;
  if(serviceChoice||serviceMode){
    const id=serviceChoice||serviceMode;
    accessDrafts.set(id,{...(accessDrafts.get(id)||{id:'',url:''}),...(serviceChoice?{service:event.target.value,url:''}:{mode:event.target.value})});
    render();return;
  }
  const input=event.target;
  if(input.id==='catalog-route'){
    catalogTarget={id:input.value,custom:false};
    render();
  }
  if(input.id==='catalog-tab'){
    const target=catalogDestination();
    if(target){target.draft.tab=input.value;render();}
  }
  if(input.id==='history-profile'){historyState.profileId=input.value;void loadHistory();}
  if(input.name==='routing-source'&&input.checked){
    routingSources.set(input.dataset.profile,{linked:true,id:input.value});
    render();
  }
  if(input.id==='profile-filter'){filterType=input.value;document.getElementById('profiles-list').innerHTML=profileRows();}
  if(input.dataset.geoChoice){const draft=editorDraft(input);if(draft){const key=input.dataset.tab;draft.geo[key]=input.checked?[...new Set([...draft.geo[key],input.dataset.geoChoice])]:draft.geo[key].filter(id=>id!==input.dataset.geoChoice);render();}}
  if(input.closest('#geo-form'))geoFormDraft=Object.fromEntries(new FormData(input.closest('#geo-form')));
  if(input.matches('select[data-network]') && input.form?.id==='profile-settings'){
    const d=settingsDraft(findProfile(input.form.dataset.profile)),n=state.knownNetworks[Number(input.dataset.network)];
    d.networkFilters=d.networkFilters.filter(f=>!sameNetwork(f,n));
    if(input.value){d.networkFilters.push({...n,exclude:input.value==='exclude'});d.autoConnect=true;}
    render();
  }
  if(input.id==='settings-auth'){const p=findProfile(currentRoute.id);if(p){settingsDraft(p).authMode=input.value;render();}}
  if(input.name==='icon' && input.form?.id==='profile-settings')render();
  if(input.id==='config-files'||input.id==='cert-files'){
    captureProfileDraft();
    const files=[...input.files];
    if(input.id==='config-files')modalDraft.files=files;else modalDraft.certificates=files;
    renderProfileModal();
  }
});
document.addEventListener('submit',async event=>{
  event.preventDefault();
  const form=event.target;
  if(form.id==='profile-form')saveProfileForm();
  else if(form.id==='vless-form')await saveVlessForm(form);
  else if(form.id==='copy-profile-form')await saveProfileCopy(form);
  else if(form.id==='profile-settings')saveSettings(form);
  else if(form.id==='geo-form')saveGeoForm(form);
  else if(form.id==='global-settings')saveGlobalSettings(form);
  else if(form.id==='access-form')saveAccessSite(form);
  else if(form.classList.contains('card-auth-form'))await submitCardAuth(form,event.submitter?.dataset.action==='reconnect-card');
  else if(form.id==='auth-form'){
    const p=findProfile(form.dataset.profile),data=new FormData(form);
    if(!p||authSubmitting.has(p.id))return;
    const auth={username:String(data.get('username')||'').trim(),secret:String(data.get('secret')||'')};
    const error=authError(p,auth);if(error)return showFormError(error);
    const reconnect=form.dataset.reconnect==='true';
    auth.gateway=modalDraft?.gateway;
    closeModal();
    await sendProfileAuth(p,auth,message=>{cardAuthDraft(p).error=message;toast(message,true);},reconnect);
  }else if(form.id==='delete-config-form')await removeConfig();
  else if(form.id==='delete-form'&&modalDraft?.mode==='delete'){
    const p=findProfile(modalDraft.profileId);
    if(!p||p.type==='direct')return closeModal();
    state.profiles.splice(state.profiles.indexOf(p),1);p.configs.forEach(c=>sourceSecrets.delete(c.id));credentials.delete(p.id);cardAuthDrafts.delete(p.id);runtime.delete(p.id);routeDrafts.delete(p.id);routingSources.delete(p.id);settingsDrafts.delete(p.id);accessDrafts.delete(p.id);for(const key of accessResults.keys())if(key.startsWith(`${p.id}:`))accessResults.delete(key);for(const key of serverProbes.keys())if(key.startsWith(`${p.id}:`))serverProbes.delete(key);
    if(await persist()){closeModal();navigate('profiles');render();toast('Профиль удалён.');}
  }
});
document.addEventListener('dragstart',event=>{
  if(!daemonOnline||!daemonReady){event.preventDefault();return;}
  const card=event.target.closest('.profile-order-row[draggable]');
  if(!card||event.target.closest('button,input,select,textarea'))return;
  draggingId=card.dataset.profile;card.classList.add('dragging');event.dataTransfer.effectAllowed='move';event.dataTransfer.setData('text/plain',draggingId);
});
document.addEventListener('dragover',event=>{
  const card=event.target.closest('.profile-order-row[draggable]');
  if(!card||!draggingId||card.dataset.profile===draggingId)return;
  event.preventDefault();event.dataTransfer.dropEffect='move';card.classList.add('drag-over');
});
document.addEventListener('dragleave',event=>{event.target.closest('.profile-order-row')?.classList.remove('drag-over');});
document.addEventListener('drop',async event=>{
  if(!daemonOnline||!daemonReady){event.preventDefault();return;}
  const card=event.target.closest('.profile-order-row[draggable]');
  if(!card||!draggingId)return;
  event.preventDefault();
  const from=state.profiles.findIndex(p=>p.id===draggingId),to=state.profiles.findIndex(p=>p.id===card.dataset.profile);
  if(from>=0&&to>=0&&from!==to&&state.profiles[from].type!=='direct'&&state.profiles[to].type!=='direct'){
    const [p]=state.profiles.splice(from,1);state.profiles.splice(to,0,p);if(await persist()){addEvent('Приоритет изменён',p.name);toast('Порядок профилей сохранён.');}
  }
  draggingId=null;render();
});
document.addEventListener('dragend',()=>{draggingId=null;document.querySelectorAll('.dragging,.drag-over').forEach(e=>e.classList.remove('dragging','drag-over'));});
modal.addEventListener('cancel',event=>{event.preventDefault();closeModal();});
window.addEventListener('hashchange',()=>{
  // The DOM patcher preserves focused fields on refresh. A route change can
  // reuse the same field ID for an entirely different profile.
  if(document.activeElement?.closest('.directory-detail'))document.activeElement.blur();
  compactList=false;
  currentRoute=readRoute();
  if(currentRoute.page==='profile' && !filteredProfiles().some(p=>p.id===currentRoute.id)){
    filterType='all';
    filterText='';
  }
  if(currentRoute.page==='routing' && currentRoute.id && !findRouting(currentRoute.id)?.name.toLowerCase().includes(routingSearch.trim().toLowerCase()))routingSearch='';
  render();
  document.getElementById('page-content').scrollTop=0;
  if(currentRoute.page==='history'&&!showCommands)void loadHistory();
});
// The native menu shares the panel's live session and commands. Never return
// the catalogue, URLs, credentials or form contents to the menu.
function menuLabel(value) {
  const text=String(value||'').trim();
  return text.includes('://')?'Скрыто':text.slice(0,160);
}
function menuRow(p) {
  const r=getRuntime(p),direct=p.type==='direct',on=direct?enforcementActive:r.status==='on';
  const pending=direct?isBusy('start-routing',p.id):connectionPending(p)||r.status==='connecting';
  const stopping=isBusy(direct?'stop-routing':'disconnect',p.id);
  const waiting=direct?waitingForNetwork:!on&&!pending&&r.requested===true&&r.status!=='auth_required';
  const status=stopping?'stopping':pending?'connecting':on?'on':waiting?'waiting':
    r.status==='auth_required'?'auth':r.status==='error'?'error':'off';
  const sample=profileLatencyState(p,r,{online:daemonOnline,ready:daemonReady,supported:readiness.profileLatency===true});
  const configId=r.selectedConfigId||r.workRoutes?.configId;
  const current=p.type==='subscription'&&r.selectedServerId?
    p.configs.find(c=>c.enabled&&c.servers?.some(s=>s.id===r.selectedServerId)):p.configs.find(c=>c.id===configId);
  const archived=on&&p.type==='subscription'&&!current&&p.archive?.find(s=>s.id===r.selectedServerId);
  const config=current||(!on&&p.configs.length===1?p.configs[0]:null);
  const node=archived||current?.servers?.find(s=>s.id===r.selectedServerId);
  const detail=direct?(on?'Правила активны':waitingForNetwork?'Ожидаем сеть':'Маршрутизация выключена'):
    on&&isOwn(p)?menuLabel(p.custom?.host||'Прямой выход'):on?[menuLabel(current?.name),menuLabel(node?.name)].filter(Boolean).join(' · ')||'Подключён':
    pending?selectionLabel(r)||'Подключение…':stopping?'Отключение…':waiting?recoveryStatus(r)||'Повтор подключения':
    status==='auth'?'Нужен код или пароль':status==='error'?'Ошибка подключения':'Отключён';
  return {id:p.id,name:menuLabel(p.name),autoConnect:p.autoConnect===true,type:p.type,symbolName:PROFILE_ICONS[profileIconId(p.icon)]?.symbol ?? null,
    config:config?.id||'',archive:!!archived,
    status,detail,server:on?menuLabel(node?.name):'',latency:on?sample.value:null,overThreshold:on&&aboveThreshold(p,sample.value),reason:menuLabel(connectionError(r)||sample.reason)};
}
function menuSnapshot(message='',showWindow=false){
  const ready=daemonReady&&daemonOnline&&!readiness.local;
  const issue=daemonStateError||(!ready?(readiness.local?'Локальный режим. Служба Hvpn недоступна.':'Нет связи со службой Hvpn.'):readiness.problem);
  return {ready,showWindow,notice:menuLabel(message||issue),rows:daemonReady?state.profiles.map(menuRow):[]};
}
// Cache only the small, display-safe projection. Traffic counters can change
// every second without causing a new native layout or an extra service call.
function publishMenu(){
  const bridge=window.webkit?.messageHandlers?.hvpnTray;
  if(!bridge)return;
  const snapshot=menuSnapshot(), data=JSON.stringify(snapshot);
  if(data===lastMenuData)return;
  lastMenuData=data;
  bridge.postMessage(snapshot).catch(()=>{if(lastMenuData===data)lastMenuData='';});
}
// WebKit may throttle timers while the dashboard is hidden. Swift calls this
// only after the panel is visible, and only a stale dashboard needs a poll.
window.hvpnRefreshMenu=()=>{
  if(Date.now()-lastPollAt>=(readiness.local?5000:1000))void pollDaemon();
};
window.hvpnMenu=async function(action,id,configId){
  if(action==='state')return menuSnapshot();
  if(action==='auto-start'||action==='auto-stop'){
    if(!daemonOnline||!daemonReady||readiness.local)return menuSnapshot();
    const start=action==='auto-start', issues=[];
    if(start && !enforcementActive && !waitingForNetwork && state.profiles.some(p=>p.autoConnect && p.networkFilters?.length)){
      await command('start-routing','general');
      return menuSnapshot();
    }
    const running=p=>['on','connecting','waiting','stopping'].includes(menuRow(p).status);
    for(const entry of state.profiles.filter(p=>p.autoConnect&&p.type!=='direct')){
      const p=findProfile(entry.id);
      if(!p?.autoConnect||(start&&getRuntime(p).networkPaused)||running(p)===start||menuRow(p).status==='stopping')continue;
      if(start&&(ciscoServer(p)||p.type==='openvpn'&&getRuntime(p).needsLogin!==false)){
        issues.push(menuLabel(p.name)+' — нужен вход');
        continue;
      }
      const ok=start?await startConnection(p):await command('disconnect',p.id,{}, {waitForCompletion:true});
      if(!ok)issues.push(menuLabel(p.name));
    }
    const direct=state.profiles.find(p=>p.autoConnect&&p.type==='direct');
    if(direct&&(enforcementActive||waitingForNetwork)!==start&&!state.profiles.some(p=>p.type!=='direct'&&running(p))){
      if(!await command(start?'start-routing':'stop-routing',direct.id))issues.push(menuLabel(direct.name));
    }
    return menuSnapshot(issues.length?'Проверь профили · '+issues.join(', '):'');
  }
  const p=findProfile(id);
  if(!p)return menuSnapshot('Профиль больше не доступен.');
  const row=menuRow(p),direct=p.type==='direct';
  if(action==='settings'){
    if(modal.open)return menuSnapshot('Сначала заверши редактирование в окне Hvpn.',true);
    const config=p.configs.find(c=>c.id===configId);
    const tab=config?'configs':row.archive?'archive':'settings';
    navigate('profile/'+p.id+'/'+tab);
    if(config)showProfileModal(p,config,'edit-config');
    return menuSnapshot('',true);
  }
  if(!daemonOnline||!daemonReady||readiness.local||!['start','stop','reconnect'].includes(action))return menuSnapshot();
  const running=['on','waiting','connecting'].includes(row.status);
  if(row.status==='stopping'||(action==='start'&&running)||(action==='stop'&&!running)||
     (action==='reconnect'&&!['on','waiting'].includes(row.status)))return menuSnapshot();
  let accepted=false;
  if(direct){
    // General owns the shared TUN. Never silently disconnect other profiles.
    if(action!=='start'&&state.profiles.some(x=>x.type!=='direct'&&['on','connecting','waiting','stopping'].includes(menuRow(x).status)))
      return menuSnapshot('«Общий» нужен активным VPN. Сначала отключи их или останови маршрутизацию в окне Hvpn.');
    if(action==='reconnect'&&!await command('stop-routing',p.id,{}, {waitForCompletion:true}))return menuSnapshot('Не удалось остановить маршрутизацию.');
    accepted=await command(action==='stop'?'stop-routing':'start-routing',p.id);
  }else if(action==='stop'){
    accepted=await command('disconnect',p.id);
  }else if(p.type==='openvpn'&&getRuntime(p).needsLogin!==false){
    if(modal.open)return menuSnapshot('Сначала заверши редактирование в окне Hvpn.',true);
    if(p.authMode==='otp')clearOneTimeCode(p);
    askCredentials(p,action==='reconnect');
    return menuSnapshot('',true);
  }else{
    accepted=await (action==='reconnect'?reconnectProfile(p):startConnection(p));
  }
  return menuSnapshot(accepted?'':'Не удалось выполнить команду. Проверь профиль в окне Hvpn.');
};

// Only repaint elapsed time locally; all measurements and connection status come from the daemon.
setInterval(updateSessionClocks,1000);
let lastLocalPoll=0;
setInterval(()=>{
  if(!readiness.local||Date.now()-lastLocalPoll>5000){
    lastLocalPoll=Date.now(); void pollDaemon();
  }
},1000);
document.addEventListener('submit',async event=>{
  if(event.target.id!=='route-test')return;
  event.preventDefault();
  const request=++routeRequest;
  routeQuery=document.getElementById('route-query').value;
  const host=routeHost(routeQuery);
  if(!host){
    routeAnswer='Введи ссылку с адресом сайта, домен или IP.';
    render();
    return;
  }
  routeAnswer=`${host} · Проверяем…`;
  render();
  try{
    const {route,https}=await api('/api/hvpn/route',{host,testHTTPS:true});
    if(request!==routeRequest)return;
    routeAnswer=`${host} → ${route}${https?" · "+https:""}`;
  }catch(error){
    if(request!==routeRequest)return;
    routeAnswer=error.message;
  }
  render();
},true);
void requestUpdate('auto');
setInterval(()=>void requestUpdate('auto'), 15*60*1000);
void readRoutingProfiles();
void pollDaemon();
if(currentRoute.page==='history'&&!showCommands)void loadHistory();
