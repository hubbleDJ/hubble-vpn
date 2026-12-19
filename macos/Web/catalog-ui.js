// Render-only forms; mutations are sent to the daemon by the app controller.
// Diagnostics are daemon-owned display metadata, never browser preferences.
export function renderCardAuth(profile, draft, {esc,icon}) {
  if(profile.type!=='openvpn')return '';
  const otp=profile.authMode==='otp',id=`card-auth-${profile.id}`;
  return `<form id="${esc(id)}" class="card-auth-form" data-profile="${esc(profile.id)}" data-auth-mode="${otp?'otp':'password'}" autocomplete="off" novalidate>
    <div class="card-auth-heading">${icon('lock')}<span>Авторизация</span><small>${otp?'Логин + OTP':'Логин + пароль'}</small></div>
    <label class="field"><span>Логин</span><input class="input" id="card-username-${esc(profile.id)}" name="username" value="${esc(draft.username)}" maxlength="128" autocomplete="off" spellcheck="false" placeholder="Логин VPN" required></label>
    <label class="field"><span>${otp?'Одноразовый код (OTP)':'Пароль'}</span><div class="credential-field"><input class="input" id="card-secret-${esc(profile.id)}" name="secret" type="password" value="${esc(draft.secret)}" ${otp?'inputmode="numeric" pattern="[0-9]{6,8}" minlength="6" maxlength="8"':'maxlength="512"'} autocomplete="${otp?'off':'new-password'}" placeholder="${otp?'Код из аутентификатора':'Пароль VPN'}" required><button type="button" class="icon-button" data-action="reveal" data-target="card-secret-${esc(profile.id)}" aria-label="Показать ${otp?'код':'пароль'}">${icon('eye')}</button></div></label>
    <small class="card-auth-note">Логин сохранится после отправки. ${otp?'Код используется для одной попытки и очищается после отправки.':'Пароль остаётся только в памяти приложения.'}</small>
    <div class="form-error" id="card-auth-error-${esc(profile.id)}" role="alert">${esc(draft.error||'')}</div>
  </form>`;
}

const operationTitles = Object.freeze({'start-routing':'Запуск маршрутизации',connect:'Подключение',reconnect:'Переподключение',disconnect:'Отключение',auth:'Авторизация',
  'refresh-geodata':'Обновление GeoIP / GeoSite',
  'reconnect-profile':'Автоподключение',
  'save-source':'Сохранение подписки','refresh-source':'Обновление источника','ping-source':'Пинг источника',
  'ping-profile':'Пинг профиля','ping-config':'Пинг конфигурации','ping-server':'Пинг сервера',
  'check-access':'Проверка сайта','check-access-all':'Проверка сайтов',
  'refresh-profile':'Обновление подписок','refresh-config':'Обновление подписки',
  'stop-routing':'Остановка маршрутизации','apply-preferences':'Применение настроек',maintain:'Обслуживание'});
const activityText = value => typeof value==='string'?value.replace(/[\u0000-\u001f\u007f]/g,'').slice(0,500):'';
const activityTime = value => Number.isFinite(value)&&value>0&&value<1e14?value:null;

export function mergeOperationActivity(events, operations, state, instanceId, submittedId='', now=Date.now()) {
  const next=[...events];
  for(const op of Array.isArray(operations)?operations.slice(-30):[]){
    if(!op||!Object.hasOwn(operationTitles,op.action)||!/^[-\w]{1,80}$/.test(op.id||''))continue;
    if(['maintain','apply-preferences'].includes(op.action)&&!['error','failed'].includes(op.status))continue;
    const key=`operation:${instanceId}:${op.id}`,index=next.findIndex(event=>event.key===key),previous=index<0?null:next[index];
    const p=state.profiles?.find(profile=>profile.id===op.profileId),c=p?.configs?.find(config=>config.id===(op.configId||op.result?.configId));
    const sourceAction=['save-source','refresh-source','ping-source'].includes(op.action);
    const source=sourceAction?state.sourceLibrary?.find(s=>s.id===op.configId):null;
    const node=[...(source?.servers||[]),...(p?.archive||[]),...(p?.configs||[]).flatMap(config=>config.servers||[])].find(server=>server.id===(op.serverId||op.result?.selectedServerId));
    const site=p?.accessChecks?.find(check=>check.id===op.checkId);
    let siteLabel='';
    try{const url=new URL(site?.url);if(['http:','https:'].includes(url.protocol)&&!url.username&&!url.password)siteLabel=url.origin+url.pathname;}catch{}
    const result={};
    for(const name of ['checkedCount','availableCount','configCount','serverCount','fileCount','changedCount']){
      if(Number.isInteger(op.result?.[name])&&op.result[name]>=0&&op.result[name]<=1e7)result[name]=op.result[name];
    }
    if(Number.isFinite(op.result?.latencyMs)&&op.result.latencyMs>=0&&op.result.latencyMs<=1e7)result.latencyMs=op.result.latencyMs;
    if(['off','on','connecting','auth_required','error','unknown'].includes(op.result?.profileStatus))result.profileStatus=op.result.profileStatus;
    for(const name of ['tunnelConnected','routingReady','archived','routingActive'])if(typeof op.result?.[name]==='boolean')result[name]=op.result[name];
    const record={key,operationId:op.id,action:op.action,status:['queued','running','pending','done','error','failed'].includes(op.status)?op.status:'unknown',
      profileId:activityText(op.profileId),profileType:p?.type||previous?.profileType||'',
      profileName:sourceAction?(activityText(source?.name)||previous?.profileName||'Источники'):previous?.profileName||activityText(p?.name)||(op.profileId?'Удалённый профиль':'Все профили'),
      configName:sourceAction?'':previous?.configName||activityText(c?.name)||(op.configId?'Конфигурация удалена':''),
      serverName:previous?.serverName||activityText(node?.name)||(op.serverId?'Сервер удалён':''),
      site:previous?.site||siteLabel,error:activityText(op.error),result,
      at:activityTime(op.queuedAt)||previous?.at||(op.id===submittedId?now:null),
      clockSource:activityTime(op.queuedAt)?'daemon':previous?.clockSource||(op.id===submittedId?'panel':'unknown'),
      receivedAt:previous?.receivedAt||now,startedAt:activityTime(op.startedAt),finishedAt:activityTime(op.finishedAt),
      durationMs:Number.isFinite(op.durationMs)&&op.durationMs>=0?Math.min(op.durationMs,1e9):null};
    if(index<0)next.unshift(record);else next[index]=record;
  }
  return next.sort((a,b)=>(b.at||b.receivedAt||0)-(a.at||a.receivedAt||0)).slice(0,30);
}

function operationOutcome(event) {
  const r=event.result||{};
  if(['error','failed'].includes(event.status))return {tone:'error',label:'Ошибка',message:event.error||'Не удалось выполнить команду.'};
  if(event.status==='queued')return {tone:'pending',label:'В очереди',message:'Команда принята. Ожидает завершения предыдущих действий.'};
  if(['running','pending'].includes(event.status))return {tone:'pending',label:'Выполняется',message:'Демон выполняет команду.'};
  if(event.status!=='done')return {tone:'neutral',label:'Статус неизвестен',message:'Демон не передал результат команды.'};
  if(event.action==='auth')return {tone:'neutral',label:'Данные переданы',message:'Код или пароль передан VPN-службе. Результат авторизации проверь по статусу профиля.'};
  if(['save-source','refresh-source'].includes(event.action))return {tone:'done',label:'Готово',message:'Подписка сохранена. Серверов в каталоге — '+(r.serverCount??0)+'.'};
  if(event.action==='refresh-geodata')return {tone:'done',label:'Базы проверены',message:!Number.isInteger(r.fileCount)?'Проверка баз завершена. Подробности доступны в GeoSite / GeoIP.':r.changedCount?'Новые GeoIP/GeoSite загружены. Применятся при следующем запуске маршрутизации.':'Новых версий GeoIP и GeoSite нет.'};
  if(event.action==='reconnect-profile'&&event.profileType==='direct'&&r.routingActive)return {tone:'done',label:'Маршрутизация восстановлена',message:'Общая маршрутизация снова включена.'};
  if(['connect','reconnect','reconnect-profile','auth'].includes(event.action)){
    if(r.profileStatus==='auth_required')return {tone:'pending',label:'Нужен код',message:'Ожидается код или пароль рабочего VPN.'};
    if(r.profileStatus==='connecting')return {tone:'pending',label:'Подключение запущено',message:'Команда выполнена. Готовность туннеля ещё не подтверждена.'};
    if(['error','unknown'].includes(r.profileStatus))return {tone:'warning',label:'Готовность не подтверждена',message:'Команда выполнена, но профиль не подтвердил готовность к работе.'};
    if(r.profileStatus==='on'&&(event.profileType!=='openvpn'||r.tunnelConnected&&r.routingReady))return {tone:'done',label:'Подключение подтверждено',message:'Профиль был готов к работе на момент завершения команды.'};
    return {tone:'neutral',label:'Команда выполнена',message:'Готовность подключения проверяется по текущему статусу профиля.'};
  }
  if(event.action.startsWith('ping-')||event.action.startsWith('check-access')){
    if(!r.checkedCount)return {tone:'neutral',label:'Проверка завершена',message:'Завершённые измерения в результате команды не переданы.'};
    const available=Math.min(r.availableCount||0,r.checkedCount),failed=r.checkedCount-available;
    return {tone:failed?'warning':'done',label:failed?'Есть недоступные':'Проверка завершена',
      message:`Проверено: ${r.checkedCount} · доступно: ${available} · недоступно: ${failed}.${Number.isFinite(r.latencyMs)?` Пинг: ${r.latencyMs} мс.`:''}`};
  }
  if(event.action.startsWith('refresh-')&&Number.isInteger(r.configCount))return {tone:'done',label:'Обновлено',message:`Конфигураций: ${r.configCount} · серверов в каталоге: ${r.serverCount??0}.`};
  if(event.action==='disconnect')return {tone:'done',label:'Отключено',message:'Команда отключения профиля выполнена.'};
  if(event.action==='stop-routing')return {tone:'done',label:'Маршрутизация остановлена',message:'Команда остановки маршрутизации выполнена.'};
  return {tone:'done',label:'Выполнено',message:'Команда выполнена.'};
}

export function recoveryStatus(row) {
  const state=row?.recovery?.state;
  if(state==='waiting'){
    const seconds=Number.isFinite(row.recovery.retryInSeconds)?Math.max(0,Math.round(row.recovery.retryInSeconds)):null;
    return seconds===null?'Ожидается автоподключение':seconds?`Автоподключение через ${seconds} с`:'Ожидается автоподключение';
  }
  if(state==='connecting')return 'Восстановление подключения…';
  if(state==='auth_required')return 'Нужен логин и новый код / пароль';
  return '';
}

export function renderRecentActions(events, state, runtime, online, {esc,icon,operationDetailsSupported=null}) {
  const stamp=value=>value?new Date(value).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'}):'Не передано';
  const shortTime=value=>value?new Date(value).toLocaleTimeString('ru-RU'):'—';
  const duration=value=>value<1000?`${Math.round(value)} мс`:`${(value/1000).toLocaleString('ru-RU',{maximumFractionDigits:2})} с`;
  const field=(title,value)=>`<div><dt>${esc(title)}</dt><dd>${esc(value)}</dd></div>`;
  const row=(event,index)=>{
    if(!event.operationId)return `<div class="event" data-render-key="local-event-${esc(event.at)}-${index}"><span class="event-symbol">${icon('check')}</span><div class="event-content"><p>${esc(event.title)}</p><small>${esc(event.detail||'Настройки сохранены')}</small></div><time title="${esc(stamp(event.at))}">${esc(shortTime(event.at))}</time></div>`;
    const outcome=operationOutcome(event),title=operationTitles[event.action]||'Действие';
    const current=online?runtime.get(event.profileId):null;
    const currentStatus=!online?'Нет связи с демоном':!current?'Нет данных':
      ({off:'Отключён',connecting:'Подключается',auth_required:'Ожидается код',error:'Ошибка',unknown:'Нужна проверка',direct:'Прямая маршрутизация'}[current.status]||
        (current.status==='on'?(event.profileType==='openvpn'?(current.routingReady?'Маршрутизация готова':'Готовность маршрутов не подтверждена'):'Подключён'):'Неизвестно'));
    let detail=field('Профиль',event.profileName);
    if(event.configName)detail+=field('Конфигурация',event.configName);
    if(event.serverName)detail+=field('Сервер',event.serverName+(event.result.archived?' · архив':''));
    if(event.site)detail+=field('Сайт',event.site);
    detail+=field('Состояние операции',outcome.label);
    detail+=field(event.clockSource==='panel'?'Принято панелью':'Создана',stamp(event.at));
    detail+=field('Начало выполнения',stamp(event.startedAt))+field('Завершение',stamp(event.finishedAt));
    detail+=field('Длительность выполнения',event.durationMs===null?'Не передано':duration(event.durationMs));
    if(event.profileId)detail+=field('Профиль сейчас',currentStatus);
    return `<div class="event event-${outcome.tone}" data-render-key="${esc(event.key)}"><span class="event-symbol">${icon(outcome.tone==='error'?'info':outcome.tone==='pending'?'clock':outcome.tone==='done'?'check':'info')}</span><details class="event-content event-details" data-render-key="details-${esc(event.key)}"><summary><span><span class="event-title">${esc(title)} · ${esc(event.profileName)}</span><small>${esc(outcome.message)}</small></span><span class="event-detail-label">Подробности ${icon('chevron')}</span></summary><dl class="event-facts">${detail}</dl></details><div class="event-meta"><span class="event-status">${esc(outcome.label)}</span><time${event.at?` datetime="${esc(new Date(event.at).toISOString())}"`:''}>${esc(shortTime(event.at))}</time></div></div>`;
  };
  return `<section class="panel recent-actions" aria-label="Последние действия"><div class="panel-head"><h2>Последние действия</h2><a class="text-link" data-action="show-commands" href="#history">Журнал ${icon('external')}</a></div>${events.length?`<div class="events">${events.slice(0,3).map(row).join('')}${events.length>3?`<details class="events-more" id="recent-actions-more"><summary>Ещё ${events.length-3} ${icon('chevron')}</summary>${events.slice(3,30).map((event,index)=>row(event,index+3)).join('')}</details>`:''}</div>`:'<p class="empty-events">Действий пока нет. Здесь появятся команды подключения, проверки и изменения настроек.</p>'}<div class="panel-foot">${icon('info')}<span>${online&&operationDetailsSupported===false?'Для точного времени, длительности и итогов новых операций установи новый пакет Hvpn в удобный момент. Обновление завершит текущие VPN-подключения. ':''}В журнале хранятся результаты команд. Текущий статус показан в профилях.</span></div></section>`;
}

export function normalizeServerSupport(value) {
  const source = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  const parameterNames = new Set(['extra.scMaxConcurrentPosts','type', 'security', 'encryption', 'headerType', 'serviceName', 'fragment', 'mux', 'muxConcurrency', 'concurrency', 'extra', 'packetEncoding', 'flow', 'sni', 'fp', 'pbk', 'sid', 'spx', 'alpn', 'allowInsecure', 'insecure', 'host', 'path', 'mode', 'x-durev-block', 'x-durev-prio', 'x-durev-sni-change', 'x-durev-type', 'x-durev-fixed']);
  const line = value => typeof value === 'string' ? value.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 500) : '';
  const list = (value, names = false) => Array.isArray(value)
    ? [...new Set(value.slice(0, 32).map(line).filter(text => text && (!names || parameterNames.has(text))))] : [];
  const status = ['supported', 'unsupported', 'missing'].includes(source.supportStatus)
    ? source.supportStatus : source.supported === true ? 'supported' : source.supported === false ? 'unsupported' : 'unknown';
  const parameters = Object.entries(source.parameterValues || {}).filter(([name]) => parameterNames.has(name))
    .map(([name,value]) => ({name, value: line(value)}));
  return { parameters, status, reason: line(source.supportReason), unsupportedParameters: list(source.unsupportedParameters, true),
    warnings: list(source.importWarnings), ignoredParameters: list(source.ignoredParameters, true) };
}

export function serverProbeState(support, probe) {
  const status = ['unsupported', 'missing'].includes(support?.status) ? support.status
    : ['unsupported', 'missing'].includes(probe?.status) ? probe.status : probe?.status || 'unchecked';
  const detail = typeof probe?.error === 'string' ? probe.error.slice(0, 500) : '';
  if (status === 'unsupported') return { status, label: 'Формат не поддержан', detail: '', blocked: true, pinging: false };
  if (status === 'missing') return { status, label: 'Обнови подписку', detail: '', blocked: true, pinging: false };
  if (status === 'checking') return { status, label: 'Проверяем…', detail: '', blocked: false, pinging: true };
  if (status === 'stale') return { status, label: 'Проверка устарела', detail: '', blocked: false, pinging: false };
  if (status === 'error') return { status, label: 'Проверка не прошла', detail, blocked: false, pinging: false };
  return { status, label: status === 'done' && Number.isFinite(probe?.latency) ? `${probe.latency} мс` : '—', detail: '', blocked: false, pinging: false };
}

export function profileLatencyState(profile, runtime={}, {online=true, ready=true, supported=true, now=Date.now()}={}) {
  const missing=reason=>({value:null,reason});
  if(!online)return missing('Нет связи с демоном');
  if(!ready)return missing('Демон ещё не готов');
  if(profile.type==='direct'&&!['direct','on'].includes(runtime.status))return missing('Маршрутизация не запущена');
  if(profile.type!=='direct'&&runtime.status!=='on')return missing(
    runtime.status==='connecting'?'Подключение ещё не готово':runtime.status==='auth_required'?'Ожидается вход в VPN':
      runtime.status==='unknown'?'Состояние подключения устарело':runtime.status==='error'?'Готовность профиля не подтверждена':'Профиль не подключён');
  const timed=value=>Number.isFinite(value)&&value>=0&&value<=1e7;
  if(profile.type==='subscription')return timed(runtime.latency)?{value:Math.round(runtime.latency),reason:''}:missing('Нет актуального замера выбранного сервера');
  if(!supported)return missing('Для автоматических замеров установи новый пакет Hvpn');
  const probe=runtime.latencyProbe||{};
  if(['done','checking'].includes(probe.status)&&probe.fresh===true&&probe.validUntil>now&&timed(probe.latency))
    return {value:Math.round(probe.latency),reason:''};
  if(probe.status==='checking')return missing('Замер выполняется…');
  if(probe.status==='done'||probe.status==='stale')return missing('Результат замера устарел');
  const reasons={routing_inactive:'Маршрутизация не запущена',profile_inactive:'Профиль не подключён',
    routing_not_ready:'Маршруты профиля ещё не готовы',no_target:'Добавь рабочий сайт в «Проверка доступа»',
    checking:'Замер выполняется…',request_failed:'Контрольный сайт не ответил через этот профиль',
    no_timing:'Контрольный сайт ответил без значения задержки',unchecked:'Ожидается первый замер',stale:'Результат замера устарел'};
  return missing(reasons[probe.reason]||'Ожидается первый замер');
}

export function renderProfileLatency(profile, runtime, options, {esc}) {
  const result=profileLatencyState(profile,runtime,options);
  const scope=profile.type==='subscription'?'через выбранный сервер':profile.type==='openvpn'?
    'до первого сайта из списка проверки доступа через рабочий туннель':
    'до первого сайта из списка проверки доступа или контрольного адреса Google через прямой маршрут';
  return `<span class="profile-latency" title="${esc((options.hint?options.hint+' ':'')+(result.reason?result.reason+'. ':'')+'Время HTTPS-запроса '+scope+'. Это не ICMP-пинг.')}"><span class="profile-latency-label">Задержка</span><span class="ping-value">${result.value??'—'}${result.value===null?'':'<small>мс</small>'}</span>${result.reason?`<small class="profile-latency-reason">${esc(result.reason)}</small>`:''}</span>`;
}

export function renderServerSupport(support, probe, detailsId, { esc }) {
  const state = serverProbeState(support, probe);
  const reason = support.reason || (state.status === 'missing'
    ? 'Параметры подключения отсутствуют. Обнови подписку.'
    : state.status === 'unsupported' ? 'Параметры этого сервера пока не поддерживаются.' : '');
  const warnings = support.warnings.map(message => `<p>${esc(message)}</p>`).join('');
  return `${state.blocked ? `<div class="server-support-note">${esc(reason)}</div>` : ''}${warnings ? `<details class="server-import-notes" data-server-details="${esc(detailsId)}"><summary>Особенности импорта</summary><div>${warnings}</div></details>` : ''}`;
}

export function renderGeoPage(state, { esc, icon, geodata=null, geoSupported=false, geoBusy=false, online=false, destination=null, routes=[], groups=[], selectedGeoId, catalogSearch="" }, editingId = null, formDraft = null) {
  const catalog = state.geoCatalog || [];
  const editing = catalog.find(entry => entry.id === editingId);
  const draft = formDraft || editing || { name: '', kind: 'geoip', code: '', sourceUrl: '' };
  const updating=geoBusy||geodata?.updating;
  const stamp=value=>Number.isFinite(value)&&value>0?new Date(value).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit'}):'Ещё не выполнялось';
  const message=!online?'Нет связи с демоном. Данные об обновлении недоступны.':!geoSupported?'Для ручного и автоматического обновления баз установи новый пакет Hvpn.':updating?'Загружаем и проверяем GeoIP и GeoSite…':geodata?.error?({download:'Загрузка не удалась. Сохранены предыдущие базы.',validation:'Новые файлы не прошли проверку. Сохранены предыдущие базы.',storage:'Не удалось сохранить базы. Используется предыдущая версия.'}[geodata.error]||'Обновление не завершено. Сохранены предыдущие базы.'):'Автообновление включено.';
  const sourceLabel=url=>/\/runetfreedom\//i.test(url)?`RunetFreedom / ${url.split('/').pop()}`:url;
  const visible=catalog.filter(g=>`${g.name} ${g.kind}:${g.code}`.toLowerCase().includes(catalogSearch.toLowerCase().trim()));
  const entry=visible.find(g=>g.id===selectedGeoId)||visible[0];
  const back=esc(destination?.href||'routing');
  const tab=destination?.draft.tab;
  const included=entry&&destination?.draft.geo[tab].includes(entry.id);
  const routePicker=destination&&(destination.custom||destination.id==='new'||routes.length<=1?esc(destination.name):
    `<select aria-label="Целевой маршрут" id="catalog-route">${routes.map(r=>`<option value="${esc(r.id)}"${r.id===destination.id?' selected':''}>${esc(r.id===destination.id?destination.name:r.name)}</option>`).join('')}</select>`);
  const actionPicker=destination&&(destination.general?'Блокировать':
    `<select aria-label="Действие" id="catalog-tab">${groups.map(([id,,title])=>`<option value="${id}"${tab===id?' selected':''}>${title}</option>`).join('')}</select>`);
  const status=`<div class="geo-summary"><div class="geo-status" role="status"><span class="status-dot ${online&&geoSupported&&!geodata?.error?'live':''}"></span>${esc(message)}</div>
    <button class="text-link" type="button" data-action="refresh-geodata"${online&&geoSupported&&!updating?'':' disabled'}>${icon('refresh',updating?'spin':'')}${updating?'Обновляем…':'Обновить базы'}</button>
    <details${geodata?.pending||geodata?.writeFailed?' open':''}><summary>Состояние баз</summary>
    <section class="panel geo-update-status" aria-label="Обновление геобаз"><dl class="summary-stats"><div tabindex="0" title="Последняя проверка · ${esc(online&&geoSupported?stamp(geodata?.attemptedAt||geodata?.checkedAt):'—')}"><dt>Обновлено</dt><dd>${esc(online&&geoSupported?stamp(geodata?.updatedAt):'—')}</dd></div><div><dt>Следующая проверка</dt><dd>${online&&geoSupported?(updating?'Выполняется':geodata?.nextCheckAt?esc(stamp(geodata.nextCheckAt)):'При запуске демона'):'—'}</dd></div><div><dt>Интервал</dt><dd>${esc(state.settings?.geoRefreshHours??24)} ч</dd></div></dl>${online&&geodata?.pending?`<p class="geo-pending">${icon('info')}Новые базы применятся после остановки и нового запуска маршрутизации.${geodata.serviceReady===false?' Для применения обнови системную службу.':''}</p>`:''}${online&&geodata?.writeFailed?'<p class="runtime-error" role="alert">Не удалось сохранить сведения об обновлении на диск.</p>':''}</section>
    <a class="text-link" href="#settings/network">Настройки обновления ${icon('external')}</a>
    </details></div>`;
  const properties=entry?`<div class="catalog-info">
      <div class="catalog-name"><h2>${esc(entry.name)}</h2><div class="actions">
        <button class="icon-button" type="button" data-action="edit-geo" data-geo="${esc(entry.id)}" aria-label="Изменить набор ${esc(entry.name)}">${icon('edit')}</button>
        <button class="icon-button" type="button" data-action="delete-geo" data-geo="${esc(entry.id)}" aria-label="Удалить набор ${esc(entry.name)}">${icon('trash')}</button></div></div>
      <code>${esc(entry.kind)}:${esc(entry.code)}</code>
      <p>${entry.kind==='geoip'?'Набор IP-адресов и подсетей':'Набор доменов'} «${esc(entry.name)}».</p>
      <small class="geo-source" title="${esc(entry.sourceUrl)}">${esc(sourceLabel(entry.sourceUrl))}</small></div>
      ${destination?`<div class="catalog-pickers"><div><h3 class="caption">${destination.custom?'Профиль':'Маршрут'}</h3>${routePicker}</div><div><h3 class="caption">Действие</h3>${actionPicker}</div></div>
      <button class="button primary" data-action="assign-geo" data-geo="${esc(entry.id)}">${icon(included?'minus':'plus')}${included?'Убрать из правил':'Добавить в правила'}</button>`:
      `<a href="#routing" class="text-link">Выбрать или создать маршрут ${icon('external')}</a>`}
      <div class="catalog-footer"><a class="text-link" href="#${back}">${destination?.custom?'Открыть профиль':'Открыть маршрут'} ${icon('external')}</a></div>`:
      `<div class="empty-state">${icon('globe')}<p>${catalog.length?'Наборы не найдены. Измени запрос.':'Наборов пока нет. Добавь первый набор.'}</p></div>`;
  return `<div class="heading wide-title"><div>${icon('globe')}<h1>GeoSite / GeoIP</h1><p>Наборы доменов и IP-адресов</p></div>
    <a class="button" href="#${back}">${icon('back')}${destination?.custom?'К профилю':'К маршрутизации'}</a></div>
    <div class="catalog-body">
      <section class="catalog-side" aria-label="Каталог GeoIP и GeoSite">
        <div class="catalog-controls"><label class="search">${icon('search')}<input id="catalog-search" type="search" class="input" value="${esc(catalogSearch)}" placeholder="Найти набор" aria-label="Найти набор"></label>
        <button class="icon-button" data-action="edit-geo" data-geo="new" aria-label="Добавить набор">${icon('plus')}</button></div>
        <div class="catalog-entries">${visible.map(g=>`<button class="catalog-entry" data-action="select-geo" data-render-key="catalog-${esc(g.id)}" data-geo="${esc(g.id)}"${entry===g&&!editingId?' aria-current="true"':''}${editingId?' disabled':''}>
          ${icon(g.kind==='geoip'?'pin':'globe')}<span><strong>${esc(g.name)}</strong><code>${esc(g.kind)}:${esc(g.code)}</code></span>${icon('chevron')}</button>`).join('')}</div>
        ${status}</section>
      <section class="catalog-detail" aria-label="Свойства набора">
      ${editingId?`
      <form id="geo-form" class="panel settings-panel geo-form" data-id="${esc(editing?.id || '')}">
        <h2>${editing ? 'Изменить набор' : 'Добавить набор'}</h2>
        <label class="field"><span>Название</span><input class="input" name="name" id="geo-name" value="${esc(draft.name)}" required maxlength="80" placeholder="Например, российские IP" autocomplete="off"></label>
        <div class="field-grid">
          <label class="field"><span>Тип</span><select name="kind" id="geo-kind"><option value="geoip"${draft.kind === 'geoip' ? ' selected' : ''}>GeoIP</option><option value="geosite"${draft.kind === 'geosite' ? ' selected' : ''}>GeoSite</option></select></label>
          <label class="field"><span>Код категории</span><input class="input" name="code" id="geo-code" value="${esc(draft.code)}" required maxlength="80" placeholder="ru или category-ru" autocomplete="off" spellcheck="false"></label>
        </div>
        <div class="settings-divider"></div>
        <label class="field geo-url"><span>Источник базы</span><input class="input" name="sourceUrl" id="geo-source" type="url" value="${esc(draft.sourceUrl)}" required maxlength="2048" placeholder="https://example.org/geoip.dat" autocomplete="off" spellcheck="false"><small>Публичная HTTPS-ссылка на базу .dat. Без логина, пароля и параметров запроса. Ссылки подписок сюда не добавляются.</small></label>
        <div class="note muted-note">${icon('layers')}<div>Код — категория внутри базы. Для российских IP обычно <code>ru</code>, для российских доменов в базе RunetFreedom — <code>category-ru</code>.</div></div>
        <div class="form-error" id="geo-error" role="alert"></div>
        <div class="editor-foot"><button class="button" type="button" data-action="cancel-geo">Отмена</button><button class="button primary" type="submit">${icon(editing ? 'check' : 'plus')}${editing ? 'Сохранить' : 'Добавить'}</button></div>
        <details class="geo-help"><summary>О наборах</summary><p>Последняя проверка · ${esc(online&&geoSupported?stamp(geodata?.attemptedAt||geodata?.checkedAt):'—')}. Обновляются две общие базы RunetFreedom. Категории и правила сохраняются. Набор можно использовать в нескольких профилях.</p></details>
      </form>`:properties}
      </section>
    </div>`;
}

function renderAppearance(background,{icon}) {
  const step=(kind,by,label)=>`<button type="button" class="icon-button" aria-label="${by>0?'Увеличить':'Уменьшить'} · ${label}" data-action="step-appearance" data-step="${by}" data-kind="${kind}">${icon(by>0?'plus':'minus')}</button>`;
  const control=(kind,symbol,label,note,value)=>`<div class="opacity-row">
    <label for="background-${kind}">${icon(symbol)}<span>${label}<small>${note}</small></span></label>
    <div class="opacity-control">${step(kind,-1,label)}
      <input id="background-${kind}" data-background="${kind}" type="range" min="0" max="100" step="1" value="${value}" style="--fill:${value}%" aria-valuetext="${value}%"${kind==='blur'?' aria-describedby="blur-hint"':''}>
      ${step(kind,1,label)}<output id="background-${kind}-value" for="background-${kind}">${value} %</output>
    </div></div>`;
  return `<div class="heading"><div><h1>Оформление</h1><p>Настройки фона окна и боковых панелей.</p></div>
    <button class="button" type="button" data-action="reset-appearance">${icon('refresh')}По умолчанию</button></div>
    <section class="settings-body" aria-label="Интерфейс">
      <h2 class="caption">Тёмная тема</h2>
      <div class="theme-sample">
        <div class="frost-mini" aria-hidden="true"><i></i><i></i><i></i></div>
        <span>Лёд ${icon('checkCircle')}</span>
      </div>
      <div class="interface-settings">
      ${control('opacity','layers','Прозрачность','Текст и иконки остаются непрозрачными.',100-background.opacity)}
      ${control('blur','blur','Размытие','Чем сильнее размытие, тем меньше видны детали фона.',background.blur)}
      <p class="form-note" id="blur-hint"${background.opacity<100?' hidden':''}>Чтобы увидеть размытие, увеличь прозрачность фона.</p>
      <p class="form-note reduced-note">В macOS включено уменьшение прозрачности. Окно использует сплошной фон.</p>
      </div>
      <div class="appearance-foot"><small>${icon('check')}Изменения видны сразу</small><a class="text-link" href="#routing">К маршрутам ${icon('external')}</a></div>
    </section>`;
}

export function renderGlobalSettings(state, { esc, icon, background = {opacity:56,blur:75}, section='network', ipModeStatus = null, ipModeSupported = false, probeConcurrencySupported = false, geoSupported = false, online = false }) {
  const settings = state.settings || {};
  const ipLabels = {auto:'Auto',ipv4:'IPv4',ipv6:'IPv6'};
  const selectedMode = ipLabels[settings.ipMode] ? settings.ipMode : 'auto';
  const activeMode = ipModeStatus && ipLabels[ipModeStatus.active] ? ipLabels[ipModeStatus.active] : null;
  const savedMode = ipModeStatus && ipLabels[ipModeStatus.saved] ? ipLabels[ipModeStatus.saved] : ipLabels[selectedMode];
  const ipStatus = !online ? 'Нет связи с демоном. Действующий режим неизвестен.'
    : !ipModeSupported ? 'Для выбора типа IP установи новый пакет Hvpn. Текущая версия ещё не поддерживает эту настройку.'
    : activeMode ? `Действует: ${activeMode}. Сохранено: ${savedMode}.${ipModeStatus.pending ? ' Новый режим ожидает переподключения.' : ''}`
    : `Сохранено: ${savedMode}. Применится при следующем запуске маршрутизации.`;
  const ipWarning=!activeMode||!online||!ipModeSupported||ipModeStatus?.pending;
  const modeNote=`<p class="form-note" id="ip-mode-status" role="status">${icon('info')}${esc(ipStatus)}</p>`;
  const field = (name, title, unit, min, max, fallback, help) => `<label class="field"><span>${title}</span><span class="setting-value"><input class="input" id="global-${name}" name="${name}" type="number" inputmode="numeric" step="1" min="${min}" max="${max}" required value="${esc(settings[name] ?? fallback)}"><span>${unit}</span></span><small>${help}</small></label>`;
  if(section==='appearance')return renderAppearance(background,{esc,icon});
  if(section==='transfer')return `<div class="heading"><div><h1>Импорт и экспорт</h1><p>Перенос источников, профилей, правил, баз и настроек.</p></div></div>
    <section class="transfer-panel" aria-label="Передача между устройствами">
      <div><h2>Между устройствами</h2><p>Прямая передача с шифрованием в одной сети Wi-Fi или Ethernet.</p></div>
      <div><button class="button" data-action="nearby-receive">${icon('receive')}Принять</button>
        <button class="button primary" data-action="nearby-send">${icon('send')}Отправить</button></div>
      <button class="button" data-action="nearby-devices">${icon('lock')}Доверенные устройства и синхронизация</button>
    </section>
    <section class="transfer-panel" aria-label="Импорт и экспорт">
      <div><h2>Файл .hvpn</h2><p>При экспорте можно задать пароль или сохранить файл без шифрования.</p></div>
      <div><button class="button" data-action="import-backup">${icon('receive')}Импорт</button>
        <button class="button primary" data-action="export-backup">${icon('send')}Экспорт</button></div>
    </section>`;
  return `<div class="heading"><h1>Сеть</h1><button class="button primary" type="submit" form="global-settings">${icon('check')}Сохранить</button></div>
    <form id="global-settings">
      <section class="panel settings-panel">
        <h2>Адресация</h2>
        ${ipWarning?modeNote:''}
        <label class="field"><span>Режим адресации</span><select id="global-ipMode" name="ipMode"${ipModeSupported&&online?'':' disabled'}>${Object.entries(ipLabels).map(([value,label])=>`<option value="${value}"${selectedMode===value?' selected':''}>${label}</option>`).join('')}</select><small>Auto — оба типа адресов. IPv4 или IPv6 — только выбранный тип для сайтов; адреса другого типа отклоняются. Ресурсы без выбранного типа будут недоступны.</small></label>
        <div class="settings-divider"></div>
        <label class="auto-connect-setting"><span><strong>Проверять внешний IP</strong><small>Hvpn обращается к ipify через каждый активный профиль при подключении, смене сервера и раз в минуту. Сервис видит адрес выхода. Статистика хранится только в памяти.</small></span><input type="checkbox" role="switch" name="checkIP"${settings.disableIPCheck?'':' checked'}></label>
        <div class="settings-divider"></div>
        <h2>Обновление конфигураций</h2>
        <div class="field-grid">
          ${field('subscriptionRefreshMinutes', 'Подписки', 'мин', 5, 1440, 60, 'Как часто загружать новые версии всех подписок. От 5 минут до 24 часов.')}
          ${field('geoRefreshHours', 'Базы GeoIP и GeoSite', 'ч', 1, 168, 24, 'По умолчанию — каждые 24 часа. От 1 до 168 часов. Проверка выполняется демоном и при закрытой панели.'+(geoSupported?'':' Для включения автообновления установи новый пакет Hvpn.'))}
        </div>

        <div class="settings-divider"></div>
        <h2>Проверка серверов</h2>
        <div class="field-grid">
          ${field('pingIntervalSeconds', 'Интервал замеров задержки', 'с', 10, 3600, 60, 'Как часто проверять серверы, рабочий и прямой маршруты. Для рабочего профиля используется первый сайт из «Проверки доступа», для «Общего» — первый сайт или контрольный адрес Google. От 10 секунд до 1 часа.')}
          <label class="field"><span>Одновременных проверок</span><select id="global-probeConcurrency" name="probeConcurrency"${probeConcurrencySupported&&online?'':' disabled'}>${[4,8,16].map(value=>`<option value="${value}"${Number(settings.probeConcurrency??8)===value?' selected':''}>${value}</option>`).join('')}</select><small>${probeConcurrencySupported?'Замеры задержки и выбор серверов используют общий лимит для всех профилей. По умолчанию — 8. Изменения действуют после сохранения без переподключения VPN.':'Для настройки параллельных проверок установи новый пакет Hvpn.'}</small></label>
          ${field('switchThresholdMs', 'Порог задержки для смены', 'мс', 20, 5000, 200, 'При превышении порога ищем замену. Если оба сервера медленнее порога, при подключении проверяем выигрыш не менее 20% и 50 мс. При потере доступа важнее восстановить связь.')}
        </div>
        <div class="settings-divider"></div>
        <p class="form-note">${icon('info')}Порог запускает поиск замены. Если быстрые серверы недоступны или через них открываются не все проверочные сайты, задержка может остаться выше порога.</p>
        <h2>Автоматическое переключение</h2>
        <div class="field-grid">
          ${field('switchCooldownSeconds', 'Пауза между переключениями', 'с', 0, 3600, 120, 'Пауза действует при исправном подключении. Превышение порога или сбой проверки сайта позволяют сменить сервер сразу.')}

        </div>
        <div class="form-error" id="global-settings-error" role="alert"></div>
        ${!geoSupported||!probeConcurrencySupported?'<p class="geo-pending">Для недоступных настроек установи новый пакет Hvpn.</p>':''}
        <details class="settings-help"><summary>Как применяются настройки</summary>
          ${ipWarning?'':modeNote}
        <div class="note muted-note geo-advisory">${icon('info')}<div>Параметры передаются локальному демону. Выключенные серверы исключаются из автоматических проверок и выбора.</div></div>
        <p class="form-note">Сохранение типа IP не прерывает подключения. Для применения останови маршрутизацию и подключи нужные профили заново либо установи новый пакет Hvpn. Если браузер сохранил старый адрес или использует собственный DNS, может потребоваться перезапуск браузера или использование системного DNS.</p>
        <div class="form-note">${icon('lock')}Используемая версия конфигурации сохраняется до безопасной смены сервера.</div>
          <div class="field"><span>Порядок выбора</span><div class="note muted-note">${icon('order')}Подключаемся через первый сервер, прошедший проверку доступа. Затем в фоне сравниваем основные серверы в пределах порога и при необходимости резерв. При равном приоритете выбираем меньшую задержку.</div></div>
        </details>
      </section>
    </form>`;
}

// History is display-only: identifiers are resolved from the current catalog,
// while measurements and priorities always come from the event snapshot.
export const historyReasons = Object.freeze({
  within_threshold: 'Приоритет и пинг в норме', available_above_threshold: 'Доступен, но пинг выше порога',
  archive_within_threshold: 'Резерв из архива: пинг в норме', archive_available_above_threshold: 'Резерв из архива: пинг выше порога',
  no_available_servers: 'Нет доступных серверов', unavailable: 'Сервер недоступен',
  connect: 'Подключение профиля', disconnect: 'Отключение профиля', stopped: 'Маршрутизация остановлена',
  stop_routing: 'Маршрутизация остановлена', profile_removed: 'Профиль удалён',
  profile_disabled: 'Профиль выключен', manual: 'Ручной выбор', auto: 'Автоматический выбор',
  timeout: 'Время ожидания истекло', probe_failed: 'Проверка не прошла', error: 'Проверка не прошла',
  unsupported: 'Формат не поддержан', missing: 'Нет параметров подключения',
  available: 'Доступен', done: 'Проверка завершена', unknown: 'Причина не указана',
  next_profile: 'Нет доступного сервера: следующий профиль', disconnected: 'Профиль отключён',
  routing_stopped: 'Маршрутизация остановлена', routing_failed: 'Не удалось применить маршрутизацию',
  engine_lost: 'Связь с процессом VPN потеряна', daemon_stopped: 'Демон остановлен', probe_error: 'Не удалось выполнить проверку',
  initial_selection: 'Первый выбор', availability_restored: 'Доступность восстановилась',
  archive_fallback: 'Переход в архив', archive_return: 'Возврат из архива',
  server_excluded: 'Сервер исключён из выбора', server_unavailable: 'Сервер недоступен', server_stale: 'Замер устарел',
  latency_threshold: 'Пинг превысил порог', priority_changed: 'Приоритет изменился', better_candidate: 'Автоматическая смена сервера',
});

export function historyQuery(kind, profileId = '', before = null) {
  const query = new URLSearchParams({kind: kind === 'measurements' ? kind : 'switches', limit: '100'});
  if (profileId) query.set('profileId', profileId);
  if (Number.isSafeInteger(before) && before > 0) query.set('before', String(before));
  return `/api/hvpn/history?${query}`;
}

export function mergeHistoryPage(previous, page, append = false) {
  const entries = Array.isArray(page?.items) ? page.items : [];
  const unique = new Map((append ? previous : []).filter(row => Number.isSafeInteger(row?.seq) && row.seq > 0).map(row => [row.seq, row]));
  for (const row of entries) if (Number.isSafeInteger(row?.seq) && row.seq > 0) unique.set(row.seq, row);
  return [...unique.values()].sort((left, right) => right.seq - left.seq);
}

function historyHeading(kind,description,icon){
  const tabs=[['commands','Команды'],['switches','Переключения'],['measurements','Замеры']];
  return `<div class="heading wide-title"><div>${icon('history')}<h1>Журнал</h1><p>${description}</p></div>
    <div class="segmented" role="group" aria-label="Тип истории">${tabs.map(([id,label])=>`<button class="${kind===id?'active':''}" type="button" data-action="${id==='commands'?'show-commands':'history-tab'}" data-kind="${id}" aria-pressed="${kind===id}">${label}</button>`).join('')}</div></div>`;
}

export function renderJournal(events,state,key,{esc,icon,connectionState}){
  const items=events.map(event=>{
    const result=event.operationId?operationOutcome(event):{tone:'done',label:'Сохранено',message:event.detail||'Настройки сохранены'};
    const title=event.operationId?`${operationTitles[event.action]||'Действие'} · ${event.profileName}`:event.title;
    const time=event.at?new Date(event.at).toLocaleTimeString('ru-RU'):'—';
    const symbol=icon(result.tone==='done'?'checkCircle':result.tone==='pending'?'clock':'info');
    return {event,result,time,title,symbol,key:event.key||`local-${event.at}-${title}`};
  });
  const head=historyHeading('commands','Последние действия · до 30 записей',icon);
  const selection=items.find(item=>item.key===key)||items[0];
  if(!selection)return head+`<div class="empty-state">${icon('history')}Команд пока нет. Здесь появятся результаты подключений и проверок.</div>`;
  const {event,title,symbol,result}=selection;
  const profile=state.profiles.find(p=>p.id===event.profileId);
  const full=value=>value?new Date(value).toLocaleString('ru-RU'):'Время не передано';
  const meta=[event.configName,event.serverName,event.site,Number.isFinite(event.durationMs)?event.durationMs+' мс':''].filter(Boolean);
  return head+`<div class="journal">
    <section class="log-list" aria-label="Результаты команд"><h2 class="caption">Результаты команд</h2>
    <div class="log-scroll">${items.map(item=>`<button class="log-item event-${item.result.tone}" data-action="select-command" data-key="${esc(item.key)}" data-render-key="log-${esc(item.key)}"${item===selection?' aria-current="true"':''}>
      <span class="event-symbol">${item.symbol}</span><span><strong>${esc(item.title)}</strong><small>${esc(item.result.message)}</small></span>
      <time title="${esc(full(item.event.at))}">${esc(item.time)}${icon('chevron')}</time></button>`).join('')}</div></section>
    <section class="log-detail event-${result.tone}" aria-label="Подробности команды">
      <h2 class="caption">Подробности</h2><h3>${esc(title)}</h3><time>${esc(full(event.at))}</time>
      <div class="log-result"><span class="event-symbol">${symbol}</span><div><span class="screen-reader-only">${esc(result.label)}</span>${esc(result.message)}
      ${meta.length?`<p>${esc(meta.join(' · '))}</p>`:''}</div></div>
      ${profile?`<div class="log-current"><p>Текущий статус профиля</p>${connectionState(profile)}</div>
        <a class="button primary" href="#profile/${esc(profile.id)}/configs">${icon('layers')}Открыть профиль</a>`:
        event.profileId?'<p>Профиль удалён.</p>':''}
    </section></div>`;
}

export function renderHistory(state, history, {esc, icon}) {
  const isSwitch = history.kind !== 'measurements';
  const profileName = id => state.profiles.find(profile => profile.id === id)?.name || `Удалённый профиль · ${id || '—'}`;
  const serverName = (profileId, id) => {
    if (!id) return '—';
    const profile = state.profiles.find(item => item.id === profileId);
    return [...(profile?.configs || []).flatMap(config => config.servers || []), ...(profile?.archive || [])].find(server => server.id === id)?.name || `Сервер · ${id}`;
  };
  const latency = value => Number.isFinite(value) && value >= 0 ? `${Math.round(value)} мс` : '—';
  const priority = value => Number.isFinite(value) ? String(value) : '—';
  const time = at => Number.isFinite(at) && at > 0 ? new Date(at).toLocaleString('ru-RU', {day:'2-digit',month:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit'}) : '—';
  const reason = code => historyReasons[code] || 'Причина не указана';
  const archiveChange = row => !row.newServerId ? (row.oldArchived ? 'Архив → нет сервера' : '—') : row.newArchived ? (row.oldArchived ? 'Архив → архив' : 'Переход в архив') : row.oldArchived ? 'Выход из архива' : 'Текущие серверы';
  const switchCells = row => {
    const failures = Array.isArray(row.siteErrors) ? row.siteErrors.map(detail =>
      `<small class="history-detail">${esc(detail)}</small>`).join('') : '';
    if (row.trigger === 'candidate_failed' || row.trigger === 'access_failed') {
      const active = row.trigger === 'access_failed';
      const id = active ? row.oldServerId : row.attemptedServerId;
      const archived = active ? row.oldArchived : row.attemptedArchived;
      return `<td><div class="history-server">${esc(serverName(row.profileId, id))}</div></td>
        <td><span class="chip amber">${active ? 'Сбой проверки сайта' : 'Кандидат отклонён'}</span>
        ${failures || esc(row.error || 'Проверка доступа не пройдена.')}</td>
        <td class="history-numeric">—</td><td class="history-numeric">${priority(row.attemptedPriority)}</td>
        <td>${archived ? 'Архив' : 'Основной'}</td>`;
    }
    if (row.trigger === 'switch_failed') {
      const pair = (active, attempted) => `<td class="history-numeric">${active}<small class="history-detail">${attempted}</small></td>`;
      return `<td><div class="history-server">${esc(serverName(row.profileId, row.oldServerId))}
        <span>Кандидат · ${esc(serverName(row.profileId, row.attemptedServerId))}</span></div></td>
        <td><span class="chip amber">Не удалось переключиться</span>
        ${failures || `<small class="history-detail">${esc(row.error || 'Сервер не ответил.')}</small>`}
        <small class="history-detail">Текущий сеанс сохранён.</small></td>
        ${pair(latency(row.oldLatencyMs), latency(row.attemptedLatencyMs))}
        ${pair(priority(row.oldPriority), priority(row.attemptedPriority))}
        <td>${row.oldArchived ? 'Архив' : 'Основной'}<small class="history-detail">${row.attemptedArchived ? 'Архив' : 'Основной'}</small></td>`;
    }
    return `<td><div class="history-server">${esc(serverName(row.profileId, row.oldServerId))}<span aria-label="сменился на">→</span>${esc(serverName(row.profileId, row.newServerId))}</div></td><td>${esc(reason(row.trigger || row.reason))}${row.trigger && row.trigger !== row.reason ? `<small class="history-detail">${esc(reason(row.reason))}</small>` : ''}</td><td class="history-numeric">${latency(row.oldLatencyMs)} → ${latency(row.newLatencyMs)}</td><td class="history-numeric">${priority(row.oldPriority)} → ${priority(row.newPriority)}</td><td>${esc(archiveChange(row))}</td>`;
  };
  const rows = history.items.map(row => `<tr data-render-key="history-${row.seq}"><td class="history-time">${esc(time(row.at))}</td><td>${esc(profileName(row.profileId))}</td>${isSwitch ?
    switchCells(row) :
    `<td>${esc(serverName(row.profileId, row.serverId))}</td><td><span class="chip ${row.available === true ? 'green' : 'amber'}">${row.available === true ? 'Доступен' : 'Недоступен'}</span>${row.available !== true ? `<small class="history-detail">${esc(reason(row.reason || row.status))}</small>` : ''}</td><td class="history-numeric">${latency(row.latencyMs)}</td><td class="history-numeric">${priority(row.priority)}</td><td>${row.archived ? 'Архив' : 'Текущий'}</td>`}</tr>`).join('');
  const selectedDeletedProfile = history.profileId && !state.profiles.some(profile => profile.id === history.profileId);
  return `${historyHeading(history.kind,'Выбор серверов и результаты проверок.',icon)}
    <div class="history-toolbar"><label class="history-filter"><span>Профиль</span><select id="history-profile" aria-label="Профиль в истории"><option value="">Все профили</option>${state.profiles.map(profile => `<option value="${esc(profile.id)}"${history.profileId === profile.id ? ' selected' : ''}>${esc(profile.name)}</option>`).join('')}${selectedDeletedProfile ? `<option selected value="${esc(history.profileId)}">${esc(profileName(history.profileId))}</option>` : ''}</select></label><button class="button" type="button" data-action="history-refresh"${history.loading ? ' disabled' : ''}>${icon('refresh', history.loading ? 'spin' : '')}Обновить историю</button></div>
    ${history.error ? `<div class="note muted-note" role="alert">${icon('info')}${esc(history.error)}</div>` : ''}${history.writeFailed ? `<div class="note muted-note" role="alert">${icon('info')}Не удалось сохранить часть истории на диск. После перезапуска эти записи могут быть потеряны.</div>` : ''}
    <section class="panel history-panel" aria-label="${isSwitch ? 'История переключений' : 'История замеров'}"><div class="history-scroll" tabindex="0" aria-label="Таблица истории"><table class="server-table history-table"><thead><tr><th scope="col">Время</th><th scope="col">Профиль</th><th scope="col">${isSwitch ? 'Серверы' : 'Сервер'}</th><th scope="col">${isSwitch ? 'Причина' : 'Результат'}</th><th scope="col">Задержка</th><th scope="col">Приоритет</th><th scope="col">Архив</th></tr></thead><tbody>${rows || `<tr><td colspan="7"><div class="server-empty">${history.loading ? 'Загружаем историю…' : history.error ? 'История пока недоступна.' : 'Записей пока нет. Здесь появятся результаты следующих проверок.'}</div></td></tr>`}</tbody></table></div><div class="history-footer"><span>${history.items.length} записей${history.loadedAt ? ` · загружено ${esc(time(history.loadedAt))}` : ''}. Время этого устройства.</span>${history.nextBefore ? `<button class="button small" type="button" data-action="history-more"${history.loading ? ' disabled' : ''}>${history.loading ? 'Загружаем…' : 'Показать ещё'}</button>` : ''}</div></section>`;
}

// Read-only daemon metadata is kept outside editable preferences and localStorage.
export function normalizeWorkRouteSet(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const clean = key => [...new Set((Array.isArray(value[key]) ? value[key] : [])
    .filter(item => typeof item === 'string' && item.length <= 512 && !/[\u0000-\u001f\u007f]/.test(item))
    .map(item => item.trim()).filter(Boolean))].slice(0, 20000);
  return { routeCidrs: clean('routeCidrs'), dnsServers: clean('dnsServers'), dnsDomains: clean('dnsDomains') };
}

export function openvpnReadiness(runtime = {}, known = true) {
  const fresh = runtime.statusFresh !== false;
  const tunnel = known && fresh && runtime.tunnelConnected === true;
  const routes = known && fresh && tunnel && runtime.routingReady === true;
  const access = known && routes && runtime.status === 'on'
    && ['available', 'unavailable', 'stale'].includes(runtime.accessStatus) ? runtime.accessStatus : 'unchecked';
  return { tunnel, routes, access, known };
}

export function renderOpenVPNReadiness(runtime, known, { esc, icon }) {
  const status = openvpnReadiness(runtime, known);
  const entries = [
    ['Туннель', !known ? 'нет данных' : runtime.statusFresh === false && runtime.requested ? 'состояние устарело' : status.tunnel ? 'подключён' : 'не подключён', status.tunnel],
    ['Маршруты', !known ? 'нет данных' : runtime.statusFresh === false && runtime.requested ? 'состояние устарело' : status.routes ? 'готовы' : 'не готовы', status.routes],
    ['Доступ', !known ? 'нет данных' : { available: 'проверен', unavailable: 'недоступен', stale: 'проверка устарела', unchecked: 'не проверен' }[status.access], status.access === 'available'],
  ];
  return `<div class="work-readiness" aria-label="Готовность OpenVPN">${entries.map(([label, value, ready]) => `<span class="work-readiness-item ${ready ? 'ready' : status.access === 'unavailable' && label === 'Доступ' ? 'failed' : ''}">${icon(ready ? 'checkCircle' : 'info')}<span>${label}: <strong>${esc(value)}</strong></span></span>`).join('')}</div><p class="metrics-note">Доступ проверяется через туннель и подтверждается на 60 секунд. Правила выбора профиля проверяются отдельно.</p>`;
}

export function renderOpenVPNRoutes(profile, facts, runtime, known, { esc, icon, timeLabel }) {
  if (profile.type !== 'openvpn') return '';
  const work = runtime?.workRoutes && typeof runtime.workRoutes === 'object' ? runtime.workRoutes : null;
  const imported = profile.configs.filter(config => facts.get(config.id)?.imported || facts.get(config.id)?.openvpnRoutes || facts.get(config.id)?.openvpnRoutesError);
  const fromSession = normalizeWorkRouteSet(work?.fromConfig);
  const fromServer = normalizeWorkRouteSet(work?.fromServer);
  const effective = normalizeWorkRouteSet(work?.effective);
  const received = Number.isFinite(work?.receivedAt) && work.receivedAt > 0;
  const active = known && work?.active === true;
  const applied = active && work.routesReady === true && openvpnReadiness(runtime, known).routes;
  const routeCount = data => data?.routeCidrs.length || 0;
  const sets = (data, emptyMessage, sectionKey) => {
    if (!data) return `<p class="work-route-empty">${esc(emptyMessage)}</p>`;
    return `<div class="work-route-sets">${[['routeCidrs', 'Подсети'], ['dnsDomains', 'DNS-домены'], ['dnsServers', 'DNS-серверы']].map(([key, label]) => `<section class="work-route-set" aria-label="${label}"><h4>${label} <span>${data[key].length}</span></h4>${data[key].length ? `<ul data-work-scroll="${esc(`${profile.id}:${sectionKey}:${key}`)}" tabindex="0" aria-label="${label}">${data[key].map(value => `<li><code>${esc(value)}</code></li>`).join('')}</ul>` : '<p>Не указаны</p>'}</section>`).join('')}</div>`;
  };
  const currentConfig = profile.configs.find(config => config.id === work?.configId);
  const currentImported = currentConfig && facts.get(currentConfig.id)?.openvpnRoutes;
  const canonical = data => JSON.stringify(Object.fromEntries(Object.entries(data).map(([key, values]) => [key, [...values].sort()])));
  const changedSinceConnect = work && fromSession && currentImported && canonical(fromSession) !== canonical(currentImported);
  const stateText = !known ? 'Состояние подключения не подтверждено. Показаны последние полученные данные.'
    : applied ? 'Системные маршруты рабочего интерфейса готовы.'
    : work && !work.active ? 'Последние полученные данные. Сейчас эти маршруты не применяются.'
    : work ? 'Данные сеанса получены; готовность маршрутизации ещё не подтверждена.'
    : 'Маршруты от VPN-сервера появятся после первого подключения.';
  const summary = effective ? `Подсети: ${routeCount(effective)} · DNS-домены: ${effective.dnsDomains.length} · DNS-серверы: ${effective.dnsServers.length}` : '';
  const dnsState = !known ? 'состояние неизвестно' : !active ? 'не применяется' : work.dnsReady === true ? 'готов' : 'готовность не подтверждена';
  const rulesCopied = imported.some(config => { const fact = facts.get(config.id); return fact.openvpnRulesImported || fact.openvpnRoutes?.routeCidrs.length || fact.openvpnRoutes?.dnsDomains.length; });
  const ruleNote = rulesCopied
    ? 'Правила добавлены в «Через профиль». Изменяй их там; повторное подключение не перезаписывает изменения.'
    : 'Маршруты и DNS-домены из файла и первого ответа VPN-сервера добавятся в «Через профиль». После добавления их можно редактировать там; повторное подключение не перезаписывает изменения.';
  return `<section class="panel work-routes-panel" aria-label="Маршруты OpenVPN"><div class="panel-head"><div><h2>Маршруты OpenVPN</h2><p>Сведения из импортированных файлов и текущего либо последнего сеанса.</p></div><span class="chip">Только чтение</span></div><div class="work-routes-status ${applied ? 'ready' : ''}" role="status">${icon(applied ? 'checkCircle' : 'info')}<div><strong>${esc(stateText)}</strong>${summary ? `<small>Объединённый список: ${summary}</small>` : ''}${work?.interface ? `<small>Интерфейс: ${esc(work.interface)}${currentConfig ? ` · ${esc(currentConfig.name)}` : ''}</small>` : ''}${work ? `<small>DNS: ${dnsState}</small>` : ''}${received ? `<small>Получено ${esc(timeLabel(work.receivedAt))}${known && !active ? ' · неактивный сеанс' : ''}</small>` : ''}</div></div>${work?.error ? `<p class="runtime-error work-routes-error" role="alert">${esc(work.error)}</p>` : ''}
    <div class="work-route-sources"><section class="work-route-source"><h3>${icon('file')}Из конфигурации</h3>${imported.length ? imported.map(config => { const data = facts.get(config.id)?.openvpnRoutes; return `<details class="work-route-config" data-work-details="${esc(`${profile.id}:${config.id}`)}" open><summary><span>${esc(config.name)}${!config.enabled ? ' · выключена' : ''}</span><small>${data ? `Подсети: ${routeCount(data)}` : 'нет сведений'}</small></summary>${facts.get(config.id)?.openvpnRoutesError ? `<p class="runtime-error" role="alert">${esc(facts.get(config.id).openvpnRoutesError)}</p>` : ''}${sets(data, 'Метаданные импортированного файла ещё не получены от демона.', config.id)}${data && !data.routeCidrs.length && !data.dnsDomains.length && !data.dnsServers.length ? '<p class="work-route-empty">В файле нет явных маршрутов и DNS-настроек. Сервер может прислать их при подключении.</p>' : ''}</details>`; }).join('') : '<p class="work-route-empty">Импортируй комплект OpenVPN, чтобы увидеть настройки из файла.</p>'}</section>
    <section class="work-route-source"><h3>${icon('globe')}Получено от VPN-сервера</h3>${!work || !received ? '<p class="work-route-empty">Сведения ещё не получены. Они появятся после подключения и ответа VPN-сервера.</p>' : `${sets(fromServer, 'Демон пока не передал список серверных маршрутов.', 'server')}${fromServer && !fromServer.routeCidrs.length && !fromServer.dnsDomains.length && !fromServer.dnsServers.length ? '<p class="work-route-empty">Сервер не прислал дополнительные маршруты или DNS-настройки.</p>' : ''}`}</section></div>
    ${changedSinceConnect ? `<section class="work-route-previous"><h3>Из конфигурации ${active ? 'текущего' : 'последнего'} сеанса</h3><p>Импортированный файл изменился после начала сеанса. В этом сеансе использовался предыдущий комплект.</p>${sets(fromSession, '', 'session')}</section>` : ''}
    <div class="server-catalog-foot">${ruleNote} Эти списки показывают источник правил. DNS-серверы остаются параметрами подключения.</div></section>`;
}
