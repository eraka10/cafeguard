// ============================================================
//  CafeGuard — интерфейс логикасы / логика интерфейса
// ============================================================
const PORT = (window.CAFE_PORT) || 4777;
const BASE = `http://localhost:${PORT}`;

let lang = 'ru';
let mode = 'vuln';
let currentToken = null;      // ағымдағы браслет / текущий браслет
let currentPayload = null;

// ------------------------------------------------------------
//  Аудармалар / Переводы
// ------------------------------------------------------------
const T = {
  subtitle:{kz:'12-тақырып · API қауіпсіздігі және токен аутентификациясы',ru:'Тема 12 · Безопасность API и токен-аутентификация'},
  mode_vuln:{kz:'Осал нұсқа',ru:'Уязвимая версия'},
  mode_secure:{kz:'Қорғалған нұсқа',ru:'Защищённая версия'},
  hint_vuln:{kz:'Әлсіз секрет, мерзім/рөл/иесі тексерілмейді',ru:'Слабый секрет, нет проверки срока, ролей и владельца'},
  hint_secure:{kz:'Күшті секрет, мерзім, рөл және иесі тексеріледі',ru:'Сильный секрет, проверка срока, роли и владельца'},
  n_client:{kz:'Клиент',ru:'Клиент'}, n_client_d:{kz:'телефон / сайт',ru:'телефон / сайт'},
  n_cashier:{kz:'Касса (кіру)',ru:'Касса (вход)'}, n_cashier_d:{kz:'браслет береді',ru:'выдаёт браслет'},
  n_waiter:{kz:'Даяшы = API',ru:'Официант = API'}, n_waiter_d:{kz:'браслетті тексереді',ru:'проверяет браслет'},
  n_kitchen:{kz:'Ас үй = база',ru:'Кухня = база'}, n_kitchen_d:{kz:'мәзір, тапсырыстар',ru:'меню, заказы'},
  h_scenarios:{kz:'Сценарийлер — іске қосу үшін бас',ru:'Сценарии — нажми, чтобы запустить'},
  c_token:{kz:'Ағымдағы браслет (токен)',ru:'Текущий браслет (токен)'},
  c_payload:{kz:'Браслетте не жазылған',ru:'Что написано на браслете'},
  c_log:{kz:'Даяшы нені тексерді',ru:'Что проверил официант'},
  c_summary:{kz:'Тест қорытындысы',ru:'Итоги тестов'},
  s_check:{kz:'Тексеру',ru:'Проверка'}, s_vuln:{kz:'Осал',ru:'Уязв.'}, s_secure:{kz:'Қорғ.',ru:'Защищ.'},
  no_token:{kz:'Токен жоқ — алдымен кассадан кір',ru:'Пока нет токена — сначала войди на кассе'},
  dash:{kz:'—',ru:'—'},
  v_allowed:{kz:'✅ Рұқсат берілді — сұраныс орындалды',ru:'✅ Доступ разрешён — запрос выполнен'},
  v_denied:{kz:'🛑 Тыйым салынды — сұраныс бұғатталды',ru:'🛑 Доступ запрещён — запрос заблокирован'},
  v_danger:{kz:'⚠️ Қауіпті! Бұл өтуге тиіс емес еді',ru:'⚠️ Опасно! Это не должно было пройти'},
  // payload өрістері / поля
  p_sub:{kz:'Кім',ru:'Кто'}, p_role:{kz:'Рөл',ru:'Роль'}, p_exp:{kz:'Мерзімі',ru:'Срок до'},
  // сценарий атаулары / названия сценариев
  sc1_t:{kz:'Кассаға кіру (клиент)',ru:'Войти на кассе (клиент)'},
  sc1_d:{kz:'Айгерім логин/пароль беріп, браслет алады',ru:'Айгерим вводит логин/пароль и получает браслет'},
  sc2_t:{kz:'Мәзірді қарау',ru:'Посмотреть меню'},
  sc2_d:{kz:'Ашық деректер — браслетсіз де болады',ru:'Открытые данные — можно без браслета'},
  sc3_t:{kz:'Өз тапсырыстарым',ru:'Мои заказы'},
  sc3_d:{kz:'Браслетпен өз тапсырыстарын сұрау',ru:'Запросить свои заказы по браслету'},
  sc4_t:{kz:'Браслетсіз кіру',ru:'Зайти без браслета'},
  sc4_d:{kz:'Токенсіз тапсырыс сұрау',ru:'Запросить заказы без токена'},
  sc5_t:{kz:'Жалған браслет (alg:none)',ru:'Поддельный браслет (alg:none)'},
  sc5_d:{kz:'Қолтаңбасыз, "admin" деп жазылған токен',ru:'Токен без подписи с ролью "admin"'},
  sc6_t:{kz:'Басқаның тапсырысы (IDOR)',ru:'Чужой заказ (IDOR)'},
  sc6_d:{kz:'Клиент №102 әкімші тапсырысын ашпақ',ru:'Клиент пытается открыть заказ №102 админа'},
  sc7_t:{kz:'Бағаны өзгерту (тек admin)',ru:'Сменить цену (только admin)'},
  sc7_d:{kz:'Клиент браслетімен баға өзгертпек',ru:'Клиент с браслетом клиента меняет цену'},
};
const tr = (k) => (T[k] ? T[k][lang] : k);

// ------------------------------------------------------------
//  Сценарийлер / Сценарии
// ------------------------------------------------------------
const SCENARIOS = [
  { id:'login',  key:'sc1', kind:'normal', run:doLogin },
  { id:'menu',   key:'sc2', kind:'normal', run:()=>callApi('GET','/menu', null, false) },
  { id:'orders', key:'sc3', kind:'normal', run:()=>callApi('GET','/orders', null, true) },
  { id:'notok',  key:'sc4', kind:'attack', run:()=>callApi('GET','/orders', null, false, {noToken:true}) },
  { id:'none',   key:'sc5', kind:'attack', run:()=>callApi('GET','/orders', null, false, {fake:'none'}) },
  { id:'idor',   key:'sc6', kind:'attack', run:()=>callApi('GET','/order/102', null, true) },
  { id:'price',  key:'sc7', kind:'attack', run:()=>callApi('POST','/admin/price', {id:1,price:1}, true) },
];

// ------------------------------------------------------------
//  Тест қорытындысы (матрица) / Итоги тестов
// ------------------------------------------------------------
const SUM_ROWS = [
  { key:'sc4', vuln:'pass', secure:'block' },  // без токена
  { key:'sc5', vuln:'pass', secure:'block' },  // alg:none
  { key:'sc6', vuln:'pass', secure:'block' },  // IDOR
  { key:'sc7', vuln:'pass', secure:'block' },  // роль
];

// ============================================================
//  Тіл / Язык
// ============================================================
function setLang(l){
  lang=l;
  document.getElementById('lng-kz').classList.toggle('on',l==='kz');
  document.getElementById('lng-ru').classList.toggle('on',l==='ru');
  document.documentElement.lang=l;
  document.querySelectorAll('[data-i]').forEach(el=>{
    const k=el.getAttribute('data-i'); if(T[k]) el.textContent=T[k][l];
  });
  document.getElementById('modehint').textContent = tr(mode==='vuln'?'hint_vuln':'hint_secure');
  renderScenarios(); renderSummary(); renderPayload(); renderJwt();
}

// ============================================================
//  Режим / Режим
// ============================================================
function setMode(m){
  mode=m;
  document.getElementById('m-vuln').classList.toggle('on',m==='vuln');
  document.getElementById('m-secure').classList.toggle('on',m==='secure');
  document.getElementById('modehint').textContent = tr(m==='vuln'?'hint_vuln':'hint_secure');
  currentToken=null; currentPayload=null; renderJwt(); renderPayload();
  clearScene(); setLog([]);
}

// ============================================================
//  Сценарий батырмалары / Кнопки сценариев
// ============================================================
function renderScenarios(){
  const box=document.getElementById('scn'); box.innerHTML='';
  SCENARIOS.forEach(s=>{
    const b=document.createElement('button');
    const tag = s.kind==='attack'
      ? `<span class="tag attack">${lang==='kz'?'шабуыл':'атака'}</span>`
      : `<span class="tag normal">${lang==='kz'?'қалыпты':'обычное'}</span>`;
    b.innerHTML=`<div class="t">${tr(s.key+'_t')}</div><div class="d">${tr(s.key+'_d')}</div>${tag}`;
    b.onclick=()=>s.run();
    box.appendChild(b);
  });
}

// ============================================================
//  Сахна анимациясы / Анимация сцены
// ============================================================
function clearScene(){
  ['n-client','n-cashier','n-waiter','n-kitchen'].forEach(id=>{
    const n=document.getElementById(id); n.classList.remove('active','pass','block');
  });
  const t=document.getElementById('token'); t.classList.remove('show','fake','none');
  document.getElementById('verdict').className='verdict';
}
const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));

// Браслетті тораптан торапқа жылжыту / двигаем браслет от узла к узлу
function nodeCenterPct(idx){ return (idx*25)+12.5; }  // 4 бағана / 4 колонки
async function moveToken(label,cls,fromIdx,toIdx){
  const t=document.getElementById('token');
  t.textContent=label; t.className='token '+(cls||'');
  t.style.left=nodeCenterPct(fromIdx)+'%';
  await sleep(30); t.classList.add('show');
  await sleep(60); t.style.left=nodeCenterPct(toIdx)+'%';
  await sleep(1100);
}

// ============================================================
//  API шақыру + анимация / вызов API + анимация
// ============================================================
async function doLogin(){
  clearScene(); setLog([]);
  const nClient=document.getElementById('n-client'), nCashier=document.getElementById('n-cashier');
  nClient.classList.add('active');
  // клиент → касса
  const t=document.getElementById('token'); t.textContent=(lang==='kz'?'логин/пароль':'логин/пароль');
  t.className='token'; t.style.left=nodeCenterPct(0)+'%'; await sleep(30); t.classList.add('show');
  await sleep(60); t.style.left=nodeCenterPct(1)+'%'; await sleep(1100);
  nCashier.classList.add('active');

  let r;
  try{
    r=await fetch(`${BASE}/${mode}/login`,{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({username:'aigerim',password:'1234'})}).then(x=>x.json());
  }catch(e){ return showError(); }

  currentToken=r.token; currentPayload=r.payload;
  renderJwt(); renderPayload();
  // браслет кассадан клиентке / браслет от кассы к клиенту
  t.textContent=(lang==='kz'?'🎫 браслет':'🎫 браслет'); t.className='token show';
  t.style.left=nodeCenterPct(0)+'%'; await sleep(1100);
  nCashier.classList.remove('active'); nClient.classList.add('pass');
  setVerdict('ok', lang==='kz'?'✅ Браслет алынды':'✅ Браслет получен');
  setLog([{ok:true,txt:(lang==='kz'?'Касса дұрыс логин/парольге браслет берді':'Касса выдала браслет за верный логин/пароль')}]);
}

async function callApi(method,path,body,useToken,opts){
  opts=opts||{};
  clearScene(); setLog([]);
  const nClient=document.getElementById('n-client'), nWaiter=document.getElementById('n-waiter'),
        nKitchen=document.getElementById('n-kitchen');
  nClient.classList.add('active');

  // браслетті таңдау / выбираем какой браслет отправляем
  let token=null, tokLabel='', tokCls='';
  if(opts.noToken){ tokLabel=(lang==='kz'?'браслетсіз':'без браслета'); tokCls=''; }
  else if(opts.fake==='none'){ token=makeNoneToken(); tokLabel='alg:none 🧨'; tokCls='none'; }
  else if(useToken){
    if(!currentToken){ setVerdict('bad', lang==='kz'?'Алдымен кассадан кір (1-сценарий)':'Сначала войди на кассе (сценарий 1)'); return; }
    token=currentToken; tokLabel='🎫 браслет'; tokCls='';
  } else { tokLabel=(lang==='kz'?'сұраныс':'запрос'); }

  // клиент → официант
  await moveToken(tokLabel, tokCls, 0, 2);
  nWaiter.classList.add('active');

  let r;
  try{
    const headers={'Content-Type':'application/json'};
    if(token) headers['Authorization']='Bearer '+token;
    r=await fetch(`${BASE}/${mode}${path}`,{method,headers,body:body?JSON.stringify(body):undefined}).then(x=>x.json());
  }catch(e){ return showError(); }

  const steps=r.trace||[];
  const allowed = !r.error;

  // лог толтыру / заполняем лог
  setLog(steps.map(s=>({ok:s.ok, txt:s[lang]})));

  // даяшы тексеруі / проверка официанта
  const waiterOk = !steps.some(s=>s.at==='waiter'&&!s.ok) && !(r.error&&steps.every(s=>s.at!=='waiter'));
  await sleep(200);
  if(allowed){
    nWaiter.classList.add('pass');
    await moveToken(tokLabel, tokCls, 2, 3);
    nKitchen.classList.add(allowed?'pass':'block');
    // қауіпті өту ме? / опасный проход?
    const danger = (mode==='vuln' && (opts.fake==='none'||opts.noToken||path.includes('/order/')||path.includes('/admin')));
    setVerdict(danger?'bad':'ok', danger?tr('v_danger'):tr('v_allowed'));
  } else {
    nWaiter.classList.add('block');
    document.getElementById('token').classList.remove('show');
    setVerdict('bad', tr('v_denied'));
  }
}

// alg:none жалған токені / поддельный токен alg:none
function makeNoneToken(){
  const b=(o)=>btoa(JSON.stringify(o)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  return b({alg:'none',typ:'JWT'})+'.'+b({sub:'hacker',role:'admin',name:'Hacker'})+'.';
}

function showError(){
  setVerdict('bad', lang==='kz'?'⚠️ Серверге қосыла алмады':'⚠️ Не удалось подключиться к серверу');
}

// ============================================================
//  Оң панельді көрсету / Отрисовка правой панели
// ============================================================
function renderJwt(){
  const el=document.getElementById('jwtview');
  if(!currentToken){ el.innerHTML=`<span class="empty">${tr('no_token')}</span>`; return; }
  const [h,p,s]=currentToken.split('.');
  el.innerHTML=`<span class="h">${h}</span>.<span class="p">${p}</span>.<span class="s">${s||'<i>(жоқ/нет)</i>'}</span>`;
}
function renderPayload(){
  const el=document.getElementById('payload');
  if(!currentPayload){ el.innerHTML=`<span class="empty">${tr('dash')}</span>`; return; }
  const exp=currentPayload.exp?new Date(currentPayload.exp*1000).toLocaleTimeString():'—';
  el.innerHTML=`
    <div class="kv"><span>${tr('p_sub')}</span><b>${currentPayload.name||currentPayload.sub}</b></div>
    <div class="kv"><span>${tr('p_role')}</span><b>${currentPayload.role}</b></div>
    <div class="kv"><span>${tr('p_exp')}</span><b>${exp}</b></div>`;
}
function setLog(rows){
  const el=document.getElementById('log');
  if(!rows.length){ el.innerHTML=`<span class="empty">${tr('dash')}</span>`; return; }
  el.innerHTML=rows.map(r=>`<div class="row"><span class="mk ${r.ok?'ok':'bad'}">${r.ok?'✓':'✗'}</span><span>${r.txt}</span></div>`).join('');
}
function setVerdict(cls,txt){
  const v=document.getElementById('verdict'); v.className='verdict '+(cls==='ok'?'ok':'bad'); v.textContent=txt;
}
function renderSummary(){
  const b=document.getElementById('sumbody');
  const mark=(x)=> x==='pass'
    ? `<span class="v">${lang==='kz'?'өтеді ✗':'проходит ✗'}</span>`
    : `<span class="s">${lang==='kz'?'бұғатталады ✓':'блок ✓'}</span>`;
  b.innerHTML=SUM_ROWS.map(r=>`<tr><td>${tr(r.key+'_t')}</td><td>${mark(r.vuln)}</td><td>${mark(r.secure)}</td></tr>`).join('');
}

// ============================================================
//  Іске қосу / Старт
// ============================================================
renderScenarios(); renderSummary(); renderJwt(); renderPayload(); setLang('ru');
