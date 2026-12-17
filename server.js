// ============================================================
//  "CafeGuard" — оқу серверы / учебный сервер
//  Тақырып 12: API қауіпсіздігі және токен аутентификациясы
//  Тема 12: безопасность API и аутентификация по токенам
//
//  Бір серверде екі режим бар / Один сервер, два режима:
//    /vuln   — осал нұсқа        / уязвимая версия
//    /secure — қорғалған нұсқа   / защищённая версия
//
//  JWT (HS256) qoldan jasalǵan — crypto модулімен, кітапханасыз,
//  чтобы на защите видно было, как устроена подпись токена.
// ============================================================

const http = require('http');
const crypto = require('crypto');

// --- base64url көмекшілері / помощники base64url ---------------------------
const b64url = (buf) =>
  Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64urlJson = (obj) => b64url(JSON.stringify(obj));
const fromB64url = (s) => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString();

// ============================================================
//  Деректер (жадыда) / Данные (в памяти)
// ============================================================
const USERS = {
  aigerim: { password: '1234', role: 'client', name: 'Айгерім' },
  admin:   { password: 'admin', role: 'admin',  name: 'Әкімші / Админ' },
};

let MENU = [
  { id: 1, kz: 'Латте',       ru: 'Латте',       price: 900 },
  { id: 2, kz: 'Капучино',    ru: 'Капучино',    price: 850 },
  { id: 3, kz: 'Чизкейк',     ru: 'Чизкейк',     price: 1500 },
];

// Тапсырыстар: әрқайсысының иесі бар / Заказы: у каждого есть владелец
let ORDERS = [
  { id: 101, owner: 'aigerim', item: 'Латте',    total: 900 },
  { id: 102, owner: 'admin',   item: 'Чизкейк',  total: 1500 },
];
let nextOrderId = 103;

// ============================================================
//  "Печать кафе" — секреттер / секреты
// ============================================================
// Осал нұсқа: қарапайым, оңай табылатын секрет
// Уязвимая версия: простой, легко подбираемый секрет
const WEAK_SECRET = '12345';

// Қорғалған нұсқа: ұзын, кездейсоқ секрет
// Защищённая версия: длинный случайный секрет
const STRONG_SECRET = crypto.randomBytes(32).toString('hex');

// ============================================================
//  JWT жасау / создание JWT  (HS256)
// ============================================================
function signJWT(payload, secret) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const head = b64urlJson(header);
  const body = b64urlJson(payload);
  const sig = b64url(crypto.createHmac('sha256', secret).update(`${head}.${body}`).digest());
  return `${head}.${body}.${sig}`;
}

// ============================================================
//  TRACE — тексерулер тізбегі / цепочка проверок
//  UI осыны пайдаланып анимация жасайды.
//  Интерфейс по этому массиву рисует анимацию.
// ============================================================
function trace(steps, allowed, data, code) {
  return { steps, allowed, data: data ?? null, code: code ?? (allowed ? 200 : 401) };
}

// ------------------------------------------------------------
//  ОСАЛ нұсқа: токенді тексеру / УЯЗВИМАЯ проверка токена
// ------------------------------------------------------------
function checkVuln(token, needRole) {
  const steps = [];

  if (!token) {
    // ❌ Қатесі: токенсіз де жібереді / Ошибка: пускает даже без токена
    steps.push({ at: 'waiter', ok: true, kz: 'Токенсіз сұраныс — бәрібір жібереді',
                 ru: 'Запрос без токена — всё равно пропускает' });
    return trace(steps, true, { note: 'no-token-but-allowed' });
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    steps.push({ at: 'waiter', ok: false, kz: 'Токен бұзылған', ru: 'Токен повреждён' });
    return trace(steps, false);
  }

  const header = JSON.parse(fromB64url(parts[0]));
  const payload = JSON.parse(fromB64url(parts[1]));

  // ❌ Қатесі: alg:"none" қабылдайды / Ошибка: принимает alg:"none"
  if (header.alg === 'none') {
    steps.push({ at: 'waiter', ok: true, kz: 'alg:"none" — қолтаңбаны тексермейді!',
                 ru: 'alg:"none" — подпись вообще не проверяется!' });
    return trace(steps, roleOk(payload, needRole, steps, true), payload);
  }

  // ❌ Қатесі: әлсіз секрет / Ошибка: слабый секрет
  const expSig = b64url(crypto.createHmac('sha256', WEAK_SECRET)
    .update(`${parts[0]}.${parts[1]}`).digest());
  const sigValid = (expSig === parts[2]);
  steps.push({ at: 'waiter', ok: sigValid,
    kz: sigValid ? 'Қолтаңба дұрыс (бірақ секрет "12345" — әлсіз)'
                 : 'Қолтаңба жалған',
    ru: sigValid ? 'Подпись верна (но секрет "12345" — слабый)'
                 : 'Подпись поддельная' });
  if (!sigValid) return trace(steps, false);

  // ❌ Қатесі: мерзімді тексермейді / Ошибка: не проверяет срок
  steps.push({ at: 'waiter', ok: true,
    kz: 'Мерзімі (exp) тексерілмейді — ескі токен де жұмыс істейді',
    ru: 'Срок (exp) не проверяется — старый токен тоже работает' });

  return trace(steps, roleOk(payload, needRole, steps, true), payload);
}

// ------------------------------------------------------------
//  ҚОРҒАЛҒАН нұсқа: токенді тексеру / ЗАЩИЩЁННАЯ проверка
// ------------------------------------------------------------
function checkSecure(token, needRole) {
  const steps = [];

  // ✅ Токен міндетті / Токен обязателен
  if (!token) {
    steps.push({ at: 'waiter', ok: false, kz: 'Токен жоқ — кіргізбейді',
                 ru: 'Нет токена — не пускает' });
    return trace(steps, false);
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    steps.push({ at: 'waiter', ok: false, kz: 'Токен бұзылған', ru: 'Токен повреждён' });
    return trace(steps, false);
  }

  const header = JSON.parse(fromB64url(parts[0]));
  const payload = JSON.parse(fromB64url(parts[1]));

  // ✅ alg тек HS256 / только HS256
  if (header.alg !== 'HS256') {
    steps.push({ at: 'waiter', ok: false, kz: `alg "${header.alg}" — рұқсат жоқ`,
                 ru: `alg "${header.alg}" — запрещён` });
    return trace(steps, false, null, 401);
  }

  // ✅ Күшті секретпен қолтаңбаны тексеру / проверка подписи сильным секретом
  const expSig = b64url(crypto.createHmac('sha256', STRONG_SECRET)
    .update(`${parts[0]}.${parts[1]}`).digest());
  if (expSig !== parts[2]) {
    steps.push({ at: 'waiter', ok: false, kz: 'Қолтаңба жалған — кіргізбейді',
                 ru: 'Подпись поддельная — не пускает' });
    return trace(steps, false);
  }
  steps.push({ at: 'waiter', ok: true, kz: 'Қолтаңба дұрыс (күшті секрет)',
               ru: 'Подпись верна (сильный секрет)' });

  // ✅ Мерзімді тексеру / проверка срока
  const now = Math.floor(Date.now() / 1000);
  if (payload.exp && now > payload.exp) {
    steps.push({ at: 'waiter', ok: false, kz: 'Токен мерзімі бітті — кіргізбейді',
                 ru: 'Срок токена истёк — не пускает' });
    return trace(steps, false, null, 401);
  }
  steps.push({ at: 'waiter', ok: true, kz: 'Мерзімі жарамды', ru: 'Срок действителен' });

  return trace(steps, roleOk(payload, needRole, steps, false), payload);
}

// Рөлді тексеру (екі нұсқаға ортақ логика, бірақ vuln елемейді)
// Проверка роли (vuln её игнорирует)
function roleOk(payload, needRole, steps, isVuln) {
  if (!needRole) return true;
  if (isVuln) {
    steps.push({ at: 'kitchen', ok: true,
      kz: `Рөл тексерілмейді — "${payload.role}" әкімші әрекетін жасай алады!`,
      ru: `Роль не проверяется — "${payload.role}" может выполнить действие админа!` });
    return true;
  }
  const ok = payload.role === needRole;
  steps.push({ at: 'kitchen', ok,
    kz: ok ? `Рөл "${payload.role}" — рұқсат бар` : `Рөл "${payload.role}", "${needRole}" керек — тыйым`,
    ru: ok ? `Роль "${payload.role}" — доступ есть` : `Роль "${payload.role}", нужна "${needRole}" — запрет` });
  return ok;
}

// ============================================================
//  HTTP сервер / HTTP-сервер
// ============================================================
function readBody(req) {
  return new Promise((res) => {
    let d = '';
    req.on('data', (c) => (d += c));
    req.on('end', () => { try { res(d ? JSON.parse(d) : {}); } catch { res({}); } });
  });
}

function createServer() {
  return http.createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const url = new URL(req.url, 'http://localhost');
    const mode = url.pathname.startsWith('/secure') ? 'secure' : 'vuln';
    const path = url.pathname.replace(/^\/(secure|vuln)/, '') || '/';
    const check = mode === 'secure' ? checkSecure : checkVuln;
    const token = (req.headers['authorization'] || '').replace(/^Bearer\s+/i, '') || null;
    const body = await readBody(req);
    const send = (code, obj) => { res.statusCode = code; res.end(JSON.stringify(obj)); };

    // ---- LOGIN: касса браслет береді / касса выдаёт браслет ----
    if (path === '/login' && req.method === 'POST') {
      const u = USERS[body.username];
      if (!u || u.password !== body.password) return send(401, { error: 'bad-credentials' });
      const now = Math.floor(Date.now() / 1000);
      const payload = { sub: body.username, role: u.role, name: u.name, iat: now, exp: now + 900 };
      const secret = mode === 'secure' ? STRONG_SECRET : WEAK_SECRET;
      return send(200, { token: signJWT(payload, secret), payload });
    }

    // ---- MENU: ашық / открыто для всех ----
    if (path === '/menu' && req.method === 'GET') {
      return send(200, { menu: MENU });
    }

    // ---- ORDER list: тек өз тапсырысы / только свои заказы ----
    if (path === '/orders' && req.method === 'GET') {
      const t = check(token, null);
      if (!t.allowed) return send(t.code, { trace: t.steps, error: 'denied' });
      // Secure: тек иесінікі / только владельца; Vuln: бәрін көрсетеді / показывает все
      const list = (mode === 'secure' && t.data?.sub)
        ? ORDERS.filter((o) => o.owner === t.data.sub)
        : ORDERS;
      return send(200, { trace: t.steps, orders: list });
    }

    // ---- ORDER by id: IDOR сынағы / тест IDOR ----
    if (path.startsWith('/order/') && req.method === 'GET') {
      const id = Number(path.split('/')[2]);
      const t = check(token, null);
      if (!t.allowed) return send(t.code, { trace: t.steps, error: 'denied' });
      const order = ORDERS.find((o) => o.id === id);
      if (!order) return send(404, { trace: t.steps, error: 'not-found' });
      // Secure: басқаның тапсырысын көрсетпейді / чужой заказ не показывает
      if (mode === 'secure' && t.data?.sub && order.owner !== t.data.sub) {
        t.steps.push({ at: 'kitchen', ok: false,
          kz: 'Бұл тапсырыс басқа клиенттікі — тыйым (IDOR қорғауы)',
          ru: 'Этот заказ чужой — запрет (защита от IDOR)' });
        return send(403, { trace: t.steps, error: 'not-your-order' });
      }
      if (mode === 'vuln' && order.owner !== (t.data?.sub)) {
        t.steps.push({ at: 'kitchen', ok: true,
          kz: 'Басқаның тапсырысы ашылды! (IDOR осалдығы)',
          ru: 'Открыт чужой заказ! (уязвимость IDOR)' });
      }
      return send(200, { trace: t.steps, order });
    }

    // ---- CREATE order: кез келген кіруші / любой вошедший ----
    if (path === '/order' && req.method === 'POST') {
      const t = check(token, null);
      if (!t.allowed) return send(t.code, { trace: t.steps, error: 'denied' });
      const order = { id: nextOrderId++, owner: t.data?.sub || 'guest',
                      item: body.item || 'Латте', total: body.total || 900 };
      ORDERS.push(order);
      return send(200, { trace: t.steps, order });
    }

    // ---- ADMIN: баға өзгерту — тек admin / смена цены — только admin ----
    if (path === '/admin/price' && req.method === 'POST') {
      const t = check(token, 'admin');  // admin рөлі керек / нужна роль admin
      if (!t.allowed) return send(t.code === 200 ? 403 : t.code, { trace: t.steps, error: 'denied' });
      const it = MENU.find((m) => m.id === Number(body.id));
      if (it) it.price = Number(body.price);
      return send(200, { trace: t.steps, menu: MENU, changed: it || null });
    }

    return send(404, { error: 'unknown-route', path });
  });
}

module.exports = { createServer, WEAK_SECRET, signJWT };

// Дербес іске қосу (тест үшін) / Автономный запуск (для теста)
if (require.main === module) {
  const port = process.env.PORT || 4777;
  createServer().listen(port, () => console.log('CafeGuard server on ' + port));
}
