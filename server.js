const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, 'scripts.json');
const LOG_FILE = path.join(__dirname, 'access-logs.json');

// คีย์ผู้สร้างระบบ (กำหนดผ่าน environment variable CREATOR_KEY ได้)
const CREATOR_KEY = process.env.CREATOR_KEY || 'creator-secret-1234';

app.use(express.json({ limit: '2mb' }));

if (!fs.existsSync(DB_FILE)) {
  fs.writeFileSync(DB_FILE, JSON.stringify({}));
}

if (!fs.existsSync(LOG_FILE)) {
  fs.writeFileSync(LOG_FILE, JSON.stringify([]));
}

const readDB = () => JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
const writeDB = (data) => fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));

const readLogs = () => JSON.parse(fs.readFileSync(LOG_FILE, 'utf8'));
const writeLogs = (data) => fs.writeFileSync(LOG_FILE, JSON.stringify(data, null, 2));

function formatThaiDateTime(date = new Date()) {
  const parts = new Intl.DateTimeFormat('th-TH', {
    timeZone: 'Asia/Bangkok',
    year: 'numeric',
    month: 'long',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false
  }).formatToParts(date);

  const map = {};
  for (const p of parts) {
    map[p.type] = p.value;
  }

  return {
    iso: date.toISOString(),
    day: map.day || '',
    month: map.month || '',
    year: map.year || '',
    time: `${map.hour || '00'}:${map.minute || '00'}:${map.second || '00'}`,
    fullText: `วันที่ ${map.day || ''} ${map.month || ''} ${map.year || ''} เวลา ${map.hour || '00'}:${map.minute || '00'}:${map.second || '00'} น.`
  };
}

function recordAccess(req, meta = {}) {
  const logs = readLogs();
  const dt = formatThaiDateTime(new Date());
  const ip =
    (req.headers['x-forwarded-for'] || '').split(',')[0].trim() ||
    req.socket.remoteAddress ||
    'unknown';

  logs.unshift({
    id: crypto.randomBytes(4).toString('hex'),
    scriptId: meta.scriptId || '-',
    scriptName: meta.scriptName || '-',
    action: meta.action || req.method + ' ' + req.originalUrl,
    status: meta.status || 'ok',
    ip,
    userAgent: req.headers['user-agent'] || 'unknown',
    day: dt.day,
    month: dt.month,
    year: dt.year,
    time: dt.time,
    fullDateTime: dt.fullText,
    iso: dt.iso
  });

  if (logs.length > 500) {
    logs.length = 500;
  }

  writeLogs(logs);
}

function getProvidedKey(req) {
  return (
    req.headers['x-access-key'] ||
    req.query.key ||
    (req.body && req.body.key) ||
    ''
  ).toString().trim();
}

function isCreator(key) {
  return Boolean(key) && key === CREATOR_KEY;
}

function isScriptOwner(script, key) {
  return Boolean(key) && Boolean(script) && script.ownerKey === key;
}

function canViewScript(script, key) {
  return isCreator(key) || isScriptOwner(script, key);
}

function forbiddenHtml(message = 'ไม่สามารถเข้าถึงข้อมูลส่วนนี้ได้') {
  return `<!DOCTYPE html>
<html lang="th">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>403 Forbidden - Restricted Access</title>
  <style>
    body { background: #0f172a; color: #f8fafc; font-family: sans-serif; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
    .card { background: #1e293b; border: 1px solid #ef4444; padding: 2rem; border-radius: 12px; text-align: center; max-width: 440px; box-shadow: 0 10px 25px rgba(0,0,0,0.4); }
    h1 { color: #ef4444; margin: 0 0 0.5rem; font-size: 2rem; }
    p { color: #cbd5e1; line-height: 1.5; }
  </style>
</head>
<body>
  <div class="card">
    <h1>403 FORBIDDEN</h1>
    <p>${message}</p>
    <p style="font-size: 0.9rem; color: #94a3b8;">โค้ดนี้ถูกป้องกันไว้สำหรับใช้งานผ่าน Roblox และเจ้าของสิทธิ์เท่านั้น</p>
  </div>
</body>
</html>`;
}

// หน้าเว็บหลัก: ฝากโค้ด + ยืนยันคีย์เจ้าของโค้ด เพื่อดูโค้ดดิบ ลิงก์ และประวัติการใช้งานของตนเอง
app.get('/', (req, res) => {
  recordAccess(req, { action: 'เปิดหน้าเว็บหลัก', status: '200' });

  res.send(`<!DOCTYPE html>
<html lang="th">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Roblox Code Vault</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen p-4 md:p-6">
  <div class="max-w-5xl mx-auto space-y-6">
    <!-- กล่องยืนยันคีย์เจ้าของโค้ด -->
    <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl">
      <h2 class="text-lg font-bold text-amber-300 mb-1">ยืนยันตัวตนเจ้าของโค้ด</h2>
      <p class="text-xs text-slate-400 mb-4">กรอกคีย์เจ้าของโค้ดของคุณเพื่อดูโค้ดดิบ ลิงก์ และประวัติผู้มาใช้งานของสคริปต์คุณ</p>
      <div class="flex flex-col sm:flex-row gap-2">
        <input id="accessKey" type="password" placeholder="กรอกคีย์เจ้าของโค้ด"
          class="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm font-mono focus:outline-none focus:border-amber-400">
        <button onclick="saveKeyAndRefresh()" class="bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold px-4 py-2 rounded-lg text-sm transition">
          ยืนยันคีย์และโหลดข้อมูล
        </button>
        <button onclick="clearKey()" class="bg-slate-800 hover:bg-slate-700 text-slate-200 px-4 py-2 rounded-lg text-sm transition">
          ล้างคีย์
        </button>
      </div>
      <div id="keyStatus" class="text-xs text-slate-400 mt-2">ยังไม่ได้ระบุคีย์</div>
    </div>

    <!-- ฟอร์มฝากโค้ด -->
    <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl">
      <h1 class="text-2xl font-bold text-indigo-400 mb-1">Roblox Code Vault</h1>
      <p class="text-slate-400 text-sm mb-6">ฝากโค้ดและรับลิงก์ — สิทธิ์ดูโค้ดดิบและประวัติใช้งานจำกัดเฉพาะเจ้าของโค้ดเท่านั้น</p>

      <div class="space-y-4">
        <div>
          <label class="block text-sm text-slate-300 mb-1">ชื่อสคริปต์</label>
          <input id="name" type="text" placeholder="เช่น My Auto Script"
            class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-indigo-500">
        </div>

        <div>
          <label class="block text-sm text-slate-300 mb-1">โค้ด Lua</label>
          <textarea id="code" rows="6" placeholder="print('Hello from Vault!')"
            class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 font-mono text-sm focus:outline-none focus:border-indigo-500"></textarea>
        </div>

        <button id="submitBtn"
          class="w-full bg-indigo-600 hover:bg-indigo-500 text-white font-semibold py-2.5 rounded-lg transition">
          ฝากโค้ดและสร้างลิงก์
        </button>
      </div>

      <div id="result" class="hidden mt-6 p-4 bg-slate-950 border border-emerald-500/40 rounded-xl space-y-3">
        <div class="text-emerald-400 font-semibold text-sm">ฝากโค้ดสำเร็จ! กรุณาเก็บ "คีย์เจ้าของโค้ด" ไว้ใช้ดูโค้ดดิบและลิงก์ของคุณ</div>

        <div>
          <label class="text-xs text-amber-300">คีย์เจ้าของโค้ด (Owner Key - เก็บไว้เป็นความลับ)</label>
          <div class="flex gap-2 mt-1">
            <input id="ownerKeyResult" readonly class="w-full bg-slate-900 border border-amber-500/40 rounded px-2 py-1.5 text-xs font-mono text-amber-200">
            <button onclick="copyText('ownerKeyResult')" class="bg-slate-800 hover:bg-slate-700 px-3 rounded text-xs">คัดลอก</button>
          </div>
        </div>

        <div>
          <label class="text-xs text-slate-400">ลิงก์ดูโค้ดดิบสำหรับเจ้าของโค้ด</label>
          <div class="flex gap-2 mt-1">
            <input id="viewUrl" readonly class="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1.5 text-xs font-mono text-sky-300">
            <button onclick="copyText('viewUrl')" class="bg-slate-800 hover:bg-slate-700 px-3 rounded text-xs">คัดลอก</button>
          </div>
        </div>

        <div>
          <label class="text-xs text-slate-400">ลิงก์โดยตรง (/raw/:id - เปิดในเบราว์เซอร์จะขึ้น 403)</label>
          <div class="flex gap-2 mt-1">
            <input id="rawUrl" readonly class="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1.5 text-xs font-mono">
            <button onclick="copyText('rawUrl')" class="bg-slate-800 hover:bg-slate-700 px-3 rounded text-xs">คัดลอก</button>
          </div>
        </div>

        <div>
          <label class="text-xs text-slate-400">โค้ดสำหรับรันใน Roblox (Loadstring)</label>
          <div class="flex gap-2 mt-1">
            <input id="loadstring" readonly class="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1.5 text-xs font-mono text-amber-300">
            <button onclick="copyText('loadstring')" class="bg-slate-800 hover:bg-slate-700 px-3 rounded text-xs">คัดลอก</button>
          </div>
        </div>
      </div>
    </div>

    <!-- รายการลิงก์โค้ดของเจ้าของโค้ด -->
    <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl">
      <div class="flex items-center justify-between mb-4">
        <h2 class="text-lg font-bold text-slate-100">รายการลิงก์โค้ดของคุณ</h2>
        <button onclick="refreshAll()" class="bg-slate-800 hover:bg-slate-700 px-3 py-1.5 rounded-lg text-xs">รีเฟรชข้อมูล</button>
      </div>
      <div id="scriptsList" class="space-y-3 text-sm text-slate-300">กรุณากรอกคีย์เจ้าของโค้ดเพื่อดูรายการของคุณ</div>
    </div>

    <!-- ประวัติผู้มาใช้บริการ -->
    <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl">
      <div class="flex items-center justify-between mb-4">
        <h2 class="text-lg font-bold text-slate-100">ประวัติผู้มาใช้บริการ (วัน / เดือน / ปี / เวลา)</h2>
        <span id="logCount" class="text-xs text-slate-400"></span>
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-left border-collapse text-xs">
          <thead>
            <tr class="border-b border-slate-800 text-slate-400">
              <th class="py-2 pr-3">วัน / เดือน / ปี</th>
              <th class="py-2 pr-3">เวลา</th>
              <th class="py-2 pr-3">รายการที่ทำ</th>
              <th class="py-2 pr-3">สคริปต์</th>
              <th class="py-2 pr-3">IP / อุปกรณ์</th>
            </tr>
          </thead>
          <tbody id="logsBody" class="divide-y divide-slate-800/70 text-slate-300">
            <tr><td colspan="5" class="py-3 text-slate-400">จำกัดสิทธิ์เฉพาะเจ้าของโค้ด</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <script>
    const STORAGE_KEY = 'vault_access_key';
    const keyInput = document.getElementById('accessKey');
    keyInput.value = sessionStorage.getItem(STORAGE_KEY) || '';

    function getKey() {
      return (keyInput.value || sessionStorage.getItem(STORAGE_KEY) || '').trim();
    }

    function saveKeyAndRefresh() {
      const k = keyInput.value.trim();
      if (k) {
        sessionStorage.setItem(STORAGE_KEY, k);
      } else {
        sessionStorage.removeItem(STORAGE_KEY);
      }
      refreshAll();
    }

    function clearKey() {
      keyInput.value = '';
      sessionStorage.removeItem(STORAGE_KEY);
      refreshAll();
    }

    const submitBtn = document.getElementById('submitBtn');

    submitBtn.addEventListener('click', async () => {
      const name = document.getElementById('name').value.trim();
      const code = document.getElementById('code').value;
      if (!code.trim()) return alert('กรุณาวางโค้ดก่อนครับ');

      submitBtn.disabled = true;
      submitBtn.textContent = 'กำลังบันทึก...';

      try {
        const res = await fetch('/api/upload', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name, code })
        });
        const data = await res.json();

        keyInput.value = data.ownerKey;
        sessionStorage.setItem(STORAGE_KEY, data.ownerKey);

        document.getElementById('code').value = '';
        document.getElementById('ownerKeyResult').value = data.ownerKey;
        document.getElementById('viewUrl').value = data.viewUrl;
        document.getElementById('rawUrl').value = data.url;
        document.getElementById('loadstring').value = data.loadstring;
        document.getElementById('result').classList.remove('hidden');

        await refreshAll();
      } catch (err) {
        alert('เกิดข้อผิดพลาดในการฝากโค้ด');
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = 'ฝากโค้ดและสร้างลิงก์';
      }
    });

    function copyText(id) {
      const el = document.getElementById(id);
      el.select();
      navigator.clipboard.writeText(el.value);
    }

    function copyValue(text) {
      navigator.clipboard.writeText(text);
    }

    function escapeHtml(str = '') {
      return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    async function loadScripts() {
      const k = getKey();
      const res = await fetch('/api/scripts', {
        headers: k ? { 'x-access-key': k } : {}
      });
      const data = await res.json();
      const container = document.getElementById('scriptsList');
      const statusEl = document.getElementById('keyStatus');

      if (!k) {
        statusEl.textContent = 'ยังไม่ได้ระบุคีย์';
      } else if (data.items && data.items.length > 0) {
        statusEl.textContent = 'ยืนยันตัวตนเจ้าของโค้ดสำเร็จ';
      } else {
        statusEl.textContent = 'ไม่พบสคริปต์ที่ตรงกับคีย์นี้';
      }

      const items = data.items || [];
      if (!items.length) {
        container.innerHTML = '<div class="text-slate-400">ไม่มีรายการลิงก์ของคุณ</div>';
        return;
      }

      container.innerHTML = items.map(item => \`
        <div class="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-2">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div>
              <span class="font-semibold text-indigo-300">\${escapeHtml(item.name)}</span>
              <span class="text-xs text-slate-500 ml-2">ID: \${escapeHtml(item.id)}</span>
            </div>
            <div class="text-xs text-slate-400">\${escapeHtml(item.createdDateText || '')}</div>
          </div>
          <div class="text-xs font-mono text-slate-400 break-all">ลิงก์ดูโค้ดดิบ: \${escapeHtml(item.viewUrl)}</div>
          <div class="text-xs font-mono text-amber-300 break-all">Loadstring: \${escapeHtml(item.loadstring)}</div>
          <div class="flex flex-wrap gap-2 pt-1">
            <a href="\${escapeHtml(item.viewUrl)}" target="_blank" class="bg-sky-600 hover:bg-sky-500 text-white px-3 py-1 rounded text-xs">ดูโค้ดดิบ</a>
            <button onclick="copyValue('\${escapeHtml(item.viewUrl)}')" class="bg-slate-800 hover:bg-slate-700 px-3 py-1 rounded text-xs">คัดลอกลิงก์ดูโค้ดดิบ</button>
            <button onclick="copyValue('\${escapeHtml(item.loadstring)}')" class="bg-slate-800 hover:bg-slate-700 px-3 py-1 rounded text-xs">คัดลอก Loadstring</button>
          </div>
        </div>
      \`).join('');
    }

    async function loadLogs() {
      const k = getKey();
      const tbody = document.getElementById('logsBody');
      const countEl = document.getElementById('logCount');

      if (!k) {
        countEl.textContent = '0 รายการ';
        tbody.innerHTML = '<tr><td colspan="5" class="py-3 text-slate-400">กรอกคีย์เจ้าของโค้ดเพื่อดูประวัติการใช้งาน</td></tr>';
        return;
      }

      const res = await fetch('/api/logs', {
        headers: { 'x-access-key': k }
      });

      if (res.status === 403) {
        countEl.textContent = '0 รายการ';
        tbody.innerHTML = '<tr><td colspan="5" class="py-3 text-rose-400">ไม่มีสิทธิ์ดูประวัติการใช้งาน</td></tr>';
        return;
      }

      const data = await res.json();
      const logs = data.logs || [];
      countEl.textContent = \`ทั้งหมด \${logs.length} รายการ\`;

      if (!logs.length) {
        tbody.innerHTML = '<tr><td colspan="5" class="py-3 text-slate-400">ยังไม่มีประวัติผู้มาใช้บริการ</td></tr>';
        return;
      }

      tbody.innerHTML = logs.map(log => \`
        <tr>
          <td class="py-2 pr-3 whitespace-nowrap">\${escapeHtml(log.day)} \${escapeHtml(log.month)} \${escapeHtml(log.year)}</td>
          <td class="py-2 pr-3 whitespace-nowrap text-emerald-300">\${escapeHtml(log.time)}</td>
          <td class="py-2 pr-3">\${escapeHtml(log.action)}</td>
          <td class="py-2 pr-3">\${escapeHtml(log.scriptName)} (\${escapeHtml(log.scriptId)})</td>
          <td class="py-2 pr-3 max-w-xs truncate" title="\${escapeHtml(log.ip)} - \${escapeHtml(log.userAgent)}">\${escapeHtml(log.ip)} | \${escapeHtml(log.userAgent)}</td>
        </tr>
      \`).join('');
    }

    async function refreshAll() {
      await Promise.all([loadScripts(), loadLogs()]);
    }

    refreshAll();
  </script>
</body>
</html>`);
});

// ดึงรายการลิงก์ตามสิทธิ์เจ้าของโค้ด
app.get('/api/scripts', (req, res) => {
  const key = getProvidedKey(req);
  const creator = isCreator(key);
  const db = readDB();
  const baseUrl = `${req.protocol}://${req.get('host')}`;

  if (!key) {
    return res.json({ items: [] });
  }

  const list = Object.entries(db)
    .filter(([, item]) => creator || item.ownerKey === key)
    .map(([id, item]) => {
      const effectiveKey = item.ownerKey || key;
      return {
        id,
        name: item.name || 'Untitled Script',
        createdAt: item.createdAt || '',
        createdDateText: item.createdDateText || '',
        viewUrl: `${baseUrl}/view/${id}?key=${encodeURIComponent(effectiveKey)}`,
        rawUrl: `${baseUrl}/raw/${id}`,
        loadstring: `loadstring(game:HttpGet("${baseUrl}/raw/${id}"))()`
      };
    })
    .sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));

  res.json({
    items: list
  });
});

// ดึงประวัติผู้มาใช้บริการตามสิทธิ์เจ้าของโค้ด
app.get('/api/logs', (req, res) => {
  const key = getProvidedKey(req);
  if (!key) {
    return res.status(403).json({ error: 'ไม่มีสิทธิ์เข้าถึงประวัติการใช้งาน' });
  }

  const creator = isCreator(key);
  const db = readDB();
  const ownedScriptIds = new Set(
    Object.entries(db)
      .filter(([, item]) => item.ownerKey === key)
      .map(([id]) => id)
  );

  if (!creator && ownedScriptIds.size === 0) {
    return res.status(403).json({ error: 'ไม่มีสิทธิ์เข้าถึงประวัติการใช้งาน' });
  }

  const logs = readLogs().filter(log => {
    if (creator) return true;
    return log.scriptId && ownedScriptIds.has(log.scriptId);
  });

  res.json({
    logs
  });
});

// API สำหรับฝากโค้ดใหม่ (สร้าง ownerKey เฉพาะของเจ้าของโค้ด)
app.post('/api/upload', (req, res) => {
  const { name, code } = req.body;
  if (!code || typeof code !== 'string') {
    return res.status(400).json({ error: 'กรุณาระบุโค้ด' });
  }

  const id = crypto.randomBytes(6).toString('hex');
  const ownerKey = crypto.randomBytes(12).toString('hex');
  const db = readDB();
  const dt = formatThaiDateTime(new Date());
  const scriptName = name || 'Untitled Script';

  db[id] = {
    name: scriptName,
    code,
    ownerKey,
    createdAt: dt.iso,
    createdDateText: dt.fullText
  };

  writeDB(db);
  recordAccess(req, {
    scriptId: id,
    scriptName,
    action: 'ฝากโค้ดใหม่',
    status: '200'
  });

  const baseUrl = `${req.protocol}://${req.get('host')}`;
  res.json({
    id,
    ownerKey,
    viewUrl: `${baseUrl}/view/${id}?key=${encodeURIComponent(ownerKey)}`,
    url: `${baseUrl}/raw/${id}`,
    loadstring: `loadstring(game:HttpGet("${baseUrl}/raw/${id}"))()`
  });
});

// หน้าสำหรับดูโค้ดดิบ (เฉพาะเจ้าของโค้ดนั้น)
app.get('/view/:id', (req, res) => {
  const db = readDB();
  const script = db[req.params.id];
  const key = getProvidedKey(req);

  if (!script) {
    recordAccess(req, {
      scriptId: req.params.id,
      scriptName: '-',
      action: 'เปิดหน้าดูโค้ดดิบ (ไม่พบ)',
      status: '404'
    });
    return res.status(404).send('<h1>404 Not Found</h1><p>ไม่พบสคริปต์นี้</p>');
  }

  if (!canViewScript(script, key)) {
    recordAccess(req, {
      scriptId: req.params.id,
      scriptName: script.name || 'Untitled Script',
      action: 'พยายามดูโค้ดดิบโดยไม่ได้รับอนุญาต (403)',
      status: '403'
    });
    return res.status(403).send(
      forbiddenHtml('ดูโค้ดดิบได้เฉพาะเจ้าของโค้ดเท่านั้น กรุณาแนบคีย์ที่ถูกต้อง (?key=...)')
    );
  }

  recordAccess(req, {
    scriptId: req.params.id,
    scriptName: script.name || 'Untitled Script',
    action: 'เปิดดูโค้ดดิบ',
    status: '200'
  });

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(script.code);
});

// ลิงก์สำหรับดึงโค้ดจริง / บล็อกการเปิดดูบนเบราว์เซอร์
app.get('/raw/:id', (req, res) => {
  const db = readDB();
  const script = db[req.params.id];

  if (!script) {
    recordAccess(req, {
      scriptId: req.params.id,
      scriptName: '-',
      action: 'เรียก /raw (ไม่พบ)',
      status: '404'
    });
    return res.status(404).send('<h1>404 Not Found</h1><p>ไม่พบสคริปต์นี้</p>');
  }

  const userAgent = (req.headers['user-agent'] || '').toLowerCase();
  const accept = (req.headers['accept'] || '').toLowerCase();

  const isBrowser =
    accept.includes('text/html') ||
    userAgent.includes('mozilla') ||
    userAgent.includes('chrome') ||
    userAgent.includes('safari') ||
    userAgent.includes('edge');

  if (isBrowser) {
    recordAccess(req, {
      scriptId: req.params.id,
      scriptName: script.name || 'Untitled Script',
      action: 'เปิด /raw บนเบราว์เซอร์ (ถูกบล็อก 403)',
      status: '403'
    });

    return res.status(403).send(forbiddenHtml());
  }

  recordAccess(req, {
    scriptId: req.params.id,
    scriptName: script.name || 'Untitled Script',
    action: 'ดึงโค้ดดิบผ่าน /raw',
    status: '200'
  });

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(script.code);
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
