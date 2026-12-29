const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

const DB_FILE = path.join(__dirname, 'scripts.json');
const LOG_FILE = path.join(__dirname, 'access-logs.json');

app.use(express.json({ limit: '5mb' }));
app.use(express.urlencoded({ extended: true }));

function readDB() {
  if (process.env.SCRIPTS_DATA) {
    try {
      return JSON.parse(process.env.SCRIPTS_DATA);
    } catch (_) {}
  }
  try {
    if (fs.existsSync(DB_FILE)) {
      return JSON.parse(fs.readFileSync(DB_FILE, 'utf8') || '{}');
    }
  } catch (_) {}
  return {};
}

function writeDB(data) {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf8');
  } catch (_) {}
}

function readLogs() {
  try {
    if (fs.existsSync(LOG_FILE)) {
      return JSON.parse(fs.readFileSync(LOG_FILE, 'utf8') || '[]');
    }
  } catch (_) {}
  return [];
}

function recordAccess(req, info) {
  try {
    const logs = readLogs();
    logs.unshift({
      time: new Date().toLocaleString('th-TH', { timeZone: 'Asia/Bangkok' }),
      ip: (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim(),
      userAgent: req.headers['user-agent'] || '-',
      scriptId: info.scriptId || '-',
      scriptName: info.scriptName || '-',
      action: info.action || '-',
      status: info.status || '-'
    });
    fs.writeFileSync(LOG_FILE, JSON.stringify(logs.slice(0, 300), null, 2), 'utf8');
  } catch (_) {}
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  return header.split(';').reduce((acc, part) => {
    const idx = part.indexOf('=');
    if (idx > -1) {
      const k = part.slice(0, idx).trim();
      const v = decodeURIComponent(part.slice(idx + 1).trim());
      acc[k] = v;
    }
    return acc;
  }, {});
}

function getOrCreateCreatorId(req, res) {
  const cookies = parseCookies(req);
  const headerId = (req.headers['x-vault-uid'] || '').toString().trim();
  const creatorId = (cookies.vault_uid || headerId || crypto.randomBytes(12).toString('hex')).replace(/[^a-zA-Z0-9_-]/g, '');
  const safeId = creatorId || crypto.randomBytes(12).toString('hex');

  res.cookie('vault_uid', safeId, {
    maxAge: 1000 * 60 * 60 * 24 * 365 * 5,
    httpOnly: false,
    sameSite: 'lax',
    path: '/'
  });

  return safeId;
}

function forbiddenHtml(message) {
  return `<!DOCTYPE html>
<html lang="th">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>403 Forbidden</title>
  <style>
    body { background:#0f172a; color:#f8fafc; font-family:sans-serif; display:flex; align-items:center; justify-content:center; height:100vh; margin:0; }
    .box { background:#1e293b; padding:32px; border-radius:14px; text-align:center; border:1px solid #334155; max-width:420px; }
    h1 { color:#f87171; margin:0 0 12px; }
    p { color:#cbd5e1; margin:0; }
  </style>
</head>
<body>
  <div class="box">
    <h1>403 Forbidden</h1>
    <p>${message}</p>
  </div>
</body>
</html>`;
}

// ลิงก์เดียว (2-in-1): บล็อกเบราว์เซอร์ (403) แต่รันใน Roblox ได้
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
    return res.status(404).send(forbiddenHtml('ไม่สามารถดูโค้ดนี้ได้'));
  }

  const accept = (req.headers['accept'] || '').toLowerCase();
  const ua = (req.headers['user-agent'] || '').toLowerCase();
  const isBrowser =
    accept.includes('text/html') ||
    ua.includes('mozilla/') ||
    ua.includes('chrome/') ||
    ua.includes('safari/');

  if (isBrowser) {
    recordAccess(req, {
      scriptId: req.params.id,
      scriptName: script.name || 'Untitled Script',
      action: 'เปิดลิงก์ในเบราว์เซอร์ (ถูกบล็อก 403)',
      status: '403'
    });
    return res.status(403).send(forbiddenHtml('ไม่สามารถดูโค้ดนี้ได้'));
  }

  recordAccess(req, {
    scriptId: req.params.id,
    scriptName: script.name || 'Untitled Script',
    action: 'ดึงโค้ดไปรันใน Roblox',
    status: '200'
  });

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  return res.status(200).send(script.code || '');
});

// สร้างสคริปต์ใหม่ ผูกกับผู้สร้างอัตโนมัติ (ไม่มีการลบ)
app.post('/api/scripts', (req, res) => {
  const creatorId = getOrCreateCreatorId(req, res);
  const { name, code } = req.body || {};

  if (!code || !code.trim()) {
    return res.status(400).json({ error: 'กรุณาวางโค้ด Lua' });
  }

  const db = readDB();
  const id = crypto.randomBytes(4).toString('hex');

  db[id] = {
    name: (name && name.trim()) || 'Untitled Script',
    code: code,
    ownerId: creatorId,
    createdAt: new Date().toLocaleString('th-TH', { timeZone: 'Asia/Bangkok' })
  };

  writeDB(db);

  const baseUrl = `${req.protocol}://${req.get('host')}`;
  const rawUrl = `${baseUrl}/raw/${id}`;

  return res.json({
    id,
    creatorId,
    name: db[id].name,
    rawUrl,
    loadstring: `loadstring(game:HttpGet("${rawUrl}"))()`
  });
});

// ดึงเฉพาะสคริปต์และประวัติของผู้สร้างคนนี้เท่านั้น
app.get('/api/my-scripts', (req, res) => {
  const creatorId = getOrCreateCreatorId(req, res);
  const db = readDB();
  const logs = readLogs();
  const baseUrl = `${req.protocol}://${req.get('host')}`;

  const scripts = Object.entries(db)
    .filter(([, item]) => item && item.ownerId === creatorId)
    .map(([id, item]) => {
      const rawUrl = `${baseUrl}/raw/${id}`;
      return {
        id,
        name: item.name || 'Untitled Script',
        createdAt: item.createdAt || '-',
        rawUrl,
        loadstring: `loadstring(game:HttpGet("${rawUrl}"))()`
      };
    });

  const myIds = new Set(scripts.map(s => s.id));
  const myLogs = logs.filter(l => myIds.has(l.scriptId)).slice(0, 50);

  return res.json({ creatorId, scripts, logs: myLogs });
});

// หน้าเว็บหลัก (ไม่ต้องกรอกคีย์อะไรเลย)
app.get('/', (req, res) => {
  const creatorId = getOrCreateCreatorId(req, res);
  res.send(`<!DOCTYPE html>
<html lang="th">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Roblox Code Vault</title>
  <style>
    * { box-sizing: border-box; }
    body { background:#0b1120; color:#e2e8f0; font-family:sans-serif; margin:0; padding:16px; }
    .container { max-width:720px; margin:0 auto; }
    .card { background:#111827; border:1px solid #1f2937; border-radius:14px; padding:20px; margin-bottom:16px; }
    h1, h2 { margin-top:0; }
    label { display:block; margin:10px 0 6px; font-size:14px; color:#94a3b8; }
    input, textarea { width:100%; background:#0f172a; color:#f8fafc; border:1px solid #334155; border-radius:8px; padding:10px; font-size:14px; }
    textarea { min-height:140px; font-family:monospace; }
    button { background:#2563eb; color:#fff; border:none; border-radius:8px; padding:10px 16px; font-size:14px; cursor:pointer; margin-top:12px; }
    button:hover { background:#1d4ed8; }
    .item { background:#0f172a; border:1px solid #1e293b; border-radius:10px; padding:12px; margin-top:10px; }
    .codebox { background:#020617; padding:8px; border-radius:6px; font-family:monospace; font-size:12px; word-break:break-all; margin:6px 0; border:1px solid #1e293b; }
    .ok { color:#4ade80; }
    .note { color:#94a3b8; font-size:13px; }
    table { width:100%; border-collapse:collapse; font-size:12px; margin-top:10px; }
    th, td { border:1px solid #1e293b; padding:6px; text-align:left; }
    th { background:#0f172a; }
  </style>
</head>
<body>
  <div class="container">
    <h1>Roblox Code Vault</h1>

    <div class="card">
      <h2>ฝากโค้ดและสร้างลิงก์ 2-in-1</h2>
      <label>ชื่อสคริปต์</label>
      <input id="scriptName" placeholder="เช่น My Auto Script" />
      <label>โค้ด Lua</label>
      <textarea id="scriptCode" placeholder="print('Hello Roblox')"></textarea>
      <button onclick="uploadScript()">ฝากโค้ดและสร้างลิงก์</button>
      <div id="createResult"></div>
    </div>

    <div class="card">
      <h2>สคริปต์ในบัญชีของคุณ (ลบไม่ได้ &amp; ดูได้เฉพาะคุณ)</h2>
      <p class="note">ออกแล้วเข้าใหม่สคริปต์จะยังอยู่ครบ และดูลิงก์โค้ดได้เฉพาะผู้สร้างเท่านั้น</p>
      <div id="myScriptsArea">กำลังโหลด...</div>
    </div>
  </div>

  <script>
    const SERVER_UID = ${JSON.stringify(creatorId)};
    const savedUid = localStorage.getItem('vault_creator_uid') || SERVER_UID;
    localStorage.setItem('vault_creator_uid', savedUid);
    document.cookie = 'vault_uid=' + encodeURIComponent(savedUid) + '; max-age=' + (60 * 60 * 24 * 365 * 5) + '; path=/; SameSite=Lax';

    window.addEventListener('DOMContentLoaded', () => {
      loadMyScripts();
    });

    async function uploadScript() {
      const name = document.getElementById('scriptName').value.trim();
      const code = document.getElementById('scriptCode').value;
      const box = document.getElementById('createResult');

      const res = await fetch('/api/scripts', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-vault-uid': savedUid
        },
        body: JSON.stringify({ name, code })
      });
      const data = await res.json();
      if (!res.ok) {
        box.innerHTML = '<p style="color:#f87171">' + (data.error || 'เกิดข้อผิดพลาด') + '</p>';
        return;
      }

      box.innerHTML = \`
        <div class="item">
          <div class="ok">บันทึกสคริปต์เรียบร้อยแล้ว (ผูกกับบัญชีของคุณถาวร)</div>
          <div><b>ลิงก์ /raw (เปิดเว็บขึ้น 403 / รันใน Roblox ได้):</b></div>
          <div class="codebox">\${data.rawUrl}</div>
          <div><b>โค้ด Loadstring สำหรับ Roblox:</b></div>
          <div class="codebox">\${data.loadstring}</div>
        </div>
      \`;
      document.getElementById('scriptName').value = '';
      document.getElementById('scriptCode').value = '';
      loadMyScripts();
    }

    async function loadMyScripts() {
      const area = document.getElementById('myScriptsArea');
      const res = await fetch('/api/my-scripts', {
        headers: { 'x-vault-uid': savedUid }
      });
      const data = await res.json();
      if (!res.ok) {
        area.innerHTML = '<p style="color:#f87171">' + (data.error || 'เกิดข้อผิดพลาด') + '</p>';
        return;
      }

      let html = '<h3>รายการสคริปต์ของคุณ (' + data.scripts.length + ')</h3>';
      if (data.scripts.length === 0) {
        html += '<p class="note">ยังไม่มีสคริปต์ในบัญชีนี้</p>';
      } else {
        data.scripts.forEach(s => {
          html += \`
            <div class="item">
              <div><b>\${s.name}</b> <span class="note">(\${s.createdAt})</span></div>
              <div style="font-size:12px;margin-top:6px;">ลิงก์ /raw:</div>
              <div class="codebox">\${s.rawUrl}</div>
              <div style="font-size:12px;">Loadstring:</div>
              <div class="codebox">\${s.loadstring}</div>
            </div>
          \`;
        });
      }

      html += '<h3 style="margin-top:16px;">ประวัติผู้มาใช้งานล่าสุด (' + data.logs.length + ')</h3>';
      if (data.logs.length === 0) {
        html += '<p class="note">ยังไม่มีประวัติการใช้งาน</p>';
      } else {
        html += '<table><tr><th>เวลา</th><th>สคริปต์</th><th>การกระทำ</th><th>สถานะ</th></tr>';
        data.logs.forEach(l => {
          html += \`<tr><td>\${l.time}</td><td>\${l.scriptName}</td><td>\${l.action}</td><td>\${l.status}</td></tr>\`;
        });
        html += '</table>';
      }

      area.innerHTML = html;
    }
  </script>
</body>
</html>`);
});

app.listen(PORT, () => {
  console.log('Server running on port ' + PORT);
});
