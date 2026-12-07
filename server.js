'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');
const crypto = require('crypto');

const ROOT_DIR = __dirname;
const CONFIG_PATH = path.join(ROOT_DIR, 'config.json');
const INDEX_PATH = path.join(ROOT_DIR, 'index.html');
const DATA_DIR = path.resolve(ROOT_DIR, 'data');
const HISTORY_DIR = path.resolve(DATA_DIR, '.history');
const MAX_BODY_BYTES = 5 * 1024 * 1024; // 5 MB

function generateToken(prefix) {
  return `${prefix}-${crypto.randomBytes(12).toString('hex')}`;
}

function loadOrCreateConfig() {
  if (!fs.existsSync(CONFIG_PATH)) {
    const defaultConfig = {
      port: 3100,
      readTokens: [generateToken('read')],
      writeTokens: [generateToken('write')],
      adminTokens: [generateToken('admin')],
      maxHistory: 5,
    };
    fs.writeFileSync(CONFIG_PATH, JSON.stringify(defaultConfig, null, 2) + '\n', 'utf8');
    console.log('[初始化] 未检测到 config.json，已自动生成默认配置文件:');
    console.log(`  文件位置: ${CONFIG_PATH}`);
    console.log(`  只读 Token (readTokens):  ${defaultConfig.readTokens[0]}`);
    console.log(`  编辑 Token (writeTokens): ${defaultConfig.writeTokens[0]}`);
    console.log(`  管理 Token (adminTokens): ${defaultConfig.adminTokens[0]}`);
    return defaultConfig;
  }

  let parsed;
  try {
    const raw = fs.readFileSync(CONFIG_PATH, 'utf8');
    parsed = JSON.parse(raw);
  } catch (err) {
    console.error('[错误] config.json 解析失败，请检查 JSON 格式:', err.message);
    process.exit(1);
  }

  const normalizeTokens = (list) =>
    Array.isArray(list)
      ? list.filter((t) => typeof t === 'string' && t.trim().length > 0).map((t) => t.trim())
      : [];

  const port = Number(parsed.port);
  const maxHistory = Number(parsed.maxHistory);

  return {
    port: Number.isInteger(port) && port > 0 && port <= 65535 ? port : 3100,
    readTokens: normalizeTokens(parsed.readTokens),
    writeTokens: normalizeTokens(parsed.writeTokens),
    adminTokens: normalizeTokens(parsed.adminTokens),
    maxHistory: Number.isInteger(maxHistory) && maxHistory > 0 ? maxHistory : 5,
  };
}

function ensureDataDirectory() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(HISTORY_DIR)) {
    fs.mkdirSync(HISTORY_DIR, { recursive: true });
  }

  const entries = fs.readdirSync(DATA_DIR, { withFileTypes: true });
  const hasMd = entries.some(
    (entry) => entry.isFile() && !entry.name.startsWith('.') && entry.name.endsWith('.md')
  );

  if (!hasMd) {
    const welcomePath = path.join(DATA_DIR, 'welcome.md');
    const welcomeContent = [
      '# 欢迎使用共享 Markdown 文档',
      '',
      '这是一个零依赖、轻量级的在线 Markdown 查看与协同编辑工作台。',
      '',
      '## 核心特性',
      '',
      '- **三级权限控制**：支持只读（`read`）、读写编辑（`write`）与管理员（`admin`）Token 鉴权。',
      '- **滚动历史备份**：每次保存、回滚或删除前都会自动生成带时间戳的备份，默认保留最近 5 个版本。',
      '- **一键分享链接**：点击顶部「复制链接」即可生成带文件定位与访问 Token 的直达地址。',
      '- **效率快捷键**：编辑模式下支持 `Ctrl/Cmd + S` 快速保存、`Tab` 插入缩进、`Esc` 取消或关闭弹窗。',
      '',
      '## 示例排版',
      '',
      '> 所有文档均以标准 `.md` 纯文本格式保存在服务端 `data/` 目录中，无数据库绑定。',
      '',
      '```javascript',
      '// 原生 Node.js 零依赖启动',
      'node server.js',
      '```',
      '',
      '| 权限角色 | 查看文档 | 新建/编辑 | 历史回滚 | 删除文件 |',
      '| :--- | :---: | :---: | :---: | :---: |',
      '| 只读 (`read`) | 支持 | — | — | — |',
      '| 编辑 (`write`) | 支持 | 支持 | 支持 | — |',
      '| 管理员 (`admin`) | 支持 | 支持 | 支持 | 支持 |',
      '',
    ].join('\n');
    fs.writeFileSync(welcomePath, welcomeContent, 'utf8');
  }
}

const config = loadOrCreateConfig();
ensureDataDirectory();

const LISTEN_PORT = Number(process.env.PORT) || config.port;

function sha256(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest();
}

function tokenInList(token, list) {
  if (!token || !Array.isArray(list) || list.length === 0) return false;
  const candidateHash = sha256(token);
  let matched = false;
  for (const item of list) {
    const itemHash = sha256(item);
    if (crypto.timingSafeEqual(candidateHash, itemHash)) {
      matched = true;
    }
  }
  return matched;
}

function authenticate(req) {
  const authHeader = req.headers['authorization'];
  if (typeof authHeader !== 'string' || !authHeader.trim()) {
    return null;
  }
  let token = authHeader.trim();
  if (/^Bearer\s+/i.test(token)) {
    token = token.replace(/^Bearer\s+/i, '').trim();
  }
  if (!token) return null;

  if (tokenInList(token, config.adminTokens)) return 'admin';
  if (tokenInList(token, config.writeTokens)) return 'write';
  if (tokenInList(token, config.readTokens)) return 'read';
  return null;
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let totalBytes = 0;
    const chunks = [];
    let aborted = false;

    req.on('data', (chunk) => {
      if (aborted) return;
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        aborted = true;
        const err = new Error('请求体过大');
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (aborted) return;
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch (_err) {
        const err = new Error('无效的 JSON 请求体');
        err.statusCode = 400;
        reject(err);
      }
    });

    req.on('error', (err) => {
      if (!aborted) {
        err.statusCode = 400;
        reject(err);
      }
    });
  });
}

function normalizeAndValidateMdName(rawName, autoAppendMd) {
  if (typeof rawName !== 'string') return null;
  let name = rawName.trim();
  if (!name) return null;

  if (autoAppendMd && !name.toLowerCase().endsWith('.md')) {
    name += '.md';
  }
  // Enforce lowercase .md extension for consistency
  if (!name.endsWith('.md')) {
    if (name.toLowerCase().endsWith('.md')) {
      name = name.slice(0, -3) + '.md';
    } else {
      return null;
    }
  }

  if (name.length > 128) return null;
  if (name.startsWith('.')) return null;
  if (/[/\\\0<>:"|?*\x00-\x1f]/.test(name)) return null;
  if (name.includes('..')) return null;

  const resolved = path.resolve(DATA_DIR, name);
  if (!resolved.startsWith(DATA_DIR + path.sep)) return null;
  if (path.dirname(resolved) !== DATA_DIR) return null;

  return { name, filePath: resolved };
}

function getFileHistoryDir(mdName) {
  const dir = path.resolve(HISTORY_DIR, mdName);
  if (!dir.startsWith(HISTORY_DIR + path.sep)) return null;
  return dir;
}

function validateHistoryVersion(mdName, versionName) {
  if (typeof versionName !== 'string') return null;
  if (!/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:_\d+)?\.md$/.test(versionName)) {
    return null;
  }
  const histDir = getFileHistoryDir(mdName);
  if (!histDir) return null;
  const resolved = path.resolve(histDir, versionName);
  if (!resolved.startsWith(histDir + path.sep)) return null;
  return resolved;
}

function formatTimestampForFilename(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const y = date.getFullYear();
  const m = pad(date.getMonth() + 1);
  const d = pad(date.getDate());
  const hh = pad(date.getHours());
  const mm = pad(date.getMinutes());
  const ss = pad(date.getSeconds());
  return `${y}-${m}-${d}_${hh}-${mm}-${ss}`;
}

function formatDisplayTime(versionFileName) {
  const match = versionFileName.match(
    /^(\d{4}-\d{2}-\d{2})_(\d{2})-(\d{2})-(\d{2})(?:_(\d+))?\.md$/
  );
  if (!match) return versionFileName;
  const base = `${match[1]} ${match[2]}:${match[3]}:${match[4]}`;
  return match[5] ? `${base} (#${Number(match[5]) + 1})` : base;
}

function parseVersionSortKey(versionFileName) {
  const match = versionFileName.match(
    /^(\d{4}-\d{2}-\d{2})_(\d{2})-(\d{2})-(\d{2})(?:_(\d+))?\.md$/
  );
  if (!match) return { stamp: '', seq: -1 };
  return {
    stamp: `${match[1]}_${match[2]}-${match[3]}-${match[4]}`,
    seq: match[5] ? Number(match[5]) : 0,
  };
}

function compareVersionsDesc(a, b) {
  const ka = parseVersionSortKey(a);
  const kb = parseVersionSortKey(b);
  if (kb.stamp !== ka.stamp) {
    return kb.stamp.localeCompare(ka.stamp);
  }
  return kb.seq - ka.seq;
}

function listHistoryVersions(mdName) {
  const histDir = getFileHistoryDir(mdName);
  if (!histDir || !fs.existsSync(histDir)) return [];

  const entries = fs.readdirSync(histDir, { withFileTypes: true });
  const versions = entries
    .filter((entry) => entry.isFile() && /^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:_\d+)?\.md$/.test(entry.name))
    .map((entry) => entry.name)
    .sort(compareVersionsDesc);

  return versions.map((version) => {
    const fullPath = path.join(histDir, version);
    const stat = fs.statSync(fullPath);
    return {
      version,
      formattedTime: formatDisplayTime(version),
      size: stat.size,
    };
  });
}

function backupAndPruneFile(mdName, activeFilePath) {
  if (!fs.existsSync(activeFilePath)) return;
  const stat = fs.lstatSync(activeFilePath);
  if (!stat.isFile()) return;

  const histDir = getFileHistoryDir(mdName);
  if (!histDir) return;
  if (!fs.existsSync(histDir)) {
    fs.mkdirSync(histDir, { recursive: true });
  }

  const baseStamp = formatTimestampForFilename(new Date());
  let candidateName = `${baseStamp}.md`;
  let counter = 1;
  while (fs.existsSync(path.join(histDir, candidateName))) {
    candidateName = `${baseStamp}_${counter}.md`;
    counter += 1;
  }

  const destPath = path.join(histDir, candidateName);
  fs.copyFileSync(activeFilePath, destPath);

  const allVersions = fs
    .readdirSync(histDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && /^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:_\d+)?\.md$/.test(entry.name))
    .map((entry) => entry.name)
    .sort(compareVersionsDesc);

  for (let i = config.maxHistory; i < allVersions.length; i += 1) {
    const obsoletePath = path.join(histDir, allVersions[i]);
    try {
      fs.unlinkSync(obsoletePath);
    } catch (_err) {
      // Ignore cleanup errors for already-removed files
    }
  }
}

function listActiveMdFiles() {
  const entries = fs.readdirSync(DATA_DIR, { withFileTypes: true });
  return entries
    .filter((entry) => entry.isFile() && !entry.name.startsWith('.') && entry.name.endsWith('.md'))
    .map((entry) => {
      const fullPath = path.join(DATA_DIR, entry.name);
      const stat = fs.statSync(fullPath);
      return {
        name: entry.name,
        size: stat.size,
        updatedAt: stat.mtime.toISOString(),
      };
    })
    .sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'));
}

function safeDecodeURIComponent(str) {
  try {
    return decodeURIComponent(str);
  } catch (_err) {
    return null;
  }
}

async function handleApi(req, res, pathname) {
  const role = authenticate(req);
  if (!role) {
    return sendJson(res, 401, { error: '未授权：请提供有效的访问 Token' });
  }

  // GET /api/auth
  if (req.method === 'GET' && pathname === '/api/auth') {
    return sendJson(res, 200, {
      role,
      maxHistory: config.maxHistory,
    });
  }

  // GET /api/files
  if (req.method === 'GET' && pathname === '/api/files') {
    return sendJson(res, 200, { files: listActiveMdFiles() });
  }

  // POST /api/files (create new file) -> write / admin
  if (req.method === 'POST' && pathname === '/api/files') {
    if (role === 'read') {
      return sendJson(res, 403, { error: '权限不足：只读 Token 禁止新建文件' });
    }
    const body = await readJsonBody(req);
    const target = normalizeAndValidateMdName(body.name, true);
    if (!target) {
      return sendJson(res, 400, { error: '文件名不合法，仅支持安全的 .md 文件名' });
    }
    if (fs.existsSync(target.filePath)) {
      return sendJson(res, 409, { error: `文件 ${target.name} 已存在` });
    }
    const initialContent =
      typeof body.content === 'string'
        ? body.content
        : `# ${target.name.replace(/\.md$/i, '')}\n\n`;
    fs.writeFileSync(target.filePath, initialContent, 'utf8');
    const stat = fs.statSync(target.filePath);
    return sendJson(res, 201, {
      name: target.name,
      content: initialContent,
      size: stat.size,
      updatedAt: stat.mtime.toISOString(),
    });
  }

  // Match /api/files/:name/history/:version
  const historyItemMatch = pathname.match(/^\/api\/files\/([^/]+)\/history\/([^/]+)$/);
  if (historyItemMatch && req.method === 'GET') {
    if (role === 'read') {
      return sendJson(res, 403, { error: '权限不足：只读 Token 禁止查看历史版本' });
    }
    const rawName = safeDecodeURIComponent(historyItemMatch[1]);
    const rawVersion = safeDecodeURIComponent(historyItemMatch[2]);
    const target = normalizeAndValidateMdName(rawName, false);
    if (!target || !rawVersion) {
      return sendJson(res, 400, { error: '无效的文件名或版本号' });
    }
    const histFilePath = validateHistoryVersion(target.name, rawVersion);
    if (!histFilePath || !fs.existsSync(histFilePath)) {
      return sendJson(res, 404, { error: '指定的历史版本不存在' });
    }
    const content = fs.readFileSync(histFilePath, 'utf8');
    return sendJson(res, 200, {
      name: target.name,
      version: rawVersion,
      formattedTime: formatDisplayTime(rawVersion),
      content,
    });
  }

  // Match /api/files/:name/history
  const historyListMatch = pathname.match(/^\/api\/files\/([^/]+)\/history$/);
  if (historyListMatch && req.method === 'GET') {
    if (role === 'read') {
      return sendJson(res, 403, { error: '权限不足：只读 Token 禁止查看历史版本' });
    }
    const rawName = safeDecodeURIComponent(historyListMatch[1]);
    const target = normalizeAndValidateMdName(rawName, false);
    if (!target) {
      return sendJson(res, 400, { error: '无效的文件名' });
    }
    if (!fs.existsSync(target.filePath)) {
      return sendJson(res, 404, { error: '目标文档不存在' });
    }
    return sendJson(res, 200, {
      name: target.name,
      history: listHistoryVersions(target.name),
    });
  }

  // Match /api/files/:name/rollback
  const rollbackMatch = pathname.match(/^\/api\/files\/([^/]+)\/rollback$/);
  if (rollbackMatch && req.method === 'POST') {
    if (role === 'read') {
      return sendJson(res, 403, { error: '权限不足：只读 Token 禁止执行回滚操作' });
    }
    const rawName = safeDecodeURIComponent(rollbackMatch[1]);
    const target = normalizeAndValidateMdName(rawName, false);
    if (!target) {
      return sendJson(res, 400, { error: '无效的文件名' });
    }
    const body = await readJsonBody(req);
    const version = typeof body.version === 'string' ? body.version.trim() : '';
    const histFilePath = validateHistoryVersion(target.name, version);
    if (!histFilePath || !fs.existsSync(histFilePath)) {
      return sendJson(res, 404, { error: '指定的历史备份版本不存在' });
    }

    const rollbackContent = fs.readFileSync(histFilePath, 'utf8');
    if (fs.existsSync(target.filePath)) {
      backupAndPruneFile(target.name, target.filePath);
    }
    fs.writeFileSync(target.filePath, rollbackContent, 'utf8');
    const stat = fs.statSync(target.filePath);
    return sendJson(res, 200, {
      ok: true,
      name: target.name,
      content: rollbackContent,
      size: stat.size,
      updatedAt: stat.mtime.toISOString(),
    });
  }

  // Match /api/files/:name (GET, PUT, DELETE)
  const fileMatch = pathname.match(/^\/api\/files\/([^/]+)$/);
  if (fileMatch) {
    const rawName = safeDecodeURIComponent(fileMatch[1]);
    const target = normalizeAndValidateMdName(rawName, false);
    if (!target) {
      return sendJson(res, 400, { error: '文件名不合法，仅允许操作 data/ 下的 .md 文件' });
    }

    if (req.method === 'GET') {
      if (!fs.existsSync(target.filePath) || !fs.lstatSync(target.filePath).isFile()) {
        return sendJson(res, 404, { error: '文档不存在' });
      }
      const content = fs.readFileSync(target.filePath, 'utf8');
      const stat = fs.statSync(target.filePath);
      return sendJson(res, 200, {
        name: target.name,
        content,
        size: stat.size,
        updatedAt: stat.mtime.toISOString(),
      });
    }

    if (req.method === 'PUT') {
      if (role === 'read') {
        return sendJson(res, 403, { error: '权限不足：只读 Token 禁止保存修改' });
      }
      if (!fs.existsSync(target.filePath) || !fs.lstatSync(target.filePath).isFile()) {
        return sendJson(res, 404, { error: '目标文档不存在，无法保存' });
      }
      const body = await readJsonBody(req);
      if (typeof body.content !== 'string') {
        return sendJson(res, 400, { error: '缺少有效的文档内容' });
      }
      backupAndPruneFile(target.name, target.filePath);
      fs.writeFileSync(target.filePath, body.content, 'utf8');
      const stat = fs.statSync(target.filePath);
      return sendJson(res, 200, {
        name: target.name,
        content: body.content,
        size: stat.size,
        updatedAt: stat.mtime.toISOString(),
      });
    }

    if (req.method === 'DELETE') {
      if (role !== 'admin') {
        return sendJson(res, 403, { error: '权限不足：仅管理员 Token 允许删除文件' });
      }
      if (!fs.existsSync(target.filePath) || !fs.lstatSync(target.filePath).isFile()) {
        return sendJson(res, 404, { error: '文档不存在' });
      }
      backupAndPruneFile(target.name, target.filePath);
      fs.unlinkSync(target.filePath);
      return sendJson(res, 200, { ok: true, deleted: target.name });
    }

    return sendJson(res, 405, { error: '不支持的请求方法' });
  }

  return sendJson(res, 404, { error: 'API 接口不存在' });
}

const server = http.createServer(async (req, res) => {
  try {
    const parsedUrl = url.parse(req.url || '/', false);
    const pathname = parsedUrl.pathname || '/';

    if (pathname.startsWith('/api/')) {
      return await handleApi(req, res, pathname);
    }

    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      if (!fs.existsSync(INDEX_PATH)) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('index.html not found');
        return;
      }
      const html = fs.readFileSync(INDEX_PATH, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
      });
      res.end(html);
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
  } catch (err) {
    const status = err && err.statusCode ? err.statusCode : 500;
    const message = err && err.message ? err.message : '服务器内部错误';
    if (!res.headersSent) {
      sendJson(res, status, { error: message });
    } else {
      res.end();
    }
  }
});

server.listen(LISTEN_PORT, '0.0.0.0', () => {
  console.log(`共享 Markdown 服务已启动: http://0.0.0.0:${LISTEN_PORT}`);
  console.log(`文档存储目录: ${DATA_DIR}`);
  console.log(`历史保留份数: ${config.maxHistory}`);
});
