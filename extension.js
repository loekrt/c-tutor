const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const isWin = process.platform === 'win32';
const EXE = isWin ? '.exe' : '';

function cfg(key, def) {
  return vscode.workspace.getConfiguration('c-tutor').get(key, def);
}

function isFile(p) {
  try { return !!p && fs.statSync(p).isFile(); } catch (e) { return false; }
}

// ── 工具链探测：配置 > PATH > 常见安装目录 ───────────────────
function fromPath(name) {
  const dirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const d of dirs) {
    const p = path.join(d, name + EXE);
    if (isFile(p)) return p;
  }
  return null;
}

const COMMON_DIRS = {
  win32: [
    'C:\\msys64\\mingw64\\bin',
    'C:\\msys64\\ucrt64\\bin',
    'C:\\msys64\\clang64\\bin',
    'C:\\mingw64\\bin',
    'C:\\MinGW\\bin',
    'C:\\MinGW-w64\\bin',
    'C:\\Program Files\\mingw-w64\\mingw64\\bin',
    'D:\\mingw64\\bin',
    'D:\\msys64\\mingw64\\bin',
    path.join(process.env.LOCALAPPDATA || '', 'Programs', 'mingw64', 'bin'),
    path.join(process.env.LOCALAPPDATA || '', 'Programs', 'msys64', 'mingw64', 'bin'),
  ],
  linux: ['/usr/bin', '/usr/local/bin', '/opt/mingw/bin', '/snap/bin'],
  darwin: ['/usr/bin', '/usr/local/bin', '/opt/homebrew/bin', '/opt/local/bin'],
};

const INSTALL_HINT = {
  win32: '装 MSYS2 或 MinGW-w64，并把它的 bin 目录加进 PATH',
  linux: 'sudo apt install build-essential gdb（或对应发行版的包）',
  darwin: 'brew install gcc gdb —— macOS 自带的是 clang/lldb，没有 gdb',
};

function resolveTool(name, configured) {
  if (configured) {
    return isFile(configured) ? { path: configured } : { bad: configured };
  }
  const found = fromPath(name)
    || (COMMON_DIRS[process.platform] || []).map(d => path.join(d, name + EXE)).find(isFile);
  return found ? { path: found } : { missing: name };
}

// ── 子进程 ────────────────────────────────────────────────────
function run(exe, args, opts) {
  return new Promise((resolve) => {
    const p = spawn(exe, args, { ...opts });
    let out = '', err = '';
    p.stdout.on('data', d => { out += d.toString(); });
    p.stderr.on('data', d => { err += d.toString(); });
    p.on('error', e => resolve({ code: -1, stdout: out, stderr: String(e) }));
    p.on('close', code => resolve({ code: code == null ? -1 : code, stdout: out, stderr: err }));
    const timer = setTimeout(() => { try { p.kill(); } catch (e) {} }, 600000);
    p.on('close', () => clearTimeout(timer));
  });
}

// 流式：边跑边把子进程输出交给 onLine（用于「已录 N 步」的进度）
// stdin 用 pipe：程序里 scanf 时把用户填的内容喂进去，喂完立刻关掉（EOF），
// 否则程序会一直等输入、整次录制挂死。
function runStream(exe, args, opts, onLine, stdinText) {
  return new Promise((resolve) => {
    const p = spawn(exe, args, { ...opts, stdio: ['pipe', 'pipe', 'pipe'] });
    try {
      if (stdinText) p.stdin.write(stdinText);
      p.stdin.end();
    } catch (e) { /* 进程可能已经退出 */ }
    let out = '', err = '';
    p.stdout.on('data', d => {
      const s = d.toString();
      out += s;
      if (onLine) onLine(s);
    });
    p.stderr.on('data', d => { err += d.toString(); });
    p.on('error', e => resolve({ code: -1, stdout: out, stderr: String(e) }));
    p.on('close', code => resolve({ code: code == null ? -1 : code, stdout: out, stderr: err }));
    const timer = setTimeout(() => { try { p.kill(); } catch (e) {} }, 1800000);
    p.on('close', () => clearTimeout(timer));
  });
}

// gdb 自己打印的行（断点、线程、加载信息、源码上下文）从输出里剔掉，
// 剩下的才是程序真正 print 的内容。注意首行可能有 BOM，源码行是「行号 + 制表符」。
function filterOutput(s) {
  if (!s) return '';
  const noise = /^\uFEFF?(Breakpoint \d+|\[New Thread|\[Thread |\[Inferior|Thread \d+ hit |Reading symbols|\(gdb\)|warning: |During startup|Temporary breakpoint|Program received|Stopped due to|STEP \d+|TRACE_|\d+\t)/;
  return s.split(/\r?\n/)
    .filter(l => !noise.test(l) && !/^0x[0-9a-f]+ in /.test(l))
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

// ── 主流程 ────────────────────────────────────────────────────
// 上次可视化过的源文件。点「重跑」时焦点在 webview 上，
// activeTextEditor 会变成 undefined，不能靠它取路径。
let lastSrc = null;

async function visualize(context, reusePanel, srcOverride) {
  let src = srcOverride || null;
  if (!src) {
    const ed = vscode.window.activeTextEditor;
    if (!ed) {
      return vscode.window.showErrorMessage('先打开一个 .c / .cpp 文件');
    }
    src = ed.document.fileName;
    await ed.document.save();
  }
  const ext = path.extname(src).toLowerCase();
  if (!['.c', '.cpp', '.cc', '.cxx'].includes(ext)) {
    return vscode.window.showErrorMessage('只处理 C/C++ 源文件');
  }
  lastSrc = src;

  const root = path.dirname(src);
  const stem = path.basename(src, path.extname(src));
  const buildDir = path.join(root, '.c-tutor');
  fs.mkdirSync(buildDir, { recursive: true });
  const exe = path.join(buildDir, stem + EXE);

  const out = vscode.window.createOutputChannel('C/C++代码可视化');
  context.subscriptions.push(out);
  out.clear();

  const isC = ext === '.c';
  const hint = INSTALL_HINT[process.platform] || '把编译器加到 PATH';

  // 工具链：配置优先，其次 PATH / 常见目录
  const gccRes = resolveTool(isC ? 'gcc' : 'g++', cfg(isC ? 'gccPath' : 'gxxPath', ''));
  const gdbRes = resolveTool('gdb', cfg('gdbPath', ''));
  const problems = [];
  if (gccRes.bad) problems.push('c-tutor.' + (isC ? 'gccPath' : 'gxxPath') + ' 指向的文件不存在：' + gccRes.bad);
  else if (!gccRes.path) problems.push('找不到 ' + (isC ? 'gcc' : 'g++') + '。' + hint);
  if (gdbRes.bad) problems.push('c-tutor.gdbPath 指向的文件不存在：' + gdbRes.bad);
  else if (!gdbRes.path) problems.push('找不到 gdb。' + hint);

  if (problems.length) {
    out.appendLine(problems.join('\n'));
    out.show(true);
    return vscode.window.showErrorMessage('C Tutor: ' + problems[0]);
  }

  const compiler = gccRes.path;
  const gdb = gdbRes.path;
  const stdFlag = isC ? '-std=c11' : '-std=c++17';

  // 1) 编译
  const build = await run(compiler, ['-g', '-O0', stdFlag, '-o', exe, src], { cwd: root });
  out.appendLine('$ ' + compiler + ' -g -O0 ' + stdFlag + ' -o "' + exe + '" "' + src + '"');
  out.appendLine(build.stdout + build.stderr);
  if (build.code !== 0) {
    out.show(true);
    return vscode.window.showErrorMessage('编译失败，看 Output → c-tutor');
  }

  // 2) 录 trace
  // gdb（MSYS 版）会自己重新解析整条命令行，参数里的空格和反斜杠都会被啃掉，
  // 所以 exe 走环境变量、脚本路径用相对路径正斜杠，命令行里一个空格都不能有。
  const tracePy = path.join(context.extensionPath, 'trace.py');
  fs.copyFileSync(tracePy, path.join(buildDir, 'trace.py'));
  const maxSteps = String(cfg('maxSteps', 2000));

  // 程序需要的输入：用户在上次面板里填的，存在 .c-tutor/stdin.txt
  const stdinFile = path.join(buildDir, 'stdin.txt');
  let stdinText = '';
  try {
    if (fs.existsSync(stdinFile)) stdinText = fs.readFileSync(stdinFile, 'utf8');
  } catch (e) { /* 读不到就当没有输入 */ }

  let lastShown = 0;
  const rec = await runStream(
    gdb,
    ['-batch', '-q', '-x', '.c-tutor/trace.py'],
    {
      cwd: root,
      env: { ...process.env, C_TUTOR_MAX_STEPS: maxSteps, C_TUTOR_EXE: exe },
    },
    (chunk) => {
      const m = chunk.match(/STEP (\d+)/g);
      if (!m) return;
      const n = parseInt(m[m.length - 1].slice(5), 10);
      if (n - lastShown >= 200) {
        lastShown = n;
        out.appendLine('已录 ' + n + ' 步…');
      }
    },
    stdinText
  );
  out.appendLine(rec.stdout + rec.stderr);

  const jsonPath = path.join(buildDir, stem + '.trace.json');
  if (!fs.existsSync(jsonPath)) {
    out.show(true);
    const log = (rec.stdout + rec.stderr).toLowerCase();
    if (log.indexOf('python') >= 0 && (log.indexOf('unknown command') >= 0 || log.indexOf('not supported') >= 0)) {
      return vscode.window.showErrorMessage(
        '这个 gdb 没有 Python 支持（trace.py 跑不起来）。换一个带 Python 的 gdb：MSYS2 的 mingw-w64-x86_64-gdb 或 gdb-multiarch。');
    }
    return vscode.window.showErrorMessage('采集失败：没有生成 trace，看 Output → c-tutor');
  }

  const trace = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
  // 程序自己 print 的内容（已滤掉 gdb 的噪音），以及这次用的输入
  trace.programOutput = filterOutput(rec.stdout);
  trace.stdinText = stdinText;
  if (!trace.steps || !trace.steps.length) {
    out.show(true);
    return vscode.window.showErrorMessage('采集到 0 步，程序可能在 main 之前就结束了');
  }

  // 3) 静态检测合并
  const lintFindings = require('./lint.js')(trace.source);
  const sevRank = { error: 0, warn: 1 };
  trace.findings = (trace.findings || []).concat(lintFindings).sort((a, b) =>
    (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9) ||
    (a.line || 0) - (b.line || 0));

  if (trace.findings.length) {
    out.appendLine('');
    out.appendLine('检测到 ' + trace.findings.length + ' 个问题：');
    for (const f of trace.findings) {
      out.appendLine('  [' + (f.severity === 'error' ? '错误' : '提示') + '] 第 '
        + (f.line || '?') + ' 行  ' + f.title + ' —— ' + f.detail);
    }
  }

  // 4) webview：trace 写成独立脚本，用 asWebviewUri 加载
  //    （内联进 HTML 的话，几万步的 trace 会把 HTML 撑到几十 MB，面板会卡死）
  //    用 JSON.parse 而不是对象字面量：几十万字符的大对象直接求值比 parse 慢得多
  const dataFile = path.join(buildDir, stem + '.webview.js');
  const raw = JSON.stringify(trace);
  fs.writeFileSync(dataFile, 'window.__TRACE__ = JSON.parse(' + JSON.stringify(raw) + ');\n', 'utf8');

  // 复用已有面板：改了输入点「重跑」时就地刷新，不再开新标签
  let panel = reusePanel;
  if (!panel) {
    panel = vscode.window.createWebviewPanel(
      'cTutor',
      'C/C++代码可视化 · ' + path.basename(src),
      vscode.ViewColumn.Beside,
      {
        enableScripts: true,
        retainContextWhenHidden: true,
        localResourceRoots: [vscode.Uri.file(buildDir)],
      }
    );
  }

  const dataUri = panel.webview.asWebviewUri(vscode.Uri.file(dataFile)).toString();
  // preview.html 自带的 CSP 只放行内联脚本，外部 <script src> 必须把
  // webview 自己的资源源加进 script-src，否则浏览器直接拦掉，
  // 页面就只剩「没有 trace 数据」。
  const csp = panel.webview.cspSource;
  const html = fs.readFileSync(path.join(context.extensionPath, 'preview.html'), 'utf8')
    .replace("script-src 'unsafe-inline' 'self';",
             "script-src 'unsafe-inline' 'self' " + csp + ";")
    .replace('<script src="trace.js"></script>', '<script src="' + dataUri + '"></script>');

  panel.webview.html = html;
  // 监听器只挂一次：每次重跑都挂的话，消息会被处理 N 次、重跑叠加
  if (!panel.__ioWired) {
    panel.__ioWired = true;
    panel.webview.onDidReceiveMessage(async (msg) => {
      if (!msg) return;
      if (msg.command === 'saveStdin') {
        try {
          fs.writeFileSync(stdinFile, String(msg.text == null ? '' : msg.text), 'utf8');
        } catch (e) { /* 目录被删之类，忽略 */ }
      } else if (msg.command === 'rerun') {
        try {
          fs.writeFileSync(stdinFile, String(msg.text == null ? '' : msg.text), 'utf8');
        } catch (e) { /* ignore */ }
        panel.webview.html = '<html><body style="background:#1e1e1e;color:#ccc;'
          + 'font:13px sans-serif;padding:24px">正在重新录制…</body></html>';
        try {
          // 焦点在 webview 上，activeTextEditor 是空的，必须显式把源码路径传回去
          await visualize(context, panel, lastSrc);
          // visualize 里的失败分支是 showErrorMessage + return，不会抛错。
          // 面板还停在占位页就说明它早退了，把话说清楚，别让用户对着空白页干等。
          if (String(panel.webview.html).indexOf('正在重新录制') >= 0) {
            panel.webview.html = '<html><body style="background:#1e1e1e;color:#f48771;'
              + 'font:13px sans-serif;padding:24px">重跑没有成功：编译失败或缺工具链，'
              + '详情看 Output → C/C++代码可视化</body></html>';
          }
        } catch (e) {
          panel.webview.html = '<html><body style="background:#1e1e1e;color:#f48771;'
            + 'font:13px sans-serif;padding:24px">重跑失败：'
            + String(e).replace(/</g, '&lt;') + '</body></html>';
        }
      }
    });
  }
  out.appendLine('');
  out.appendLine('完成：' + trace.steps.length + ' 步，' + trace.findings.length + ' 个问题');
}

function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand('c-tutor.visualize', () => visualize(context))
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
