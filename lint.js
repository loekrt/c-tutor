// 静态检测：不需要运行程序，扫源码文本就能发现的高危写法。
// 没有对应执行步，step 一律 -1，前端按 line 跳。
// 误报原则：宁少报不误报，每条都要能指到具体行。

const TITLES = {
  dangling_return: "返回了局部变量的地址",
  double_free: "对同一个指针 free 了两次",
  mem_leak: "分配了内存但没有释放",
  strcpy_risk: "strcpy 往定长数组里拷贝，可能溢出",
  scanf_risk: "scanf(\"%s\") 不限制长度",
};

const FIXES = {
  dangling_return:
    "函数一返回，它的栈帧就作废了，返回的地址立刻变成脏内存（悬空指针）。\n" +
    "三种改法：\n" +
    "  1) 让调用方传缓冲区进来（最常用）：\n" +
    "       void make(char *out, size_t n) { snprintf(out, n, \"hello\"); }\n" +
    "  2) 用 static 局部变量（只适合单线程、不重入的场景）：\n" +
    "       static char msg[16]; strcpy(msg, \"hello\"); return msg;\n" +
    "  3) 堆分配，并约定由调用方 free：\n" +
    "       char *p = malloc(16); strcpy(p, \"hello\"); return p;",
  double_free:
    "第二次 free 同一块内存属于未定义行为，glibc 会直接 abort（double free or corruption）。\n" +
    "free 之后立刻置空，让第二次 free(NULL) 变成安全的空操作：\n" +
    "  free(p);\n" +
    "  p = NULL;\n" +
    "如果两个变量指向同一块，别各自 free 一次——只让一个变量持有所有权。",
  mem_leak:
    "malloc 出去的内存不会自己回来，进程不退出就一直占着。\n" +
    "每条分配路径都要有对应的 free，包括出错返回的分支：\n" +
    "  char *p = malloc(n);\n" +
    "  if (!p) return -1;\n" +
    "  if (bad_input) { free(p); return -1; }   // 出错也要释放\n" +
    "  ...\n" +
    "  free(p); p = NULL;\n" +
    "短生命周期的小程序泄漏无所谓，被反复调用的函数里泄漏就是持续上涨的内存。",
  strcpy_risk:
    "strcpy 不看目标容量，源串一旦超过 sizeof(dst)-1 就越界写，踩坏相邻变量或返回地址。\n" +
    "  char buf[16];\n" +
    "  strncpy(buf, src, sizeof(buf) - 1);\n" +
    "  buf[sizeof(buf) - 1] = '\\0';      // strncpy 截断时不补 0\n" +
    "或者一步到位：\n" +
    "  snprintf(buf, sizeof(buf), \"%s\", src);",
  scanf_risk:
    "%s 不限制长度，用户输入超过缓冲区就栈溢出。\n" +
    "  char name[16];\n" +
    "  scanf(\"%15s\", name);              // 宽度 = sizeof(name) - 1\n" +
    "更好的写法是用 fgets，天然带长度：\n" +
    "  fgets(name, sizeof(name), stdin);\n" +
    "  name[strcspn(name, \"\\n\")] = '\\0';   // 去掉换行",
};

function clean(src) {
  const noBlock = src.replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, ' '));
  return noBlock.split('\n').map(l => l.replace(/\/\/.*$/, ''));
}

// 找出每个函数的 [起始行, 结束行]（0 基）
function functionRanges(lines) {
  const ranges = [];
  const headRe = /^[\w\s\*]+\b(\w+)\s*\([^;]*\)\s*\{?\s*$/;
  for (let i = 0; i < lines.length; i++) {
    if (!/\{/.test(lines[i]) && !/\)\s*$/.test(lines[i])) continue;
    if (!headRe.test(lines[i].trim()) && !/^\w.*\(.*\)\s*\{?\s*$/.test(lines[i].trim())) continue;
    // 从这一行开始配平花括号
    let depth = 0, started = false, end = -1;
    for (let j = i; j < lines.length; j++) {
      for (const ch of lines[j]) {
        if (ch === '{') { depth++; started = true; }
        else if (ch === '}') { depth--; if (started && depth === 0) { end = j; break; } }
      }
      if (end >= 0) break;
    }
    if (end > i) { ranges.push([i, end]); i = end; }
  }
  return ranges;
}

function lint(src) {
  const out = [];
  if (!src || !src.trim()) return out;
  const lines = clean(src);
  const ranges = functionRanges(lines);
  const push = (kind, lineNo, detail) => {
    if (out.some(f => f.kind === kind && f.line === lineNo)) return;
    out.push({
      kind, severity: kind === 'mem_leak' ? 'warn' : 'error',
      step: -1, line: lineNo, title: TITLES[kind], detail, fix: FIXES[kind],
    });
  };

  // 1) 返回局部变量的地址：return &x;  或  return 数组名;（数组退化成指针）
  const declCache = new Map();
  const declaredIn = (start, upto, name) => {
    const key = start + ':' + upto + ':' + name;
    if (declCache.has(key)) return declCache.get(key);
    const declRe = new RegExp('(?:^|[;{}\\s])(?:char|short|int|long|float|double|struct\\s+\\w+|union\\s+\\w+|\\w+_t)\\s+\\*?\\s*' +
      name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\s*(?:\\[|=|;)');
    let hit = false;
    for (let k = start; k <= upto; k++) {
      if (declRe.test(lines[k])) { hit = true; break; }
    }
    declCache.set(key, hit);
    return hit;
  };
  const isLocalArray = (start, upto, name) => {
    const arrRe = new RegExp('\\b(?:char|short|int|long|float|double|struct\\s+\\w+|\\w+_t)\\s+\\*?\\s*' +
      name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\s*\\[\\s*\\d+\\s*\\]');
    for (let k = start; k <= upto; k++) {
      if (arrRe.test(lines[k])) return true;
    }
    return false;
  };

  for (const [start, end] of ranges) {
    for (let i = start; i <= end; i++) {
      const mAmp = lines[i].match(/\breturn\s+&\s*([A-Za-z_]\w*)\s*;/);
      const mPlain = lines[i].match(/\breturn\s+([A-Za-z_]\w*)\s*;/);
      let name = null, isArray = false;
      if (mAmp && declaredIn(start, i, mAmp[1])) {
        name = mAmp[1];
      } else if (mPlain && isLocalArray(start, i, mPlain[1])) {
        name = mPlain[1];
        isArray = true;
      }
      if (name) {
        push('dangling_return', i + 1,
          isArray
            ? `函数返回了局部数组 ${name} 的名字（退化成指针）；栈帧一销毁这块内存就失效了`
            : `函数返回了局部变量 ${name} 的地址；函数一返回这块栈内存就失效了`);
      }
    }
  }

  // 2) 同一指针 free 两次
  const freeCount = new Map();
  lines.forEach((l, i) => {
    const re = /\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)/g;
    let m;
    while ((m = re.exec(l))) {
      const n = m[1];
      freeCount.set(n, (freeCount.get(n) || 0) + 1);
      if (freeCount.get(n) === 2) {
        push('double_free', i + 1, `${n} 已经被 free 过，这里又 free 一次`);
      }
    }
  });

  // 3) 按函数统计 malloc / free：同一个函数里分配多、释放少才算漏
  //    （全文件统计会被别的函数的 free 抵消，danger_leak 这种就漏报了）
  const fnOf = (i) => ranges.find(r => i >= r[0] && i <= r[1]);
  const count = new Map();   // 函数起始行 -> {allocs, frees, firstLine}
  lines.forEach((l, i) => {
    const a = (l.match(/\b(?:malloc|calloc|realloc)\s*\(/g) || []).length;
    const f = (l.match(/\bfree\s*\(/g) || []).length;
    if (!a && !f) return;
    const r = fnOf(i);
    const key = r ? r[0] : -1;
    if (!count.has(key)) count.set(key, { allocs: 0, frees: 0, firstLine: i });
    const c = count.get(key);
    if (a && !c.allocs) c.firstLine = i;
    c.allocs += a;
    c.frees += f;
  });
  for (const [, c] of count) {
    if (c.allocs > c.frees) {
      const r = fnOf(c.firstLine);
      push('mem_leak', c.firstLine + 1,
        `这里分配了 ${c.allocs} 次、只 free 了 ${c.frees} 次，至少有一块内存没有归还`
        + (r ? `（第 ${r[0] + 1} 行开始的函数）` : ''));
      break;
    }
  }
  // 4) strcpy 目标是定长数组
  const arrSizes = new Map();
  lines.forEach(l => {
    const m = l.match(/\bchar\s+([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]/);
    if (m) arrSizes.set(m[1], +m[2]);
  });
  lines.forEach((l, i) => {
    const m = l.match(/\bstrcpy\s*\(\s*([A-Za-z_]\w*)\s*,\s*("(?:[^"\\]|\\.)*"|[A-Za-z_]\w*)/);
    if (!m) return;
    const n = arrSizes.get(m[1]);
    if (n == null) return;
    const srcArg = m[2];
    let len = null;
    if (srcArg[0] === '"') {
      // 字面量：转义序列按 1 个字符算
      len = srcArg.slice(1, -1).replace(/\\./g, 'x').length;
    }
    if (len != null && len <= n - 1) return;   // 装得下，不报
    push('strcpy_risk', i + 1,
      `strcpy 往 char ${m[1]}[${n}] 里拷，` +
      (len != null ? `源串有 ${len} 个字符（最多能放 ${n - 1} 个）` : '源串长度未知，超过就溢出'));
  });

  // 5) scanf %s
  lines.forEach((l, i) => {
    const m = l.match(/\bscanf\s*\(\s*"[^"]*%s[^"]*"/);
    if (m && !/%\d+s/.test(l)) {
      push('scanf_risk', i + 1, 'scanf 用 %s 读字符串没有长度上限，输入超长会溢出缓冲区');
    }
  });

  return out;
}

module.exports = lint;
module.exports.functionRanges = functionRanges;   // 便于单独调试
