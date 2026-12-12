"""gdb 端运行：把 C 程序的执行过程逐行录成 trace（JSON + trace.js），顺带做动态检测。

用法：
    gcc -g -O0 demo.c -o demo.exe
    gdb -batch -q -x trace.py demo.exe

产物（与 exe 同目录）：
    demo.trace.json  给程序读（含 steps 与 findings）
    trace.js         给 preview.html 用（<script src> 无 CORS 限制，双击即开）

只做录制与检测，不做渲染。
"""

import gdb
import json
import os
import re
import sys

MAX_STEPS = int(os.environ.get("C_TUTOR_MAX_STEPS", "2000") or 2000)
# 环境变量而不是 gdb -ex：Windows 下 gdb 会把带空格的 -ex 参数重解析拆碎，直接卡在 python 交互模式
MAX_DEPTH = 2        # 指针解引用层数，够覆盖 链表/二级指针
MAX_ELEMS = 16       # 数组最多显示元素数
MAX_MEMBERS = 12     # struct 最多显示成员数
MAX_STR_BYTES = 512  # 判断字符串有无结束符时最多看多少字节

# ── 检测规则表 ────────────────────────────────────────────────
# 每条 finding 都要能回答三件事：错在哪 / 为什么错 / 怎么改
TITLES = {
    "array_oob": "数组越界访问",
    "string_unterminated": "字符串没有结束符 '\\0'",
    "null_deref": "空指针解引用（程序崩了）",
    "crash": "程序被信号终止",
}

FIXES = {
    "array_oob": (
        "合法下标是 0..n-1，上界要写 < 不能写 <=。\n"
        "  for (int i = 0; i < n; i++)        // 对\n"
        "  for (int i = 0; i <= n; i++)       // 错，最后一次踩到 arr[n]\n"
        "如果大小是运行时才知道的，用 malloc 并把容量一起记住：\n"
        "  int *a = malloc(n * sizeof(int));   // 容量 n\n"
        "越界读只是读到脏数据，越界写会踩坏相邻变量、返回地址 or 堆头，往往在很远处才崩。"
    ),
    "string_unterminated": (
        "char[N] 里存了 N 个字符，就没有位置放 '\\0' 了——C 的所有字符串函数都靠它找结尾。\n"
        "定长缓冲区永远给终止符留一个字节：\n"
        "  char name[16];                                  // 最多存 15 个字符\n"
        "  strncpy(name, src, sizeof(name) - 1);\n"
        "  name[sizeof(name) - 1] = '\\0';                 // strncpy 不保证补 0\n"
        "或者直接用 snprintf，它自己保证终止：\n"
        "  snprintf(name, sizeof(name), \"%s\", src);"
    ),
    "null_deref": (
        "解引用前指针必须是有效地址。两个常见来源：malloc 失败返回 NULL、指针声明后没赋值。\n"
        "  char *p = malloc(100);\n"
        "  if (p == NULL) { /* 处理失败 */ return -1; }   // 分配后立刻检查\n"
        "  p = NULL;                                      // 用完置空，防止悬空\n"
        "  if (p != NULL) { /* 再使用 */ }\n"
        "free(p) 之后指针仍然指向那块已归还的内存，继续用就是 use-after-free；free 完立刻 p = NULL。"
    ),
    "crash": (
        "不同类型的信号指向不同的毛病，先认信号再看代码：\n"
        "  SIGSEGV  段错误——解引用了野指针 / NULL / 已释放内存，或数组越界写坏了栈\n"
        "  SIGABRT  程序自己 abort——glibc 抓到堆损坏，最常见是 double free 或越界写堆\n"
        "  SIGFPE   算术异常——整数除以 0\n"
        "定位办法：看时间轴最后一步的变量表，崩的那一行指针是多少；\n"
        "再单独用 gdb 跑一次确认：gdb ./prog.exe → run → bt（看调用栈）。"
    ),
}

FINDINGS = []
SEEN = set()


def add_finding(kind, severity, step, line, detail, key=None):
    """去重：带 key 的（同一变量同一类错误）全局只报一次；否则按行+描述去重。"""
    k = (kind, key) if key else (kind, line, detail)
    if k in SEEN:
        return
    SEEN.add(k)
    FINDINGS.append({
        "kind": kind, "severity": severity, "step": step, "line": line,
        "title": TITLES.get(kind, kind), "detail": detail,
        "fix": FIXES.get(kind, ""),
    })


# ── gdb 基础 ──────────────────────────────────────────────────

def program_path():
    # 优先用环境变量：gdb 是 MSYS 程序，会自己重新解析整个命令行，
    # 路径里带空格 / 反斜杠时（如 D:\C code\Dateclean_test fast.exe）
    # 会被拆碎成 d:\C / code.c-tutor... / fast.exe，所以别走命令行传参
    p = os.environ.get("C_TUTOR_EXE")
    if p:
        return p
    # 其次用 gdb 已加载的 progspace（用户手动 gdb xxx.exe 时）
    try:
        p = gdb.current_progspace().filename
        if p:
            return p
    except Exception:
        pass
    for a in sys.argv[1:]:
        if not a.startswith("-") and a != sys.argv[0] and (
                a.lower().endswith(".exe") or os.sep in a):
            return a
    return None


def load_program(path):
    """让 gdb 加载被调试程序。反斜杠换正斜杠，免得 gdb 把 \\C 当转义。"""
    if gdb.current_progspace().filename:
        return
    gdb.execute('file "' + path.replace("\\", "/") + '"')


def user_file_basenames():
    """main 所在的源文件名 = 用户代码；其余（libc 等）一律跳过。"""
    try:
        symtab, _ = gdb.decode_line("main")
        if symtab:
            return {os.path.basename(symtab.filename).replace("\\", "/")}
    except Exception:
        pass
    return set()


def sal_of(frame):
    try:
        return frame.find_sal()
    except Exception:
        return None


def is_byte_type(t):
    try:
        tt = t.strip_typedefs()
        return tt.code == gdb.TYPE_CODE_INT and tt.sizeof == 1
    except Exception:
        return False


def describe(v, depth=0):
    """把一个 gdb.Value 描述成前端能画的结构。任何读不出来的都降级成 null。"""
    try:
        t = v.type.strip_typedefs()
    except Exception:
        return None
    d = {"type": str(t)}
    # 这个值本身占多少字节（纯类型信息，不碰目标进程）
    try:
        d["bytes"] = int(t.sizeof)
    except Exception:
        d["bytes"] = None
    try:
        a = v.address
        d["addr"] = int(a) if a is not None else None
    except Exception:
        d["addr"] = None

    code = t.code

    if code == gdb.TYPE_CODE_REF:
        # C++ 引用：本身没有独立地址，直接展开它绑定的对象（否则只能看到一个 @0x… 地址）
        d["kind"] = "ref"
        d["value"] = ""
        try:
            d["target"] = describe(v.referenced_value(), depth + 1)
        except Exception:
            d["target"] = None      # 引用还没初始化时会读不到，正常
        return d

    if code == gdb.TYPE_CODE_PTR:
        try:
            pv = int(v)
        except Exception:
            pv = None
        d["kind"] = "ptr"
        d["ptr"] = pv
        d["value"] = ("0x%x" % pv) if pv else "NULL"
        d["target"] = None
        if pv and depth < MAX_DEPTH:
            # char* 读整串，比 referenced_value 拿一个字符有用得多
            try:
                if is_byte_type(t.target()):
                    d["string"] = v.string()
            except Exception:
                pass
            try:
                d["target"] = describe(v.referenced_value(), depth + 1)
            except Exception:
                d["target"] = None
        return d

    if code == gdb.TYPE_CODE_ARRAY:
        d["kind"] = "array"
        # char[N] 当字符串看，比逐元素列出 '\000' 有用得多
        try:
            if is_byte_type(t.target()):
                n = 0
                try:
                    n = t.sizeof // t.target().sizeof
                except Exception:
                    n = 0
                d["size"] = n
                raw = []
                for i in range(min(n, MAX_STR_BYTES)):
                    try:
                        raw.append(int(v[i]) & 0xff)
                    except Exception:
                        break
                if raw and 0 not in raw:
                    # 整个数组都是可见字符 → 没有终止符，printf/strlen 会读飞
                    d["unterminated"] = True
                    d["string"] = ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw)
                else:
                    try:
                        d["string"] = v.string()
                    except Exception:
                        # 没初始化 / 不是合法 C 字符串时 string() 会抛异常，
                        # 给个空串兜底，前端就不会退化成逐字节列表
                        d["string"] = ''
        except Exception:
            pass
        elems = []
        try:
            n = t.sizeof // t.target().sizeof
        except Exception:
            n = 0
        for i in range(min(n, MAX_ELEMS)):
            try:
                elems.append(describe(v[i], depth + 1))
            except Exception:
                elems.append(None)
        d["items"] = elems
        d["count"] = n
        return d

    if code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
        d["kind"] = "struct"
        members = []
        try:
            fields = t.fields()
        except Exception:
            fields = []
        for f in fields[:MAX_MEMBERS]:
            if not hasattr(f, "bitpos"):
                continue
            try:
                members.append({"name": f.name, "v": describe(v[f.name], depth + 1)})
            except Exception:
                pass
        d["members"] = members
        if not members:
            d["value"] = str(v)[:60]
        return d

    if code in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_FLT, gdb.TYPE_CODE_BOOL,
                gdb.TYPE_CODE_CHAR, gdb.TYPE_CODE_ENUM):
        d["kind"] = "scalar"
        d["value"] = str(v)
        return d

    d["kind"] = "other"
    d["value"] = " ".join(str(v).split())[:60]
    return d


def local_names(frame):
    """取某一帧的局部变量名。

    不能用 gdb.execute("info locals") —— 它只看当前选中的帧，
    传进来的 frame 一被忽略，非栈顶帧（比如 main 里调用 dateclean 时的 main 帧）
    就会读到栈顶那帧的变量名，read_var 全部失败、变成一串空帧。
    """
    names, seen = [], set()
    try:
        b = frame.block()
    except Exception:
        return names
    while b is not None:
        try:
            for sym in b:
                try:
                    if not (sym.is_argument or sym.is_variable):
                        continue
                    n = sym.name
                    if n and n not in seen:
                        seen.add(n)
                        names.append(n)
                except Exception:
                    pass
        except Exception:
            pass
        if b.function is not None:
            break
        b = b.superblock
    return names


# ── 动态检测 ──────────────────────────────────────────────────

IDX_RE = re.compile(r'\b([A-Za-z_]\w*)\s*\[\s*([^\[\]{}]+?)\s*\]')
# 声明行（int arr[4] = {...}）里的方括号是长度不是下标，别当访问
DECL_BEFORE_RE = re.compile(
    r'\b(?:char|short|int|long|float|double|unsigned|signed|void|'
    r'struct\s+\w+|union\s+\w+|\w+_t)\s+\*?\s*$')


def check_array_index(frame, line_no, src_lines, step_i):
    """对当前行的 `name[expr]` 逐个求下标，跟数组真实长度比。"""
    if not line_no or line_no > len(src_lines):
        return
    text = re.sub(r'//.*', '', src_lines[line_no - 1])
    for m in IDX_RE.finditer(text):
        name, expr = m.group(1), m.group(2)
        if DECL_BEFORE_RE.search(text[:m.start()]):
            continue
        # 带副作用或跨语句的表达式不 eval，免得改掉程序状态
        if any(s in expr for s in ('++', '--', '=', ',')):
            continue
        try:
            v = frame.read_var(name)
            t = v.type.strip_typedefs()
            if t.code != gdb.TYPE_CODE_ARRAY:
                continue
            n = t.sizeof // t.target().sizeof
            idx = int(gdb.parse_and_eval(expr))
        except Exception:
            continue
        if idx < 0 or idx >= n:
            add_finding(
                "array_oob", "error", step_i, line_no,
                "%s 只有 %d 个元素（合法下标 0..%d），这一行访问 %s[%s]，下标 = %d"
                % (name, n, n - 1, name, expr, idx))


def current_stop_signal():
    """gdb 因信号停下时不抛 Python 异常，只能从 info program 的输出里读。"""
    try:
        txt = gdb.execute("info program", to_string=True)
    except Exception:
        return None
    m = re.search(r'stopped with signal ([A-Z0-9]+)', txt)
    return m.group(1) if m else None


def snapshot(user_files, steps, base_rsp=None):
    frames = []
    f = gdb.newest_frame()
    while f is not None:
        sal = sal_of(f)
        base = (os.path.basename(sal.symtab.filename).replace("\\", "/")
                if sal and sal.symtab else None)
        entry = {"func": f.name(), "line": getattr(sal, "line", None) if sal else None,
                 "file": base, "user": base in user_files, "vars": [], "bytes": 0}
        if base in user_files:
            for name in local_names(f):
                try:
                    d = describe(f.read_var(name))
                except Exception:
                    continue
                if d is None:
                    continue
                d["name"] = name
                entry["vars"].append(d)
                if d.get("bytes"):
                    entry["bytes"] += d["bytes"]
                if d.get("unterminated"):
                    add_finding(
                        "string_unterminated", "error", len(steps), entry["line"],
                        "%s（%s）里有 %d 个可见字符、一个 '\\0' 都没有，"
                        "printf/strlen/strcpy 会一路读到数组外面"
                        % (name, d.get("type", ""), d.get("size", 0)),
                        key=(name, "unterminated"))
        frames.append(entry)
        f = f.older()

    top = frames[0] if frames else {}
    vars_bytes = sum((fr.get("bytes") or 0) for fr in frames)
    stack_depth = None
    if base_rsp is not None:
        try:
            stack_depth = base_rsp - int(gdb.parse_and_eval("$rsp"))
            if stack_depth < 0:
                stack_depth = 0
        except Exception:
            stack_depth = None
    steps.append({
        "i": len(steps),
        "line": top.get("line"),
        "file": top.get("file"),
        "func": top.get("func"),
        "frames": frames,
        "mem": {"vars": vars_bytes, "stack": stack_depth},
    })


def read_source(main_symtab, exe, user_files):
    candidates = []
    if main_symtab is not None:
        try:
            candidates.append(main_symtab.fullname())
        except Exception:
            pass
        candidates.append(main_symtab.filename)
        candidates.append(os.path.join(os.path.dirname(exe),
                                       os.path.basename(main_symtab.filename)))
        candidates.append(os.path.join(os.getcwd(),
                                       os.path.basename(main_symtab.filename)))
    for fn in user_files:
        candidates.append(os.path.join(os.path.dirname(exe), fn))
    for c in candidates:
        if c and os.path.exists(c):
            with open(c, "r", encoding="utf-8", errors="replace") as fp:
                return fp.read(), os.path.basename(c)
    return "", ""


def main():
    exe = program_path()
    if not exe:
        print("TRACE_FAIL: no program path")
        return
    exe = os.path.abspath(exe)
    try:
        load_program(exe)
    except Exception as e:
        print("TRACE_FAIL: cannot load program: %s" % e)
        return

    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("set print pretty off")
    gdb.execute("break main")
    gdb.execute("run")

    # run 之后停在 main 的第一行，此刻的 symtab 就是用户源文件。
    # （不用 decode_line：它在某些 gdb 上返回空，会让整份 trace 只录到一步）
    user_files = set()
    main_symtab = None
    sal = sal_of(gdb.selected_frame())
    if sal and sal.symtab:
        main_symtab = sal.symtab
        user_files.add(os.path.basename(main_symtab.filename.replace("\\", "/")))
    else:
        user_files = user_file_basenames()

    # 源码要提前读：越界检测需要当前行的表达式文本
    src, src_name = read_source(main_symtab, exe, user_files)
    src_lines = src.split("\n")

    # main 入口的栈顶指针：之后 $rsp 与它的差就是当前用掉的栈深度
    try:
        base_rsp = int(gdb.parse_and_eval("$rsp"))
    except Exception:
        base_rsp = None

    steps = []
    guard = 0
    while guard < MAX_STEPS:
        guard += 1
        try:
            if gdb.selected_inferior().pid == 0:
                break
        except Exception:
            break
        snapshot(user_files, steps, base_rsp)
        # 进度：扩展读这一行在 Output 里显示「已录 N 步」，避免大程序看着像卡死
        if guard % 100 == 0:
            try:
                print("STEP %d" % guard, flush=True)
            except Exception:
                pass
        try:
            check_array_index(gdb.selected_frame(), steps[-1].get("line"),
                              src_lines, len(steps) - 1)
        except Exception:
            pass
        try:
            fr = gdb.selected_frame()
            sal = sal_of(fr)
            base = (os.path.basename(sal.symtab.filename).replace("\\", "/")
                    if sal and sal.symtab else None)
            # 进到 libc 里就 finish 回来，避免 printf 内部刷屏；
            # 最外层帧不能 finish，退回单步
            if base in user_files or fr.older() is None:
                gdb.execute("step")
            else:
                gdb.execute("finish")
        except gdb.error as exc:
            msg = str(exc)
            if "SIGSEGV" in msg or "Segmentation" in msg:
                # 崩了：把崩溃现场也录一步，否则时间轴停在崩之前那行
                crash_line = None
                try:
                    fr = gdb.selected_frame()
                    crash_line = getattr(sal_of(fr), "line", None)
                    snapshot(user_files, steps, base_rsp)
                except Exception:
                    pass
                add_finding(
                    "null_deref", "error", max(0, len(steps) - 1), crash_line,
                    "程序在第 %s 行收到 SIGSEGV（段错误）：%s"
                    % (crash_line if crash_line else "?", msg.strip()))
            else:
                print("TRACE_STEP_ERROR: %s" % msg)
            break

        # gdb 撞上信号时只是停下，并不抛异常；必须主动查 stop reason
        sig = current_stop_signal()
        if sig and sig.startswith("SIG") and sig != "SIGTRAP":
            crash_line = None
            try:
                fr2 = gdb.selected_frame()
                crash_line = getattr(sal_of(fr2), "line", None)
                snapshot(user_files, steps, base_rsp)   # 把崩溃现场也录进去
            except Exception:
                pass
            add_finding(
                "null_deref" if sig == "SIGSEGV" else "crash", "error",
                max(0, len(steps) - 1), crash_line,
                "程序在第 %s 行收到 %s，执行被中断" % (crash_line or "?", sig))
            break

    basename = os.path.splitext(os.path.basename(exe))[0]
    trace = {"program": os.path.basename(exe), "file": src_name,
             "source": src, "steps": steps, "findings": FINDINGS}

    # 两份都写：exe 目录给插件读，当前目录（= 源码目录）给双击 preview.html 用
    dirs = []
    for d in (os.path.dirname(exe), os.getcwd()):
        if d and d not in dirs:
            dirs.append(d)
    for d in dirs:
        with open(os.path.join(d, basename + ".trace.json"), "w", encoding="utf-8") as fp:
            json.dump(trace, fp, ensure_ascii=False, indent=1)
        with open(os.path.join(d, "trace.js"), "w", encoding="utf-8") as fp:
            fp.write("window.TRACE = ")
            json.dump(trace, fp, ensure_ascii=False)
            fp.write(";\n")

    print("TRACE_OK steps=%d findings=%d json=%s"
          % (len(steps), len(FINDINGS), os.path.join(dirs[0], basename + ".trace.json")))


main()
