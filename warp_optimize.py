#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WARP Endpoint 优选器（mihomo 版）

做什么
  用真实 WireGuard 握手测 Cloudflare WARP 各个 endpoint 的延迟，
  挑出当前最快的一批，输出可直接贴进 Clash/mihomo 配置的 proxy 段。

为什么要单独做
  CloudflareSpeedTest 那类工具测的是 443 端口的 HTTP 延迟，跟 WARP 的
  2408 端口 UDP 隧道通不通、快不快是两回事。只有真的握手一次，数字才算数。

段池会自动长大
  脚本维护 pool.json，记录每个 /24 网段的历史命中率：
    active  最近有可用 IP        → 多抽样
    cold    最近没有、但还没判死  → 少抽样
    dead    连续多次全灭         → 保底抽 2 个，只探不复抽
  另外每轮会从「还没登记过的邻近网段」里随机探几个，一旦探到可用 IP，
  自动登记进池子。所以段池会自己发现新段、自己淘汰死段，不用手改。

不碰你的主配置
  测试实例跑在独立端口 + 独立工作目录 + 独立 WARP 身份，
  和 Clash Verge 正在用的实例完全隔离。

用法
  python3 warp_optimize.py               # 跑一轮，输出到 out/
  python3 warp_optimize.py --top 5       # 只保留最快 5 个
  python3 warp_optimize.py --dry-run     # 只打印候选，不测
  python3 warp_optimize.py --reset-pool  # 清空段池重新学习
"""

import argparse
import json
import os
import random
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
POOL_FILE = HERE / "pool.json"
OUT_DIR = HERE / "out"
WORK_DIR = HERE / ".work"

MIHOMO = "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"
WGCF = "/opt/homebrew/bin/wgcf"

# ---- 初始段池：社区长期在用的 WARP 入口网段 ----
SEED_CIDRS = [
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "162.159.204.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
]

# ---- 探索范围：还没登记过的邻近网段，每轮随机探几个 ----
EXPLORE_RANGES = [
    ("162.159", range(196, 231)),
    ("188.114", range(100, 131)),
]

PROBE_URL = "http://cp.cloudflare.com/generate_204"

# 你的 Clash Verge 配置目录，用来抠出真实 WARP 身份
CLASH_PROFILE_DIR = Path.home() / (
    "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles")


def now_iso():
    return datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


def log(msg):
    line = f"[{datetime.now().strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(OUT_DIR / "run.log", "a", encoding="utf-8") as f:
        f.write(line + "\n")


# ---------------------------------------------------------------- 身份

def read_profile(path: Path) -> dict:
    """从 wgcf-profile.conf 里抠出私钥、公钥、地址"""
    txt = path.read_text(encoding="utf-8", errors="ignore")
    vals = {}
    for line in txt.splitlines():
        line = line.strip()
        if not line or line.startswith("[") or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        vals.setdefault(k.strip(), []).append(v.strip())

    if "PrivateKey" not in vals or "PublicKey" not in vals:
        raise SystemExit(f"读不懂 {path}：缺 PrivateKey / PublicKey")

    # Address 可能一行写多个（"172.16.0.2/32, 2606:...:9cfa/128"），先按逗号拆开
    addrs = []
    for chunk in vals.get("Address", []):
        addrs += [a.strip() for a in chunk.split(",") if a.strip()]
    v4 = next((a for a in addrs if ":" not in a), "")
    v6 = next((a for a in addrs if ":" in a), "")
    if not v4:
        raise SystemExit(f"读不懂 {path}：Address 里找不到 IPv4 地址")
    return {
        "private_key": vals["PrivateKey"][0],
        "public_key": vals["PublicKey"][0],
        "ip": v4.split("/")[0],
        "ipv6": v6.split("/")[0],
    }


def read_identity_from_clash(path: Path) -> dict | None:
    """从一份 Clash 配置里抠出第一组 wireguard 身份（真身份，不是测试身份）"""
    try:
        txt = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return None

    blocks, cur = [], None
    for raw in txt.splitlines():
        st = raw.strip()
        if st.startswith("- name:"):
            if cur:
                blocks.append(cur)
            cur = {"name": st.split(":", 1)[1].strip()}
            continue
        if cur is not None and ":" in st and not st.startswith("#"):
            k, v = st.split(":", 1)
            cur[k.strip()] = v.strip().strip("'\"")
    if cur:
        blocks.append(cur)

    wg = [b for b in blocks
          if b.get("type") == "wireguard" and b.get("private-key") and b.get("ip")]
    if not wg:
        return None
    first = wg[0]
    return {"private_key": first["private-key"],
            "public_key": first.get("public-key", ""),
            "ip": first["ip"],
            "ipv6": first.get("ipv6", ""),
            "source_name": first.get("name", "?"),
            # 现有节点的 server 全部带上，做对照基准
            "servers": [b["server"] for b in wg if b.get("server")]}


def find_identity_from_clash() -> dict | None:
    """在 Clash Verge 的 profiles 里找最近改过的、带 wireguard 节点的那份"""
    if not CLASH_PROFILE_DIR.is_dir():
        return None
    cands = []
    for p in CLASH_PROFILE_DIR.glob("*.yaml"):
        try:
            if "type: wireguard" in p.read_text(encoding="utf-8", errors="ignore"):
                cands.append(p)
        except Exception:
            continue
    for p in sorted(cands, key=lambda x: x.stat().st_mtime, reverse=True):
        ident = read_identity_from_clash(p)
        if ident:
            log(f"从主配置读到真身份：{p.name}（节点 {ident['source_name']}）")
            return ident
    return None


def ensure_identity(explicit: str | None) -> dict:
    """拿一个测试身份。优先复用已有的，没有就现注册一个。"""
    if explicit:
        p = Path(explicit).expanduser()
        if not p.exists():
            raise SystemExit(f"指定的 profile 不存在：{p}")
        return read_profile(p)

    # 正被 Clash Verge 主实例占着的身份不能拿来测，同身份第二个连接会被踢
    occ = find_identity_from_clash()
    occupied_key = occ["private_key"] if occ else None
    if occupied_key:
        log(f"已识别正在使用的身份（{occ.get('source_name', '?')}），测速时会避开")

    # 复用之前测试留下的身份（放在 .work/identity 下的会被优先用到）
    for cand in [
        WORK_DIR / "identity" / "wgcf-profile.conf",
    ]:
        if cand.exists():
            prof = read_profile(cand)
            if occupied_key and prof["private_key"] == occupied_key:
                log(f"{cand} 用的是正在占用的身份，跳过")
                continue
            log(f"复用测试身份：{cand}")
            return prof

    # 没有就注册一个新的
    ident_dir = WORK_DIR / "identity"
    ident_dir.mkdir(parents=True, exist_ok=True)
    log("没有可复用的测试身份，用 wgcf 新注册一个（不影响你正在用的账号）")
    env = dict(os.environ, WGCF_HOME=str(ident_dir))
    r = subprocess.run([WGCF, "register", "--accept-tos"], cwd=ident_dir, env=env,
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"wgcf register 失败：{r.stderr.strip()[:400]}")
    r = subprocess.run([WGCF, "generate"], cwd=ident_dir, env=env,
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"wgcf generate 失败：{r.stderr.strip()[:400]}")
    prof = read_profile(ident_dir / "wgcf-profile.conf")
    log(f"新身份注册完成，Address={prof['ip']}")
    return prof


# ---------------------------------------------------------------- 段池

def new_pool() -> dict:
    return {
        "version": 1,
        "updated": now_iso(),
        "note": "每个 /24 的历史命中情况，脚本自动维护",
        "cidrs": {
            c: {"status": "cold", "probes": 0, "success": 0,
                "best_rtt": None, "consecutive_zero": 0,
                "last_probe": None, "last_success": None}
            for c in SEED_CIDRS
        },
    }


def load_pool(reset: bool) -> dict:
    if reset or not POOL_FILE.exists():
        pool = new_pool()
        save_pool(pool)
        return pool
    try:
        pool = json.loads(POOL_FILE.read_text(encoding="utf-8"))
        pool.setdefault("cidrs", {})
        for c in SEED_CIDRS:                       # 种子段兜底补回
            pool["cidrs"].setdefault(c, {
                "status": "cold", "probes": 0, "success": 0,
                "best_rtt": None, "consecutive_zero": 0,
                "last_probe": None, "last_success": None})
        return pool
    except Exception as e:
        log(f"pool.json 读坏了（{e}），重建")
        pool = new_pool()
        save_pool(pool)
        return pool


def save_pool(pool: dict):
    pool["updated"] = now_iso()
    POOL_FILE.write_text(json.dumps(pool, ensure_ascii=False, indent=2), encoding="utf-8")


def sample_ips(cidr: str, n: int, rnd: random.Random) -> list[str]:
    """在一个 /24 里抽 n 个主机地址，固定包含 .1 作基准

    CF 的 WARP 入口经常是每段 .1 可用、其余零星可用，纯随机抽很容易
    把已知能用的 .1 漏掉，那样结果没法跟现状对照。
    """
    base = cidr.split("/")[0].rsplit(".", 1)[0]
    picks = rnd.sample(range(2, 255), min(max(n - 1, 0), 253))
    return [f"{base}.1"] + [f"{base}.{h}" for h in picks]


def plan_candidates(pool: dict, args) -> list[dict]:
    """按段池状态分配抽样配额，返回 [{ip, cidr}]"""
    rnd = random.Random(args.seed)
    plan = []
    for cidr, st in pool["cidrs"].items():
        status = st.get("status", "cold")
        n = {"active": args.sample_active,
             "cold": args.sample_cold,
             "dead": args.sample_dead}.get(status, args.sample_cold)
        for ip in sample_ips(cidr, n, rnd):
            plan.append({"ip": ip, "cidr": cidr, "known": True})

    # 探索：从没登记过的邻近 /24 里随机挑几个，各探 3 个
    known = set(pool["cidrs"])
    unexplored = [f"{base}.{o}.0/24"
                  for base, rng in EXPLORE_RANGES
                  for o in rng
                  if f"{base}.{o}.0/24" not in known]
    rnd.shuffle(unexplored)
    for cidr in unexplored[:args.explore]:
        for ip in sample_ips(cidr, 3, rnd):
            plan.append({"ip": ip, "cidr": cidr, "known": False})

    # 裁剪：段池越长候选越多，一轮会越跑越慢，卡个上限
    explore_part = [p for p in plan if not p["known"]]
    known_part = [p for p in plan if p["known"]]
    rnd.shuffle(known_part)
    keep = max(args.max_probe - len(explore_part), 10)
    plan = known_part[:keep] + explore_part

    rnd.shuffle(plan)
    return plan


# ---------------------------------------------------------------- mihomo

def node_name(ip: str) -> str:
    return "ep_" + ip.replace(".", "_")


def build_config(plan: list[dict], prof: dict, mixed_port: int, ctl_port: int) -> str:
    head = f"""mixed-port: {mixed_port}
allow-lan: false
mode: rule
log-level: warning
external-controller: 127.0.0.1:{ctl_port}
dns:
  enable: false
proxies:
"""
    body = []
    names = []
    for item in plan:
        ip = item["ip"]
        name = node_name(ip)
        names.append(name)
        body.append(f"""- name: {name}
  type: wireguard
  server: {ip}
  port: 2408
  ip: {prof['ip']}
  private-key: {prof['private_key']}
  public-key: {prof['public_key']}
  allowed-ips:
  - 0.0.0.0/0
  - ::/0
  udp: true
  mtu: 1280
  remote-dns-resolve: true
  dns:
  - 1.1.1.1
  - 1.0.0.1
""")
    tail = ["proxy-groups:", "- name: probe", "  type: select", "  proxies:"]
    tail += [f"  - {n}" for n in names]
    tail += ["rules:", "- MATCH,DIRECT", ""]
    return head + "".join(body) + "\n".join(tail)


def wait_ready(ctl_port: int, timeout: float = 12.0) -> bool:
    url = f"http://127.0.0.1:{ctl_port}/version"
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.3)
    return False


def probe_delay(ctl_port: int, ip: str, timeout_ms: int) -> int | None:
    name = node_name(ip)
    url = (f"http://127.0.0.1:{ctl_port}/proxies/{urllib.parse.quote(name, safe='')}"
           f"/delay?timeout={timeout_ms}&url={urllib.parse.quote(PROBE_URL, safe='')}")
    try:
        with urllib.request.urlopen(url, timeout=timeout_ms / 1000 + 3) as r:
            data = json.loads(r.read().decode())
        d = data.get("delay")
        return int(d) if isinstance(d, int) and d > 0 else None
    except Exception:
        return None


def median(xs: list[int]) -> int:
    xs = sorted(xs)
    n = len(xs)
    return xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) // 2


def run_round(plan, prof, args) -> list[dict]:
    """起隔离实例，测完所有候选"""
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    mixed_port, ctl_port = args.mixed_port, args.ctl_port
    cfg = WORK_DIR / "probe.yaml"
    cfg.write_text(build_config(plan, prof, mixed_port, ctl_port), encoding="utf-8")

    logf = open(WORK_DIR / "mihomo.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        [MIHOMO, "-d", str(WORK_DIR), "-f", str(cfg)],
        stdout=logf, stderr=subprocess.STDOUT)
    try:
        if not wait_ready(ctl_port):
            log("mihomo 没起来，看 .work/mihomo.log")
            tail = (WORK_DIR / "mihomo.log").read_text(encoding="utf-8", errors="ignore")[-800:]
            log(tail)
            raise SystemExit(1)
        log(f"测试实例就绪（mixed {mixed_port} / ctl {ctl_port}），候选 {len(plan)} 个")

        results = {item["ip"]: {"ip": item["ip"], "cidr": item["cidr"],
                                "known": item["known"], "samples": []}
                   for item in plan}
        total = len(plan) * args.rounds
        done = 0
        lock_report = max(1, total // 10)

        def work(job):
            nonlocal done
            ip, _ = job
            d = probe_delay(ctl_port, ip, args.timeout)
            results[ip]["samples"].append(d)
            done += 1
            if done % lock_report == 0:
                log(f"进度 {done}/{total}")

        jobs = [(item["ip"], r) for item in plan for r in range(args.rounds)]
        with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
            list(ex.map(work, jobs))

        out = []
        for ip, rec in results.items():
            ok = [s for s in rec["samples"] if s]
            rec["rtt"] = median(ok) if ok else None
            rec["hits"] = f"{len(ok)}/{len(rec['samples'])}"
            out.append(rec)
        return out
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=6)
        except Exception:
            proc.kill()
        logf.close()


# ---------------------------------------------------------------- 汇总

def update_pool(pool: dict, results: list[dict]):
    """把本轮结果写回段池，并决定每段的新状态"""
    by_cidr = {}
    for r in results:
        by_cidr.setdefault(r["cidr"], []).append(r)

    discovered = []
    for cidr, recs in by_cidr.items():
        st = pool["cidrs"].get(cidr)
        if st is None:
            st = {"status": "cold", "probes": 0, "success": 0,
                  "best_rtt": None, "consecutive_zero": 0,
                  "last_probe": None, "last_success": None}
            pool["cidrs"][cidr] = st

        success = sum(1 for r in recs if r["rtt"])
        st["probes"] += len(recs)
        st["success"] += success
        st["last_probe"] = now_iso()
        if success:
            best = min(r["rtt"] for r in recs if r["rtt"])
            st["best_rtt"] = best if st["best_rtt"] is None else min(st["best_rtt"], best)
            st["last_success"] = now_iso()
            st["consecutive_zero"] = 0
            st["status"] = "active"
            if not recs[0].get("known", True):
                discovered.append(cidr)
        else:
            st["consecutive_zero"] = st.get("consecutive_zero", 0) + 1
            st["status"] = "dead" if st["consecutive_zero"] >= 3 else "cold"

    if discovered:
        log("新发现可用网段（已自动登记）：" + ", ".join(discovered))
    dead = [c for c, s in pool["cidrs"].items() if s.get("status") == "dead"]
    if dead:
        log("本轮判定为 dead 的段：" + ", ".join(dead))


def write_outputs(pool: dict, results: list[dict], prof: dict, out_ident: dict | None, args):
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    usable = sorted([r for r in results if r["rtt"]], key=lambda r: r["rtt"])
    best = usable[:args.top]

    # 1) 可直接贴进配置的 proxy 段
    lines = ["# 由 warp_optimize.py 生成",
             f"# 时间：{now_iso()}   实测可用 {len(usable)}/{len(results)}",
             "#",
             "# ⚠️ 这里的 private-key / ip / ipv6 是【测试身份】的，直接贴进来会把你现在",
             "#    那个跑得快的老身份替换掉。正确用法只有两种：",
             "#    ① 只抄 server：把你现有节点的 server 改成下面某个 IP，其余字段一个字不动",
             "#    ② 想连测试身份：把 private-key / ip / ipv6 换成你自己的三行",
             "#",
             "# 纯 endpoint 列表见同目录 endpoints.txt",
             "proxies:"]
    for i, r in enumerate(best, 1):
        lines.append(f"""- name: warp-best{i}
  type: wireguard
  server: {r['ip']}
  port: 2408
  ip: {prof['ip']}
  ipv6: {prof['ipv6']}
  private-key: {prof['private_key']}
  public-key: {prof['public_key']}
  allowed-ips:
  - 0.0.0.0/0
  - ::/0
  udp: true
  mtu: 1280
  remote-dns-resolve: true
  dns:
  - 1.1.1.1
  - 1.0.0.1""")
    (OUT_DIR / "best.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # 1b) 候选节点：用【你自己的真身份】，只换 server
    #     这一段才是真正能贴进主配置、让 Verge 拿真身份测出结果的
    if out_ident:
        # 现有的 server 必须全部保留：它们是「已验证对真身份可用」的基准，
        # 脚本用测试身份测不出它们能通，不能因为没筛到就丢掉
        existing = [s for s in out_ident.get("servers", []) if s]
        merged = list(dict.fromkeys(existing))
        for r in best:
            if len(merged) >= args.max_candidates:
                break
            if r["ip"] not in merged:
                merged.append(r["ip"])

        cand = ["# 用你自己的真身份生成，只换了 server —— 可直接替换主配置里的 warp1~warpN",
                f"# 身份来源：{out_ident.get('source_name', '?')}",
                f"# 生成时间：{now_iso()}",
                f"# 前 {len(existing)} 个是你现有的地址（对照基准），后面是脚本新筛出来的",
                "proxies:"]
        cnames = []
        for i, ip in enumerate(merged, 1):
            n = f"warp-cand{i}"
            cnames.append(n)
            tag = "  # 你现有的" if ip in existing else "  # 新筛出的"
            cand.append(f"""  - name: {n}{tag}
    type: wireguard
    server: {ip}
    port: 2408
    ip: {out_ident['ip']}
    ipv6: {out_ident['ipv6']}
    private-key: {out_ident['private_key']}
    public-key: {out_ident['public_key']}
    allowed-ips: ['0.0.0.0/0', '::/0']
    udp: true
    mtu: 1280
    remote-dns-resolve: true
    dns: [1.1.1.1, 1.0.0.1]""")
        cand += ["proxy-groups:",
                 "  - name: warp自动",
                 "    type: fallback",
                 f"    url: {PROBE_URL}",
                 "    interval: 300",
                 "    proxies: [" + ", ".join(cnames) + "]"]
        (OUT_DIR / "candidates.yaml").write_text("\n".join(cand) + "\n", encoding="utf-8")

    # 2) 原始结果
    raw = {
        "generated_at": now_iso(),
        "total": len(results),
        "usable": len(usable),
        "results": sorted(results, key=lambda r: (r["rtt"] is None, r["rtt"] or 99999)),
    }
    (OUT_DIR / "raw.json").write_text(json.dumps(raw, ensure_ascii=False, indent=2),
                                      encoding="utf-8")

    # 2b) 纯地址清单：只改 server 时抄这个
    ep = [f"# {now_iso()}  格式 ip:port  RTT  命中",
          f"# 用法：把你现有节点里的 server 换成下面的 IP，port 保持 2408"]
    for r in best:
        ep.append(f"{r['ip']}:2408  {r['rtt']}ms  {r['hits']}")
    (OUT_DIR / "endpoints.txt").write_text("\n".join(ep) + "\n", encoding="utf-8")

    # 3) 人看的报告
    active = sorted([c for c, s in pool["cidrs"].items() if s.get("status") == "active"])
    dead = sorted([c for c, s in pool["cidrs"].items() if s.get("status") == "dead"])
    def stability(hits: str) -> str:
        a, b = (int(x) for x in hits.split("/"))
        return "稳" if a == b else ("一般" if a * 2 >= b else "不稳")

    md = [f"# WARP Endpoint 优选报告", "",
          f"- 生成时间：{now_iso()}",
          f"- 候选：{len(results)} 个 IP，跨 {len({r['cidr'] for r in results})} 个网段",
          f"- 可用：{len(usable)} 个（{len(usable)*100//max(1,len(results))}%）",
          f"- 段池：active {len(active)} 个 / dead {len(dead)} 个 / 合计 {len(pool['cidrs'])} 个",
          "", "## 最快的几个", "",
          "| # | endpoint | RTT | 命中 | 稳定性 | 网段 |", "|---|---|---|---|---|---|"]
    for i, r in enumerate(best, 1):
        md.append(f"| {i} | `{r['ip']}:2408` | {r['rtt']}ms | {r['hits']} "
                  f"| {stability(r['hits'])} | {r['cidr']} |")
    if not best:
        md.append("| - | 本轮没有任何 endpoint 可用 | - | - | - | - |")

    md += ["", "## 网段状态", "", "| 网段 | 状态 | 本轮命中 | 累计 | 最好 RTT | 连续全灭 |",
           "|---|---|---|---|---|---|"]
    for cidr in sorted(pool["cidrs"]):
        s = pool["cidrs"][cidr]
        hit = sum(1 for r in results if r["cidr"] == cidr and r["rtt"])
        tot = sum(1 for r in results if r["cidr"] == cidr)
        md.append(f"| {cidr} | {s.get('status')} | {hit}/{tot} | {s.get('success')}/{s.get('probes')} "
                  f"| {s.get('best_rtt') or '-'} | {s.get('consecutive_zero', 0)} |")

    if dead:
        md += ["", "## 建议", "",
               "以下网段连续多轮全灭，可以不再指望：" + "、".join(f"`{d}`" for d in dead)]
    top_ip = best[0]["ip"] if best else "<从上面挑一个>"
    md += ["", "## ⚠️ 这批数字不能直接当结论", "",
           "刚才跑的时候撞到一件很关键的事：**同一个 endpoint，测试身份不通，你的真身份却能用。**",
           "",
           "具体是 `188.114.97.1`——测试身份测 2 次全灭，但你的 Clash Verge 里 warp2 就是它，",
           "显示 299ms 可用。这不是脚本错了，而是 Cloudflare 会把不同身份落到不同接入点，",
           "一个身份能握手的入口，另一个身份未必能。",
           "",
           "所以这份报告的定位是**粗筛**：把明显在链路上够不着的一大批 IP 排除掉。",
           "真正“哪个最快”，必须用你自己的身份测一遍。",
           "",
           "## 正确用法：两步走", "",
           "### 第一步（脚本已做完）", "",
           f"从 {len(results)} 个候选里筛出 {len(usable)} 个链路上够得着的，下面这几个进候选池：", ""]
    for i, r in enumerate(best, 1):
        md.append(f"{i}. `{r['ip']}:2408`（{r['rtt']}ms，{stability(r['hits'])}）")

    md += ["", "### 第二步（在你 Clash Verge 里做）", "",
           "同目录 `candidates.yaml` 已经用**你自己的真身份**（"
           + (out_ident.get("source_name", "?") if out_ident else "未找到")
           + "）生成好了候选节点，只换了 server。操作：", "",
           "1. 备份当前配置（Verge 会自动留历史，但自己再存一份更稳）",
           "2. 把主配置里 `warp1`~`warp5` 那 5 段，整段替换成 `candidates.yaml` 的 `proxies:` 内容",
           "3. 把 `warp自动` 组的 `proxies:` 一行同步换成新的名字（文件里已给好）",
           "4. 保存 → Verge 里点一次「检测」",
           "5. 哪个延迟低留哪个，其余删掉", "",
           "这样测出来的是你真实身份下的真实数字，不是估算。",
           "",
           "### 只想手动改一个的话", "",
           "把现有某个节点的 `server` 换成下面这个，身份那几行一个字都不要动：", "",
           "```yaml",
           f"  server: {top_ip}",
           "```", "",
           "## 文件说明", "",
           "- `candidates.yaml` —— 用你真身份生成的候选，**这是主产物**，贴进主配置测速用",
           "- `endpoints.txt` —— 纯 `ip:port` 清单，手工改单个节点时抄这个",
           "- `best.yaml` —— 完整节点，但带的是**测试身份私钥**，整段贴会顶掉你的快身份，仅供参考",
           "- `pool.json` —— 段池，脚本每轮自动更新，不用手改",
           "",
           "## 怎么看这个数", "",
           f"- 测试用的是**独立身份**（`{prof['ip']}`），不是你 Clash Verge 里那个正在跑的老身份。",
           "- 所以 RTT 的**绝对值**会偏大，看**排序**就好：谁比谁快才是有效信息。",
           "- 命中写的 `2/4` 表示测 4 次通了 2 次，命中率低说明这个 endpoint 不稳。",
           "- 同一个 WARP 身份不能同时连多个 endpoint，会在服务端互踢。",
           "  所以最优解通常是「1 个主 endpoint + 几个备用」，而不是同时挂 5 个。"]
    (OUT_DIR / "report.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    log(f"结果已写入 {OUT_DIR}/best.yaml、raw.json、report.md")
    if best:
        log("最快：" + "，".join(f"{r['ip']}={r['rtt']}ms" for r in best))
    else:
        log("本轮一个可用的都没有——可能是身份被限流，或者本机到 WARP 整个不通")


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="WARP endpoint 优选器")
    ap.add_argument("--top", type=int, default=5, help="最终保留几个（默认 5）")
    ap.add_argument("--max-candidates", type=int, default=10,
                    help="candidates.yaml 最多几个节点（现有地址永远保留，默认 10）")
    ap.add_argument("--max-probe", type=int, default=60,
                    help="单轮最多测几个 IP（默认 60，防止段池变大后越跑越慢）")
    ap.add_argument("--rounds", type=int, default=2, help="每个 IP 测几轮取中位数（默认 2）")
    ap.add_argument("--timeout", type=int, default=4000, help="单次探测超时毫秒（默认 4000）")
    ap.add_argument("--concurrency", type=int, default=3, help="并发数（默认 3，别调太高）")
    ap.add_argument("--sample-active", type=int, default=10, help="活跃段每段抽几个 IP")
    ap.add_argument("--sample-cold", type=int, default=5, help="冷段每段抽几个 IP")
    ap.add_argument("--sample-dead", type=int, default=2, help="死段每段抽几个 IP")
    ap.add_argument("--explore", type=int, default=2, help="每轮探几个未登记的新网段")
    ap.add_argument("--seed", type=int, default=None, help="随机种子（复现用）")
    ap.add_argument("--profile", type=str, default=None, help="指定 wgcf-profile.conf")
    ap.add_argument("--mixed-port", type=int, default=17920)
    ap.add_argument("--ctl-port", type=int, default=19120)
    ap.add_argument("--reset-pool", action="store_true", help="清空段池重新学习")
    ap.add_argument("--dry-run", action="store_true", help="只打印候选，不测")
    args = ap.parse_args()

    if not Path(MIHOMO).exists():
        raise SystemExit(f"找不到 mihomo 内核：{MIHOMO}\n请确认 Clash Verge 装在这个路径")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    log("=" * 60)
    log("WARP endpoint 优选开始")

    pool = load_pool(args.reset_pool)
    plan = plan_candidates(pool, args)
    log(f"候选 {len(plan)} 个 IP，跨 {len({p['cidr'] for p in plan})} 个网段"
        f"（其中新探段 {len({p['cidr'] for p in plan if not p['known']})} 个）")

    if args.dry_run:
        for p in plan[:200]:
            print(f"  {p['ip']:16s} {p['cidr']}  {'已登记' if p['known'] else '探索'}")
        return

    prof = ensure_identity(args.profile)
    out_ident = find_identity_from_clash()
    if not out_ident:
        log("⚠️ 没在 Clash Verge 配置里找到 WARP 身份，将跳过 candidates.yaml")
    t0 = time.time()
    results = run_round(plan, prof, args)
    update_pool(pool, results)
    save_pool(pool)
    write_outputs(pool, results, prof, out_ident, args)
    log(f"耗时 {int(time.time()-t0)}s，完事")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n中断")
        sys.exit(130)
