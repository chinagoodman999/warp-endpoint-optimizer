# WARP Endpoint 优选器

给 Clash Verge / mihomo 的 WARP 节点找更快的接入点。用真实 WireGuard 握手测延迟，
不是拿 443 端口的 HTTP 延迟凑数——那两件事差别很大。

## 先说清楚它能干什么、不能干什么

**能**：把一百多个候选 IP 里"链路上根本够不着"的那些排掉，缩到十来个值得一试的。

**不能**：直接告诉你"哪个最快"。

原因很实在：Cloudflare 会把不同 WARP 身份落到不同接入点，一个身份能握手的入口，
另一个未必能。实测撞到过——`188.114.97.1` 用测试身份测两次全灭，可你现在用的
warp2 就是它，显示 299ms 可用。

所以流程是两步：**脚本粗筛 → 你用真身份实测**。脚本会把候选按你自己的身份
生成好（`out/candidates.yaml`），你贴进去点一次检测，哪个快一目了然。

## 怎么用

双击 `运行优选.command`，或者命令行：

```bash
python3 warp_optimize.py              # 跑一轮
python3 warp_optimize.py --top 8      # 多留几个候选
python3 warp_optimize.py --dry-run    # 只看会测哪些 IP，不实际测
python3 warp_optimize.py --reset-pool # 段池清空重学
```

一轮大约 2 分钟，测 60 个 IP、每个测 2 次。跑完看 `out/report.md`。

## 跑完之后

主产物是 `out/candidates.yaml`，里面是用**你自己身份**生成的候选节点：

1. 备份当前配置
2. 把主配置里 `warp1`~`warp5` 那 5 段换成 `candidates.yaml` 的 `proxies:` 内容
3. `warp自动` 组的 `proxies:` 一行换成新的名字（文件末尾已给好）
4. 保存，在 Verge 里点一次「检测」
5. 留最快的，其余删掉

前几个标着「你现有的」的是原样保留的对照基准，别删——不然没法比。

## 段池会自己长大

`pool.json` 记录每个 /24 的历史命中率：

| 状态 | 含义 | 抽样量 |
|---|---|---|
| `active` | 最近有可用 IP | 多抽 |
| `cold` | 最近没有，还没判死 | 少抽 |
| `dead` | 连续 3 轮全灭 | 只探 2 个 |

每轮还会从没登记过的邻近网段里随机探几个（`162.159.196-230`、`188.114.100-130`），
探到可用的自动登记进池子。所以段池自己会发现新段、自己淘汰死段，不用手改。

想知道现在哪些段还活着，看 `out/report.md` 的「网段状态」表。

## 常用参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `--top` | 5 | 报告里列几个 |
| `--max-candidates` | 10 | candidates.yaml 最多几个节点（现有地址永远保留） |
| `--max-probe` | 60 | 单轮最多测几个 IP，段池变大后靠它控时长 |
| `--rounds` | 2 | 每个 IP 测几轮取中位数，调大更准但更慢 |
| `--concurrency` | 3 | 并发数，别调太高，同身份多连会互踢 |
| `--explore` | 2 | 每轮探几个未登记的新网段 |

## 挂定时任务（可选，要稳健就每周跑一次）

段本身很稳定，变的是你到各个 IP 的可达性。所以隔段时间重跑一次有意义。

用 launchd（macOS 原生，重启后还在）。存成
`~/Library/LaunchAgents/com.example.warpopt.plist`：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.example.warpopt</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/python3</string>
    <string>/Users/你的用户名/WARP节点优选/warp_optimize.py</string>
    <string>--top</string><string>8</string>
  </array>
  <key>WorkingDirectory</key>
  <string>/Users/你的用户名/WARP节点优选</string>
  <key>StartCalendarInterval</key>
  <dict><key>Weekday</key><integer>1</integer><key>Hour</key><integer>4</integer></dict>
  <key>StandardOutPath</key>
  <string>/tmp/warpopt.out</string>
  <key>StandardErrorPath</key>
  <string>/tmp/warpopt.err</string>
</dict></plist>
```

然后 `launchctl load ~/Library/LaunchAgents/com.example.warpopt.plist`。
每周一凌晨 4 点跑一次，结果落在 `out/`。

## 它不动你的东西

测试实例是独立端口（17920）、独立工作目录（`.work/`）、独立 WARP 身份，
和 Clash Verge 正在跑的实例完全不搭界。主配置从头到尾只读不写。

唯一会碰的是身份：如果没有可复用的测试身份，会自动 `wgcf register` 注册一个新的
（放在 `.work/identity/`）。这不影响你正在用的账号。

## 文件

```
warp_optimize.py        主脚本
运行优选.command        双击跑
pool.json               段池状态，自动维护
out/report.md           人看的报告
out/candidates.yaml     ⭐ 主产物，贴进主配置用
out/endpoints.txt       纯 ip:port 清单
out/best.yaml           带测试身份的节点，仅供参考，别整段贴
out/raw.json            原始数据
```
