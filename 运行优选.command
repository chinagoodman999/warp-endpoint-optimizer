#!/bin/bash
# 双击运行 WARP endpoint 优选
cd "$(dirname "$0")" || exit 1

echo "=============================================="
echo " WARP Endpoint 优选"
echo " 大约跑 2 分钟，期间不要关窗口"
echo "=============================================="
echo

python3 warp_optimize.py --top 8

echo
echo "=============================================="
echo " 跑完了。结果在 out/ 目录："
echo "   out/candidates.yaml  ← 贴进 Clash 主配置用这个"
echo "   out/report.md        ← 想看详细说明看这个"
echo "=============================================="
echo
read -n 1 -s -r -p "按任意键关闭窗口"
echo
