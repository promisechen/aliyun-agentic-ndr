#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "==> 安装 Python 依赖..."
pip install -r "$PROJECT_DIR/requirements.txt"

echo "==> 初始化配置文件..."
CONFIG_FILE="$PROJECT_DIR/config/sls-config.json"
EXAMPLE_FILE="$PROJECT_DIR/config/sls-config.example.json"

if [ ! -f "$CONFIG_FILE" ]; then
    cp "$EXAMPLE_FILE" "$CONFIG_FILE"
    echo "    已创建 config/sls-config.json（从示例文件复制）"
    echo ""
    echo "⚠️  请编辑 config/sls-config.json，填入你的 AK/SK："
    echo "    - access_key_id"
    echo "    - access_key_secret"
    echo ""
    echo "    Project 和 Endpoint 会在启动时自动探测。"
else
    echo "    config/sls-config.json 已存在，跳过"
fi

echo "==> 检查 tshark 安装（DPI 分析依赖）..."
if command -v tshark &> /dev/null; then
    echo "    tshark 已安装: $(tshark --version 2>&1 | head -1)"
else
    echo "    未找到 tshark，尝试安装..."
    if command -v apt-get &> /dev/null; then
        apt-get install -y tshark 2>/dev/null || echo "    请手动安装 tshark: apt-get install tshark"
    elif command -v yum &> /dev/null; then
        yum install -y wireshark 2>/dev/null || echo "    请手动安装 tshark: yum install wireshark"
    else
        echo "    请手动安装 tshark"
    fi
fi

echo ""
echo "✅ 安装完成！"
echo ""
echo "📁 脚本说明："
echo "   - sls_query.py      — SLS 日志查询（告警日志、协议日志）"
echo "   - ndr_api.py        — NDR API 调用（高危服务行为查询）"
echo "   - pcap_analysis.py  — PCAP 报文留存与下载（报文列表、创建任务、自动下载）"
echo "   - dpi_simple.py     — DPI 分析工具（本地抓包+进程关联+tshark DPI）"
echo "      start: 开始采集 | stop: 停止采集并分析"
echo "      输出: flows.json / by_process.json / by_host.json / by_sni.json / by_ja3.json / report.json"
echo ""
echo "📖 使用方法："
echo "   python3 scripts/sls_query.py list_tools"
echo "   python3 scripts/ndr_api.py list_tools"
echo "   python3 scripts/pcap_analysis.py list_tools"
echo "   python3 scripts/dpi_simple.py start   # 开始采集"
echo "   python3 scripts/dpi_simple.py stop    # 停止并分析"
