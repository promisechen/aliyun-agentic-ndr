# 阿里云 NDR Skill for OpenClaw
# 重要声明：本skill纯属个人爱好，利用业余时间实现了一些能力，避免出现问题，不建议用于生产

阿里云 NDR（网络检测与响应）Skill，基于 OpenClaw 框架，提供从阿里云 SLS 查询 NDR 日志数据、调用 NDR OpenAPI 查询资产风险和 PCAP 报文留存的能力，并提供本地 DPI 分析工具（抓包 + 进程关联 + tshark 深度包检测）。

## 功能特性

**MCP 工具：**

- `query_ndr_alert_logs` — 查询 NDR 告警日志（log_type = ndr_attack_log），支持自定义 SQL 和时间范围
- `query_ndr_protocol_logs` — 查询 NDR 协议日志（log_type = ndr_proto_log），支持自定义 SQL 和时间范围

**工具脚本：**

- `sls_query.py` — SLS 日志查询（告警日志、协议日志）
- `ndr_api.py` — NDR API 调用（高危服务行为查询）
- `pcap_analysis.py` — PCAP 报文留存与下载（基于五元组/BPF 创建下载任务、自动下载）
- `pcap_stream_analyzer.py` — PCAP 流分析（离线分析 PCAP 文件，类似 Wireshark 流追踪）
- `dpi_simple.py` — 本地 DPI 分析（抓包 + 进程关联 + tshark 深度解析，输出 by_process/by_host/by_sni/by_ja3）

**提示词工作流：**

- **告警研判（Alert Analysis）** — 指导 Agent 查询告警日志，逐条分析攻击类型、严重程度、攻击方向，输出结构化研判结论和处置建议
- **实例画像（Instance Profiling）** — 指导 Agent 查询协议日志，按目标 IP + 端口聚合，推测服务类型，输出实例画像报告
- **PCAP 报文分析** — 下载并分析 PCAP 文件，识别协议和可疑 payload
- **本地 DPI 分析** — 对本机流量进行深度包检测，识别进程行为和 TLS 指纹

## 快速开始

### 1. 获取项目

```bash
git clone <repo-url>
cd aliyun-agentic-ndr
```

### 2. 安装依赖

```bash
pip install -r requirements.txt
```

### 3. 配置 SLS 鉴权信息

复制配置模板并填入你的阿里云 AK/SK：

```bash
cp config/sls-config.example.json config/sls-config.json
```

编辑 `config/sls-config.json`：

```json
{
    "access_key_id": "你的 AccessKey ID",
    "access_key_secret": "你的 AccessKey Secret"
}
```

启动时系统会自动探测可用的 SLS Project 和 Endpoint，logstore 固定为 `cloudfirewall-logstore`。

### 4. CLI 使用

脚本提供 CLI 入口，可直接通过命令行调用：

```bash
# 列出可用工具
python3 scripts/ndr_query.py list_tools

# 查询告警日志（默认最近 1 小时）
python3 scripts/ndr_query.py query_alert_logs

# 带自定义 SQL 查询告警日志
python3 scripts/ndr_query.py query_alert_logs --sql "vul_level : 2"

# 查询协议日志
python3 scripts/ndr_query.py query_protocol_logs

# 指定时间范围
python3 scripts/ndr_query.py query_protocol_logs --from_time 1700000000 --to_time 1700003600
```

所有命令输出 JSON 格式。

### 5. 本地 DPI 分析

```bash
# 开始采集
python3 scripts/dpi_simple.py start

# 停止采集并分析
python3 scripts/dpi_simple.py stop
```

DPI 分析输出（`test_report/时间戳/output/`）：
- `flows.json` — 所有流数据（含 l7_proto/five_tuple/dpi/payload_preview）
- `by_process.json` — 进程维度（四层：进程→方向→端点→连接）
- `by_host.json` — HTTP Host 维度（含 service_type/url/UA/samples）
- `by_sni.json` — TLS SNI 维度（含证书/TLS版本/JA3分组）
- `by_ja3.json` — JA3 指纹维度（进程 × SNI 交叉统计）
- `report.json` — 全局摘要（inbound 服务端视角 + outbound 客户端视角）

### 6. 在 OpenClaw 中使用

将 `aliyun-agentic-ndr` 目录作为 Skill 加载到 OpenClaw Agent 中，Agent 会通过 Bash 工具调用 CLI 入口执行查询。详见 `SKILL.md`。

## 配置说明

### 配置文件

默认从 `config/sls-config.json` 读取配置，必填字段：

| 字段 | 说明 |
|------|------|
| `access_key_id` | 阿里云 AccessKey ID |
| `access_key_secret` | 阿里云 AccessKey Secret |

系统启动时会自动探测以 `cloudfirewall-project` 开头的 SLS Project，并从 Project 名称中推导出对应的 Endpoint。Logstore 固定为 `cloudfirewall-logstore`。

### 环境变量备选

当配置文件不存在时，自动从环境变量读取 AK/SK：

```bash
export ALIBABA_CLOUD_ACCESS_KEY_ID="你的 AccessKey ID"
export ALIBABA_CLOUD_ACCESS_KEY_SECRET="你的 AccessKey Secret"
```

Project 和 Endpoint 仍然由系统自动探测。

## 使用示例

### 查询告警日志

```python
from scripts.ndr_query import query_alert_logs

# 默认查询最近 1 小时的告警日志
result = query_alert_logs()

# 自定义 SQL 查询
result = query_alert_logs(
    sql="* | SELECT attacker_ip, victim_ip, attack_type, vul_level FROM log WHERE log_type = 'ndr_attack_log' ORDER BY __time__ DESC LIMIT 50"
)

# 指定时间范围（Unix 时间戳）
result = query_alert_logs(from_time=1700000000, to_time=1700003600)
```

### 查询协议日志

```python
from scripts.ndr_query import query_protocol_logs

# 默认查询最近 1 小时的协议日志
result = query_protocol_logs()

# 自定义 SQL 查询
result = query_protocol_logs(
    sql="* | SELECT dst_ip, dst_port, l7_protocol, request_uri FROM log WHERE log_type = 'ndr_proto_log' ORDER BY __time__ DESC LIMIT 100"
)
```

### 扫描模式查询未索引字段

HTTP 协议日志中 `request_header`、`request_body`、`response_header`、`response_info` 以及其他协议日志中 `req_trans_data`、`resp_trans_data` 是重要的分析字段，但未建立索引，需使用扫描模式查询：

```bash
# 查询 HTTP 协议的请求/响应详情
python3 scripts/ndr_query.py query_protocol_logs \
  --sql "* and l7_protocol : HTTP | set session mode=scan; select request_header, request_body, response_header, response_info, src_ip, dst_ip"

# 查询非 HTTP 协议的传输数据
python3 scripts/ndr_query.py query_protocol_logs \
  --sql "* and l7_protocol : NTP | set session mode=scan; select req_trans_data, resp_trans_data, src_ip, dst_ip"

# 查询告警日志的攻击载荷
python3 scripts/ndr_query.py query_alert_logs \
  --sql "* | set session mode=scan; select req_trans_data, resp_trans_data, attacker_ip, victim_ip"
```

### 返回格式

成功时：

```json
{"status": "success", "data": [...], "count": 42}
```

失败时：

```json
{"status": "error", "message": "错误描述信息"}
```

## 测试

```bash
pytest tests/
```

## License

MIT
