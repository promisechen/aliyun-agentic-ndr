---
name: aliyun-agentic-ndr
description: 阿里云 NDR 网络检测与响应技能，支持 SLS 日志查询（告警/协议）、资产风险识别、PCAP 报文留存下载（五元组/BPF 查询、自动下载）、本地抓包+进程关联+tshark DPI 分析（HTTP/TLS SNI/JA3 指纹/证书提取），输出 by_process/by_host/by_sni/by_ja3 多维度聚合 JSON
metadata: {"openclaw": {"requires": {"bins": ["python3", "tshark", "tcpdump"], "env": ["ALIBABA_CLOUD_ACCESS_KEY_ID"]}, "primaryEnv": "ALIBABA_CLOUD_ACCESS_KEY_ID"}}
---

# 阿里云 NDR 网络检测与响应技能

本技能从阿里云 SLS 查询 NDR（网络检测与响应）日志数据，并调用 NDR OpenAPI 查询资产风险信息和 PCAP 报文留存数据，帮助安全分析师完成告警研判、实例画像、资产风险分析和报文追踪。同时提供本地 DPI 分析能力，通过 tshark 对 HTTP/TLS 流量进行深度解析。

## 核心能力

- **SLS 日志查询**：告警日志、协议日志查询与扫描模式分析
- **资产风险识别**：高危端口、暴露服务查询
- **PCAP 报文留存**：基于五元组/BPF 查询报文、创建下载任务、自动下载
- **离线流分析**：PCAP 文件解析、流聚合、Payload 提取（类似 Wireshark 流追踪）
- **本地 DPI 分析**：本地抓包 + 进程关联 + tshark 深度包检测，输出多维度聚合报告
  - HTTP：提取 host/uri/所有头域/body（gzip 自动解压）
  - TLS/HTTPS：提取 SNI、JA3 指纹（手工计算）、证书信息（CN/SAN/有效期）
  - 七层协议识别：l7_proto 字段（HTTP/TLS/SSH/DNS 等）
  - 流方向标注：inbound（本机被访问）/ outbound（本机主动访问）
  - 多维度聚合输出：by_process / by_host / by_sni / by_ja3
  - 入/出方向服务画像：report.json 包含服务端视角（inbound）和客户端视角（outbound）统计

## 前置条件

1. 安装 Python 依赖：`pip install -r {baseDir}/requirements.txt`
2. 安装 tshark（DPI 分析必需）：`apt-get install tshark` 或 `yum install wireshark`
3. 配置 AK/SK（二选一）：
   - 创建 `{baseDir}/config/sls-config.json`，内容为 `{"access_key_id": "你的 AK", "access_key_secret": "你的 SK"}`
   - 或设置环境变量 `ALIBABA_CLOUD_ACCESS_KEY_ID` 和 `ALIBABA_CLOUD_ACCESS_KEY_SECRET`

SLS Project 和 Endpoint 会在首次查询时自动探测，Logstore 固定为 `cloudfirewall-logstore`。

## 脚本结构

技能包含五个独立脚本：

- **`sls_query.py`** — SLS 日志查询（告警日志、协议日志）
- **`ndr_api.py`** — NDR OpenAPI 调用（高危服务行为查询）
- **`pcap_analysis.py`** — PCAP 报文留存与下载（基于五元组创建下载任务、自动下载）
- **`pcap_stream_analyzer.py`** — PCAP 流分析工具（离线分析 PCAP 文件，提取五元组、payload）
- **`dpi_simple.py`** — DPI 分析工具简单模式（本地抓包 + 进程关联 + tshark DPI 深度解析）

## 可用命令

### SLS 日志查询（sls_query.py）

#### 查询告警日志

```bash
python3 {baseDir}/scripts/sls_query.py query_alert_logs
python3 {baseDir}/scripts/sls_query.py query_alert_logs --sql "vul_level : 2"
python3 {baseDir}/scripts/sls_query.py query_alert_logs --from_time 1700000000 --to_time 1700003600
```

#### 查询协议日志

```bash
python3 {baseDir}/scripts/sls_query.py query_protocol_logs
python3 {baseDir}/scripts/sls_query.py query_protocol_logs --sql "l7_protocol : HTTP"
python3 {baseDir}/scripts/sls_query.py query_protocol_logs --from_time 1700000000 --to_time 1700003600
```

#### 列出 SLS 工具

```bash
python3 {baseDir}/scripts/sls_query.py list_tools
```

### NDR API 调用（ndr_api.py）

#### 查询高危服务行为（资产端口风险）

```bash
python3 {baseDir}/scripts/ndr_api.py query_asset_port_risk
python3 {baseDir}/scripts/ndr_api.py query_asset_port_risk --risk_level HIGH
python3 {baseDir}/scripts/ndr_api.py query_asset_port_risk --page_size 50 --current_page 1
```

调用 NDR API `DescribeAssetPortPublicRisk` 查询暴露在公网的高危端口和服务，返回资产 IP、端口、服务名称、风险等级等信息。

#### 列出 API 工具

```bash
python3 {baseDir}/scripts/ndr_api.py list_tools
```

### PCAP 报文留存与下载（pcap_analysis.py）

基于阿里云 Agentic NDR 报文留存 OpenAPI，支持按五元组查询报文、创建 PCAP 下载任务、自动下载文件。

#### 查询报文记录列表

```bash
# 基于五元组查询
python3 {baseDir}/scripts/pcap_analysis.py list_packet_record --origin 1 --src_ip 47.92.156.39 --dst_ip 121.41.128.88 --protocol TCP

# 基于时间范围查询
python3 {baseDir}/scripts/pcap_analysis.py list_packet_record --origin 1 --from_time 1773536323 --to_time 1773536623

# 基于 BPF 过滤查询
python3 {baseDir}/scripts/pcap_analysis.py list_packet_record --origin 1 --bpf "tcp src host 47.92.156.39"
```

#### 创建 PCAP 下载任务

```bash
# 基于五元组创建任务（Query 模式）
python3 {baseDir}/scripts/pcap_analysis.py create_pcap_task --origin 1 \
  --src_ip 47.92.156.39 --dst_ip 121.41.128.88 --src_port 52138 --dst_port 443 \
  --protocol TCP --from_time 1773536323 --to_time 1773536623

# 基于 BPF 过滤创建任务
python3 {baseDir}/scripts/pcap_analysis.py create_pcap_task --origin 1 \
  --bpf "tcp src host 47.92.156.39" --from_time 1773536323 --to_time 1773536623
```

#### 获取下载链接并自动下载

```bash
# 仅获取下载链接
python3 {baseDir}/scripts/pcap_analysis.py describe_pcap_task_download_url --task_id 278

# 获取链接并立即下载（解决链接过期问题）
python3 {baseDir}/scripts/pcap_analysis.py download_pcap_file --task_id 278 --output /tmp/mypcap.pcap
```

由于下载链接有效期很短（约 60 秒），建议使用 `download_pcap_file` 命令自动获取并下载。

#### 列出 PCAP 任务

```bash
python3 {baseDir}/scripts/pcap_analysis.py list_pcap_task
python3 {baseDir}/scripts/pcap_analysis.py list_pcap_task --search_type pcapTaskId --search_value 278
```

#### 五元组查询并自动创建任务（便捷命令）

```bash
python3 {baseDir}/scripts/pcap_analysis.py query_and_create_pcap_task_by_five_tuple \
  --src_ip 47.92.156.39 --dst_ip 121.41.128.88 --protocol TCP \
  --from_time 1773536323 --to_time 1773536623
```

#### 列出所有工具

```bash
python3 {baseDir}/scripts/pcap_analysis.py list_tools
```

### PCAP 流分析工具（pcap_stream_analyzer.py）

离线分析已下载的 PCAP 文件，提取流级别信息，类似 Wireshark 流追踪功能。

#### 基本分析 - 显示所有流摘要

```bash
python3 {baseDir}/scripts/pcap_stream_analyzer.py /tmp/pcap_278_downloaded.pcap
```

输出示例：
```
=== PCAP 文件分析结果 ===
文件: /tmp/pcap_278_downloaded.pcap
总报文数: 5000
总字节数: 788581
总流数: 352
时间范围: 2026-03-15 08:58:43.008 ~ 2026-03-15 08:58:50.392
持续时间: 7.384 秒

=== 流列表 ===
[0] 121.41.128.88:443 -> 47.92.156.39:60414 (TCP) | 报文: 9, 字节: 1499, 应用: HTTPS
[1] 47.92.156.39:60454 -> 121.41.128.88:443 (TCP) | 报文: 14, 字节: 2279, 应用: HTTPS
...
```

#### 查看指定流的详细信息

```bash
# 查看流索引 1 的详情
python3 {baseDir}/scripts/pcap_stream_analyzer.py /tmp/pcap_278_downloaded.pcap -s 1

# 包含 payload 内容
python3 {baseDir}/scripts/pcap_stream_analyzer.py /tmp/pcap_278_downloaded.pcap -s 1 -p

# 只查看正向 payload
python3 {baseDir}/scripts/pcap_stream_analyzer.py /tmp/pcap_278_downloaded.pcap -s 1 -p -d forward
```

#### 保存分析结果到 JSON

```bash
python3 {baseDir}/scripts/pcap_stream_analyzer.py /tmp/pcap_278_downloaded.pcap -o analysis.json
```

#### Python API 使用

```python
from scripts.pcap_stream_analyzer import PcapStreamAnalyzer

# 创建分析器
analyzer = PcapStreamAnalyzer("/tmp/pcap_278_downloaded.pcap")

# 执行分析
result = analyzer.analyze()

# 获取流详情
stream_detail = analyzer.get_stream_details(0, include_payload=True)

# 获取 payload 重组（类似 Wireshark 流追踪）
payload = analyzer.get_stream_payload(0, direction="both")
```

### DPI 分析工具简单模式（dpi_simple.py）

本地主机网络行为分析工具，自动采集进程连接信息、抓取 PCAP 报文、通过 tshark 执行 DPI 分析并关联进程与网络流。

#### 开始采集

```bash
python3 {baseDir}/scripts/dpi_simple.py start
```

执行后将：
1. 创建带时间戳的输出目录 `test_report/YYYYMMDD_HHMMSS/`
2. 启动后台进程持续采集 `/proc/net/tcp` 等连接信息（10ms 高频采集）
3. 启动 tcpdump 抓取网络报文
4. 所有数据实时保存到输出目录

#### 停止采集并分析

```bash
python3 {baseDir}/scripts/dpi_simple.py stop
```

执行后将：
1. 停止后台进程采集
2. 停止 tcpdump 抓包
3. 合并所有采集的连接数据
4. 调用 tshark 执行 DPI 分析：
   - **HTTP**：提取 host/uri/方法/所有请求响应头/body（gzip 自动解压）
   - **TLS/HTTPS**：提取 SNI、JA3 指纹（ClientHello 字段手工计算 MD5）、服务器证书（CN/SAN/有效期/序列号）
   - **其他协议**：按 tshark 原始 JSON 返回
5. 关联进程与网络流，标注 inbound/outbound 流方向
6. 生成多维度聚合分析报告

#### 输出文件结构

```
test_report/
└── 20260315_114921/              # 时间戳目录
    ├── all_connections.jsonl      # 持续采集的进程连接数据
    ├── capture.pcap               # PCAP 抓包文件
    ├── process_table.json         # 合并后的进程连接表
    └── output/                    # 分析结果
        ├── report.json            # 摘要报告（含 inbound/outbound 两个视角）
        ├── flows.json             # 所有流数据（含 l7_proto/five_tuple/dpi/payload_preview）
        ├── by_process.json        # 按进程聚合（四层：进程→方向→目的端点→连接详情）
        ├── by_host.json           # 按 Host 聚合（HTTP 专用两层 + 非 HTTP 简化视图，含 service_type）
        ├── by_sni.json            # 按 SNI 聚合（TLS/HTTPS 专用：SNI→JA3 分组，含证书/TLS 版本）
        ├── by_ja3.json            # 按 JA3 指纹聚合（进程 × SNI 交叉统计）
        ├── flows/                 # 单个流原始数据
        └── pcap_by_process/       # 按进程分割的 PCAP 文件
```

#### 各输出文件说明

| 文件 | 用途 | 核心字段 |
|------|------|----------|
| `flows.json` | 所有流原始数据 | five_tuple / l7_proto / flow_direction / dpi / handshake_complete / payload_preview |
| `by_process.json` | 进程维度 DPI 特征 | 进程→inbound/outbound→dst_endpoint→connections |
| `by_host.json` | HTTP Host 维度 | host / service_type(internal/external) / url / src_ips / user_agents / samples |
| `by_sni.json` | TLS SNI 维度 | sni / tls_versions / certificate / ja3_groups / handshake_complete_cnt |
| `by_ja3.json` | JA3 指纹维度 | ja3 / by_process(进程→sni交叉) / by_sni(sni→进程交叉) |
| `report.json` | 全局摘要 | inbound(服务端视角) / outbound(客户端视角) / summary_by_process |

#### report.json 结构说明

`report.json` 从两个视角统计网络活动：

**inbound（服务端视角）** — 本机对外提供的服务：
- `services`：本机被访问的 `ip:port` → 协议/host/sni/ja3 指纹/访问来源 IP/处理进程
- `src_ips`：访问者 IP 统计
- `http_hosts` / `sni_list` / `ja3_list`：各维度汇总列表

**outbound（客户端视角）** — 本机主动访问外部：
- `destinations`：访问的外部 `ip:port` → 协议/host/sni/ja3/来源进程
- `processes`：发起访问的本机进程 → 访问次数 + 目标数
- `http_hosts` / `sni_list` / `ja3_list`：各维度汇总列表

#### 使用场景

- 分析本地进程的网络行为（如 openclaw 进程做了什么）
- 排查可疑进程的网络连接
- 监控应用程序的网络通信详情
- 关联网络流与进程信息
- TLS 客户端指纹（JA3）异常检测
- 识别内部服务（inbound）与外部访问（outbound）的服务画像

### 精确过滤查询（SLS）

SLS 支持使用 `and` 组合多个字段进行精确过滤。当需要定位特定会话或特定 IP 的流量时，使用多字段组合过滤：

```bash
# 精确查询某条会话的协议日志（按源 IP、目标 IP、源端口定位）
python3 {baseDir}/scripts/sls_query.py query_protocol_logs --sql "* and dst_ip: 8.141.80.25 and src_ip: 47.237.173.240 and src_port: 46278 | select *"

# 查询某个目标 IP 的所有入向流量
python3 {baseDir}/scripts/sls_query.py query_protocol_logs --sql "* and dst_ip: 10.0.1.100 | select *"

# 查询某个攻击者 IP 的所有告警
python3 {baseDir}/scripts/sls_query.py query_alert_logs --sql "* and attacker_ip: 203.0.113.50 | select *"

# 组合精确过滤 + 扫描模式查询未索引字段
python3 {baseDir}/scripts/sls_query.py query_protocol_logs --sql "* and dst_ip: 8.141.80.25 and l7_protocol: HTTP | set session mode=scan; select request_header, response_header, response_info, src_ip, dst_port"
```

精确过滤语法要点：
- 使用 `and` 连接多个过滤条件
- 字段名和值之间用 `:` 分隔（如 `dst_ip: 8.141.80.25`）
- `| select *` 表示返回所有已索引字段
- 可与扫描模式组合使用，先精确过滤再查询未索引字段

## 重要：未索引字段与扫描模式查询

NDR 日志中有一些重要的分析字段没有建立索引，无法通过普通搜索条件查询，必须使用 SLS 扫描模式（`set session mode=scan`）。

### HTTP 协议日志的重要未索引字段

- `request_header` — HTTP 请求头（完整原始请求头）
- `request_body` — HTTP 请求体
- `response_header` — HTTP 响应头
- `response_info` — HTTP 响应体内容

这些字段对于深入分析 HTTP 流量至关重要。查询示例：

```bash
python3 {baseDir}/scripts/sls_query.py query_protocol_logs --sql "* and l7_protocol : HTTP | set session mode=scan; select request_header, request_body, response_header, response_info, src_ip, dst_ip, dst_port"
```

### 其他协议日志的重要未索引字段

- `req_trans_data` — 请求传输数据（非 HTTP 协议的原始载荷）
- `resp_trans_data` — 响应传输数据（非 HTTP 协议的原始载荷）

这些字段对于分析 DNS、NTP、SSH 等非 HTTP 协议的通信内容至关重要。查询示例：

```bash
python3 {baseDir}/scripts/sls_query.py query_protocol_logs --sql "* and l7_protocol : NTP | set session mode=scan; select req_trans_data, resp_trans_data, src_ip, dst_ip, dst_port"
```

### 告警日志的重要未索引字段

- `req_trans_data` — 攻击请求载荷原始数据
- `resp_trans_data` — 攻击响应载荷原始数据

查询示例：

```bash
python3 {baseDir}/scripts/sls_query.py query_alert_logs --sql "* | set session mode=scan; select req_trans_data, resp_trans_data, attacker_ip, victim_ip, attack_type, vul_level"
```

### 扫描模式语法说明

扫描模式查询的 `--sql` 参数格式为：`搜索条件 | set session mode=scan; select 字段列表`

- `|` 前面是搜索条件（可加 `l7_protocol : HTTP` 等过滤），系统会自动附加 `log_type` 过滤
- `|` 后面是扫描模式的 SQL 分析语句
- `set session mode=scan;` 声明使用扫描模式
- `select` 后列出需要查询的未索引字段

## 工作流一：告警研判

当用户请求进行告警研判、攻击确认、安全告警分析时，按以下步骤执行：

### 步骤 1：查询告警日志

使用 SLS 查询工具执行：

```bash
python3 {baseDir}/scripts/sls_query.py query_alert_logs
```

如果用户指定了时间范围，加上 `--from_time` 和 `--to_time` 参数。如需自定义查询条件，使用 `--sql` 参数。

### 步骤 2：判断是否存在告警

- 如果 `status` 为 `error`，报告查询失败及错误原因。
- 如果 `count` 为 0，提示：在查询的时间范围内未发现任何 NDR 告警，当前网络状态正常。
- 如果存在告警数据，继续步骤 3。

### 步骤 3：逐条分析告警

对每条告警进行攻击确认分析：

1. 严重程度：根据 `vul_level` 判断（high=高危需立即处置，medium=中危需关注，low=低危可观察）
2. 攻击类型：根据 `attack_type` 识别（Web 攻击、漏洞利用、暴力破解、恶意扫描等）
3. 攻击方向：根据 `net_connect_dir` 判断（in=入向，out=出向），结合 `attacker_ip`/`victim_ip` 和 `region_id`/`country_id`
4. 攻击结果：根据 `attack_result` 判断是否成功，结合 `request_uri` 和 `match_data` 分析载荷

### 步骤 3.5：深入载荷分析（按需）

当需要深入分析攻击载荷时（如确认攻击是否成功、分析攻击手法），使用扫描模式查询 `req_trans_data` 和 `resp_trans_data`：

```bash
python3 {baseDir}/scripts/sls_query.py query_alert_logs --sql "* | set session mode=scan; select req_trans_data, resp_trans_data, attacker_ip, victim_ip, attack_type, vul_level, alert_uuid"
```

这两个字段包含完整的请求和响应原始数据，有助于：
- 确认攻击载荷的具体内容
- 判断攻击是否真正成功（结合响应内容分析）
- 识别攻击工具和手法特征

### 步骤 4：输出结构化研判结论

以表格输出每条告警的：告警 ID、时间、严重程度、攻击类型、攻击方向、攻击者 IP、受害者 IP、攻击结果、研判结论。

### 步骤 5：给出处置建议

- 高危且攻击成功：立即隔离受害主机，排查入侵和横向移动
- 高危但攻击失败：加强防护规则，关注攻击源 IP
- 中危：持续监控，必要时加固服务
- 低危：记录并定期复查
- 同一攻击者 IP 多次攻击：建议封禁
- 同一受害者 IP 被多次攻击：重点排查该主机

---

## 工作流二：实例画像

当用户请求进行实例画像、端口服务识别、流量分析时，按以下步骤执行：

### 步骤 1：查询协议日志

使用 SLS 查询工具执行：

```bash
python3 {baseDir}/scripts/sls_query.py query_protocol_logs
```

如果用户指定了时间范围，加上 `--from_time` 和 `--to_time` 参数。

### 步骤 2：判断是否存在数据

- 如果 `status` 为 `error`，报告查询失败。
- 如果 `count` 为 0，提示：未发现协议日志数据，建议扩大时间范围。
- 如果存在数据，继续步骤 3。

### 步骤 3：按目标 IP+ 目标端口聚合

以 `dst_ip` 和 `dst_port` 为维度分组，统计每个组合的流量记录数，记录涉及的 `l4_protocol` 和 `l7_protocol`。

### 步骤 4：采样分析推测服务类型

对每个 IP+ 端口组合采样分析：

1. 基于端口号：80/443→Web，22→SSH，3306→MySQL，6379→Redis，8080→应用服务器
2. 基于协议字段：`l7_protocol` 为 HTTP 且有 `host`→Web 服务，DNS→DNS 服务
3. 基于请求特征：分析 `request_uri`、`http_user_agent`、`request_method` 分布

### 步骤 4.5：深入协议内容分析（按需）

当需要深入分析协议通信内容时，使用扫描模式查询未索引字段：

对于 HTTP 协议，查询 `request_header`、`request_body`、`response_header`、`response_info`：

```bash
python3 {baseDir}/scripts/sls_query.py query_protocol_logs --sql "* and l7_protocol : HTTP | set session mode=scan; select request_header, request_body, response_header, response_info, src_ip, dst_ip, dst_port, host"
```

对于其他协议（DNS、NTP、SSH 等），查询 `req_trans_data`、`resp_trans_data`：

```bash
python3 {baseDir}/scripts/sls_query.py query_protocol_logs --sql "* and l7_protocol : NTP | set session mode=scan; select req_trans_data, resp_trans_data, src_ip, dst_ip, dst_port"
```

这些字段有助于：
- 分析 HTTP 服务的具体接口和响应内容
- 识别非 HTTP 协议的通信模式和数据特征
- 发现异常通信行为（如 DNS 隧道、NTP 放大攻击等）

### 步骤 5：输出画像结果

以表格输出每个 IP+ 端口组合的：目标 IP、目标端口、四层协议、七层协议、推测服务名称、流量记录数、访问来源数、典型请求特征。

最后给出画像总结：列出所有实例及开放端口，标注风险服务（对外暴露的数据库、未加密服务等），给出安全加固建议。

---

## 工作流三：资产风险分析

当用户请求分析暴露资产、高危端口、公网服务时，使用 NDR API 查询：

### 步骤 1：查询高危服务行为

```bash
python3 {baseDir}/scripts/ndr_api.py query_asset_port_risk --risk_level HIGH
```

### 步骤 2：分析暴露面

- 统计各风险等级的资产数量
- 识别高频暴露端口（22/SSH、80/HTTP、443/HTTPS、3306/MySQL 等）
- 标注 `HighRisk: true` 的资产优先处置

### 步骤 3：给出处置建议

- 高危端口：立即收敛暴露面，添加安全组限制
- 未知服务：确认为业务必需后关闭或加固
- 多端口暴露：评估是否需要全部开放

---

## 工作流四：PCAP 报文留存与下载分析

当用户请求下载和分析 PCAP 报文时，使用新的报文留存工作流：

### 步骤 1：基于五元组查询报文记录

```bash
python3 {baseDir}/scripts/pcap_analysis.py list_packet_record \
  --origin 1 --src_ip <攻击者 IP> --dst_ip <受害者 IP> --protocol TCP \
  --from_time <开始时间> --to_time <结束时间>
```

或使用 BPF 过滤：
```bash
python3 {baseDir}/scripts/pcap_analysis.py list_packet_record \
  --origin 1 --bpf "tcp src host <攻击者 IP>"
```

### 步骤 2：创建 PCAP 下载任务

#### 方式 A：基于 Query 查询条件（推荐）
```bash
python3 {baseDir}/scripts/pcap_analysis.py create_pcap_task --origin 1 \
  --src_ip <攻击者 IP> --dst_ip <受害者 IP> --src_port <源端口> --dst_port <目的端口> \
  --protocol TCP --from_time <开始时间> --to_time <结束时间>
```

#### 方式 B：基于 FlowIdList（精确指定）
```bash
python3 {baseDir}/scripts/pcap_analysis.py create_pcap_task --origin 1 \
  --flow_ids "flowid1,flowid2,flowid3"
```

#### 方式 C：便捷命令（查询+创建一体化）
```bash
python3 {baseDir}/scripts/pcap_analysis.py query_and_create_pcap_task_by_five_tuple \
  --src_ip <攻击者 IP> --dst_ip <受害者 IP> --protocol TCP \
  --from_time <开始时间> --to_time <结束时间>
```

### 步骤 3：自动下载 PCAP 文件

由于下载链接有效期很短（约 60 秒），使用自动下载命令：

```bash
python3 {baseDir}/scripts/pcap_analysis.py download_pcap_file --task_id <任务ID> --output /tmp/attack.pcap
```

此命令会：
1. 立即获取下载链接
2. 使用 curl 立即下载文件
3. 验证文件完整性

### 步骤 4：离线流分析

使用 `pcap_stream_analyzer.py` 分析下载的 PCAP 文件：

```bash
# 查看所有流摘要
python3 {baseDir}/scripts/pcap_stream_analyzer.py /tmp/attack.pcap

# 查看指定流详情（包含 payload）
python3 {baseDir}/scripts/pcap_stream_analyzer.py /tmp/attack.pcap -s 0 -p

# 保存完整分析结果
python3 {baseDir}/scripts/pcap_stream_analyzer.py /tmp/attack.pcap -o analysis.json
```

### 步骤 5：输出分析结论

根据流分析结果给出：
- 识别出的应用层协议（HTTP/HTTPS/SSH 等）
- 通信时间范围和流量大小
- 可疑 payload 内容分析
- 攻击类型确认和处置建议

---

## 工具对比

| 工具 | 脚本 | 数据源 | 用途 |
|------|------|--------|------|
| `query_alert_logs` | sls_query.py | SLS 日志 | 告警查询与研判 |
| `query_protocol_logs` | sls_query.py | SLS 日志 | 协议流量分析 |
| `query_asset_port_risk` | ndr_api.py | NDR API | 资产风险识别 |
| `list_packet_record` | pcap_analysis.py | NDR API | 报文记录查询（五元组/BPF） |
| `create_pcap_task` | pcap_analysis.py | NDR API | 创建 PCAP 下载任务 |
| `download_pcap_file` | pcap_analysis.py | NDR API | 自动获取链接并下载 PCAP |
| `list_pcap_task` | pcap_analysis.py | NDR API | 列出 PCAP 下载任务 |
| `pcap_stream_analyzer` | pcap_stream_analyzer.py | 本地文件 | 离线 PCAP 流分析 |
| `dpi_simple` | dpi_simple.py | 本地主机 | 本地抓包 + 进程关联 + tshark DPI（HTTP/TLS/JA3）|
