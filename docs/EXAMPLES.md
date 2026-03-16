# 使用示例

本文档提供 aliyun Agentic NDR Skill 的完整使用示例，包括告警日志查询、协议日志查询、MCP 工具调用格式和错误处理。

---

## 1. 告警日志查询

### 1.1 默认查询（最近 1 小时）

不传入任何参数，工具将自动查询最近 1 小时的告警日志，并附加 `log_type : ndr_attack_log` 过滤条件。

```python
from scripts.ndr_query import query_alert_logs

# 默认查询最近 1 小时的告警日志
result = query_alert_logs()
print(result)
```

### 1.2 自定义 SQL 查询

通过 `sql` 参数指定自定义 SQL，工具会自动注入 `log_type` 过滤条件。

```python
# 查询高危告警，按时间倒序取前 50 条
result = query_alert_logs(
    sql="* | SELECT alert_uuid, attacker_ip, victim_ip, attack_type, vul_level, attack_result, __time__ FROM log WHERE log_type = 'ndr_attack_log' AND vul_level = 'high' ORDER BY __time__ DESC LIMIT 50"
)
```

```python
# 按攻击类型统计告警数量
result = query_alert_logs(
    sql="* | SELECT attack_type, COUNT(*) as cnt FROM log WHERE log_type = 'ndr_attack_log' GROUP BY attack_type ORDER BY cnt DESC"
)
```

### 1.3 自定义时间范围查询

通过 `from_time` 和 `to_time` 参数指定 Unix 时间戳范围。

```python
import time

# 查询最近 24 小时的告警日志
now = int(time.time())
result = query_alert_logs(
    from_time=now - 86400,
    to_time=now
)
```

```python
# 查询指定时间段（2024-01-15 00:00 ~ 2024-01-15 23:59 UTC+8）
result = query_alert_logs(
    from_time=1705248000,
    to_time=1705334399
)
```

### 1.4 告警日志响应格式

成功响应：

```json
{
    "status": "success",
    "data": [
        {
            "alert_uuid": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
            "attacker_ip": "203.0.113.50",
            "victim_ip": "10.0.1.100",
            "attacker_port": "54321",
            "victim_port": "443",
            "attack_type": "web_attack",
            "vul_level": "high",
            "attack_result": "1",
            "net_connect_dir": "in",
            "l7_protocol": "HTTP",
            "request_uri": "/admin/login.php?id=1' OR '1'='1",
            "match_data": "SQL Injection detected",
            "region_id": "cn-hangzhou",
            "country_id": "CN",
            "log_type": "ndr_attack_log",
            "__time__": "1705300000"
        }
    ],
    "count": 1
}
```

---

## 2. 协议日志查询

### 2.1 默认查询（最近 1 小时）

不传入任何参数，工具将自动查询最近 1 小时的协议日志，并附加 `log_type : ndr_proto_log` 过滤条件。

```python
from scripts.ndr_query import query_protocol_logs

# 默认查询最近 1 小时的协议日志
result = query_protocol_logs()
print(result)
```

### 2.2 自定义 SQL 查询

```python
# 查询指定目标 IP 的 HTTP 流量
result = query_protocol_logs(
    sql="* | SELECT src_ip, dst_ip, dst_port, l7_protocol, request_method, request_uri, status, host, __time__ FROM log WHERE log_type = 'ndr_proto_log' AND dst_ip = '10.0.1.100' AND l7_protocol = 'HTTP' ORDER BY __time__ DESC LIMIT 100"
)
```

```python
# 按目标端口统计流量分布
result = query_protocol_logs(
    sql="* | SELECT dst_port, COUNT(*) as cnt FROM log WHERE log_type = 'ndr_proto_log' GROUP BY dst_port ORDER BY cnt DESC LIMIT 20"
)
```

### 2.3 自定义时间范围查询

```python
import time

# 查询最近 6 小时的协议日志
now = int(time.time())
result = query_protocol_logs(
    from_time=now - 21600,
    to_time=now
)
```

```python
# 组合使用：自定义 SQL + 自定义时间范围
now = int(time.time())
result = query_protocol_logs(
    sql="* | SELECT dst_ip, dst_port, l4_protocol, l7_protocol, COUNT(*) as cnt FROM log WHERE log_type = 'ndr_proto_log' GROUP BY dst_ip, dst_port, l4_protocol, l7_protocol ORDER BY cnt DESC LIMIT 50",
    from_time=now - 86400,
    to_time=now
)
```

### 2.4 协议日志响应格式

成功响应：

```json
{
    "status": "success",
    "data": [
        {
            "src_ip": "203.0.113.10",
            "dst_ip": "10.0.1.100",
            "src_port": "49152",
            "dst_port": "443",
            "l4_protocol": "tcp",
            "l7_protocol": "HTTP",
            "ndr_log_type": "HTTP",
            "status": "200",
            "request_method": "GET",
            "request_uri": "/api/v1/users",
            "host": "app.example.com",
            "http_user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "region_id": "cn-hangzhou",
            "country_id": "CN",
            "log_type": "ndr_proto_log",
            "__time__": "1705300000"
        }
    ],
    "count": 1
}
```

---

## 3. MCP 工具调用格式

通过 MCP 协议调用工具时，使用以下 JSON 格式。

### 3.1 列出可用工具

```python
from scripts.ndr_query import list_tools

tools = list_tools()
# 返回两个工具的元信息：query_ndr_alert_logs 和 query_ndr_protocol_logs
```

### 3.2 调用告警日志查询工具

```python
from scripts.ndr_query import call_tool

# 默认查询
result = call_tool("query_ndr_alert_logs", {})

# 自定义 SQL 查询
result = call_tool("query_ndr_alert_logs", {
    "sql": "* | SELECT alert_uuid, attacker_ip, victim_ip, attack_type, vul_level FROM log WHERE log_type = 'ndr_attack_log' ORDER BY __time__ DESC LIMIT 50"
})

# 指定时间范围
result = call_tool("query_ndr_alert_logs", {
    "from_time": 1705248000,
    "to_time": 1705334399
})
```

MCP 请求 JSON 格式：

```json
{
    "method": "tools/call",
    "params": {
        "name": "query_ndr_alert_logs",
        "arguments": {
            "sql": "* | SELECT alert_uuid, attacker_ip, victim_ip, attack_type, vul_level FROM log WHERE log_type = 'ndr_attack_log' ORDER BY __time__ DESC LIMIT 50",
            "from_time": 1705248000,
            "to_time": 1705334399
        }
    }
}
```

### 3.3 调用协议日志查询工具

```python
from scripts.ndr_query import call_tool

# 默认查询
result = call_tool("query_ndr_protocol_logs", {})

# 自定义 SQL + 时间范围
result = call_tool("query_ndr_protocol_logs", {
    "sql": "* | SELECT dst_ip, dst_port, l7_protocol, COUNT(*) as cnt FROM log WHERE log_type = 'ndr_proto_log' GROUP BY dst_ip, dst_port, l7_protocol ORDER BY cnt DESC",
    "from_time": 1705248000,
    "to_time": 1705334399
})
```

MCP 请求 JSON 格式：

```json
{
    "method": "tools/call",
    "params": {
        "name": "query_ndr_protocol_logs",
        "arguments": {
            "sql": "* | SELECT dst_ip, dst_port, l7_protocol, COUNT(*) as cnt FROM log WHERE log_type = 'ndr_proto_log' GROUP BY dst_ip, dst_port, l7_protocol ORDER BY cnt DESC",
            "from_time": 1705248000,
            "to_time": 1705334399
        }
    }
}
```

---

## 4. CLI 命令行调用

脚本提供 CLI 入口，OpenClaw Agent 通过 Bash 工具调用。

### 4.1 列出可用工具

```bash
python3 scripts/ndr_query.py list_tools
```

### 4.2 查询告警日志

```bash
# 默认查询最近 1 小时
python3 scripts/ndr_query.py query_alert_logs

# 自定义 SQL
python3 scripts/ndr_query.py query_alert_logs --sql "vul_level : 2"

# 指定时间范围
python3 scripts/ndr_query.py query_alert_logs --from_time 1700000000 --to_time 1700003600

# 组合使用
python3 scripts/ndr_query.py query_alert_logs --sql "attack_type : 1" --from_time 1700000000 --to_time 1700003600
```

### 4.3 查询协议日志

```bash
# 默认查询最近 1 小时
python3 scripts/ndr_query.py query_protocol_logs

# 自定义 SQL
python3 scripts/ndr_query.py query_protocol_logs --sql "l7_protocol : HTTP"

# 指定时间范围
python3 scripts/ndr_query.py query_protocol_logs --from_time 1700000000 --to_time 1700003600
```

所有命令输出 JSON 格式，与 Python API 返回格式一致。

---

## 4.5 扫描模式查询未索引字段

部分重要分析字段未建立索引，需使用 SLS 扫描模式查询。

### HTTP 协议日志 — 请求/响应详情

`request_header`、`request_body`、`response_header`、`response_info` 未建立索引：

```bash
# 查询 HTTP 请求头和响应内容
python3 scripts/ndr_query.py query_protocol_logs \
  --sql "* and l7_protocol : HTTP | set session mode=scan; select request_header, request_body, response_header, response_info, src_ip, dst_ip, dst_port, host"
```

```python
# Python API 调用
result = query_protocol_logs(
    sql="* and l7_protocol : HTTP | set session mode=scan; select request_header, request_body, response_header, response_info, src_ip, dst_ip, dst_port"
)
```

### 其他协议日志 — 传输数据

`req_trans_data`、`resp_trans_data` 未建立索引：

```bash
# 查询 NTP 协议的传输数据
python3 scripts/ndr_query.py query_protocol_logs \
  --sql "* and l7_protocol : NTP | set session mode=scan; select req_trans_data, resp_trans_data, src_ip, dst_ip, dst_port"

# 查询 DNS 协议的传输数据
python3 scripts/ndr_query.py query_protocol_logs \
  --sql "* and l7_protocol : DNS | set session mode=scan; select req_trans_data, resp_trans_data, src_ip, dst_ip, dst_port"
```

### 告警日志 — 攻击载荷

告警日志中 `req_trans_data`、`resp_trans_data` 也未建立索引：

```bash
# 查询攻击载荷原始数据
python3 scripts/ndr_query.py query_alert_logs \
  --sql "* | set session mode=scan; select req_trans_data, resp_trans_data, attacker_ip, victim_ip, attack_type, vul_level"
```

---

## 5. 错误处理

### 5.1 配置文件缺失

当 `config/sls-config.json` 不存在且环境变量未设置时：

```json
{
    "status": "error",
    "message": "配置文件 config/sls-config.json 不存在，且环境变量未设置以下字段: access_key_id, access_key_secret"
}
```

### 5.2 配置字段缺失

当配置文件中缺少必要字段时：

```json
{
    "status": "error",
    "message": "配置文件缺少必要字段: access_key_secret"
}
```

### 5.3 Project 探测失败

当 AK/SK 无权限访问云防火墙日志 Project 时：

```json
{
    "status": "error",
    "message": "未找到以 'cloudfirewall-project' 开头的 SLS Project，请确认当前 AK/SK 有权限访问云防火墙日志"
}
```

### 5.4 SLS 查询失败

当 SLS API 返回错误时（如鉴权失败、Project 不存在等）：

```json
{
    "status": "error",
    "message": "China (Hangzhou China) : AccessKeyId is disabled"
}
```

### 5.5 未知工具名称

通过 `call_tool` 调用不存在的工具时：

```json
{
    "status": "error",
    "message": "未知工具: invalid_tool_name"
}
```

### 5.6 错误处理最佳实践

```python
from scripts.ndr_query import call_tool

result = call_tool("query_ndr_alert_logs", {})

if result["status"] == "error":
    print(f"查询失败: {result['message']}")
    # 根据错误信息决定后续操作：
    # - 配置错误 → 检查 config/sls-config.json 或环境变量
    # - 鉴权失败 → 检查 AK/SK 是否正确
    # - 查询超时 → 缩小时间范围或简化 SQL
else:
    logs = result["data"]
    count = result["count"]
    print(f"查询成功，共 {count} 条记录")
    for log in logs:
        print(log)
```
