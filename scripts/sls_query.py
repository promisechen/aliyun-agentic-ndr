"""
NDR SLS 日志查询工具

提供告警日志查询和协议日志查询两个 MCP 工具，
从阿里云 SLS 中读取 NDR 日志数据。
"""

import json
import os
import time
from dataclasses import dataclass, field
from typing import Optional

from aliyun.log import LogClient, GetLogsRequest


# ---------------------------------------------------------------------------
# 自定义异常
# ---------------------------------------------------------------------------

class ConfigError(Exception):
    """配置加载错误"""
    pass


class QueryError(Exception):
    """SLS 查询错误"""
    pass


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

LOGSTORE = "cloudfirewall-logstore"
PROJECT_PREFIX = "cloudfirewall-project"
# SLS 全局 endpoint，用于 list_project 探测
_GLOBAL_ENDPOINT = "cn-hangzhou.log.aliyuncs.com"


# ---------------------------------------------------------------------------
# Config Loader
# ---------------------------------------------------------------------------

# 配置文件中必须存在的字段（仅 AK/SK）
REQUIRED_CONFIG_FIELDS = [
    "access_key_id",
    "access_key_secret",
]

# 环境变量到配置字段的映射
ENV_VAR_MAP = {
    "access_key_id": "ALIBABA_CLOUD_ACCESS_KEY_ID",
    "access_key_secret": "ALIBABA_CLOUD_ACCESS_KEY_SECRET",
}


def load_config(config_path: str = "config/sls-config.json") -> dict:
    """
    加载 SLS 鉴权配置。优先从配置文件读取，若文件不存在则降级到环境变量。

    配置文件只需包含 access_key_id 和 access_key_secret。
    endpoint、project、logstore 由系统自动探测。

    Args:
        config_path: 配置文件路径，默认为 config/sls-config.json

    Returns:
        包含 access_key_id, access_key_secret 的字典

    Raises:
        ConfigError: 配置文件字段缺失，或文件不存在且环境变量也未设置
    """
    config = {}

    if os.path.exists(config_path):
        # 从配置文件加载
        with open(config_path, "r", encoding="utf-8") as f:
            config = json.load(f)

        # 检查必要字段是否缺失
        missing = [field for field in REQUIRED_CONFIG_FIELDS if not config.get(field)]
        if missing:
            raise ConfigError(
                f"配置文件缺少必要字段：{', '.join(missing)}"
            )
    else:
        # 配置文件不存在，降级到环境变量
        for field, env_var in ENV_VAR_MAP.items():
            value = os.environ.get(env_var)
            if value:
                config[field] = value

        # 检查环境变量是否提供了所有必要字段
        missing = [field for field in REQUIRED_CONFIG_FIELDS if not config.get(field)]
        if missing:
            raise ConfigError(
                f"配置文件 {config_path} 不存在，且环境变量未设置以下字段：{', '.join(missing)}"
            )

    return config


# ---------------------------------------------------------------------------
# SLS Client Wrapper & 自动探测
# ---------------------------------------------------------------------------


def create_sls_client(endpoint: str, access_key_id: str, access_key_secret: str) -> LogClient:
    """
    创建 LogClient 实例。

    Args:
        endpoint: SLS 服务端点
        access_key_id: 阿里云 AK
        access_key_secret: 阿里云 SK

    Returns:
        LogClient 实例
    """
    return LogClient(endpoint, access_key_id, access_key_secret)


def discover_project(client: LogClient) -> str:
    """
    自动探测以 cloudfirewall-project 开头的 SLS Project。

    Args:
        client: LogClient 实例（使用任意 endpoint 均可调用 list_project）

    Returns:
        匹配的 project 名称

    Raises:
        ConfigError: 未找到匹配的 project
    """
    try:
        resp = client.list_project()
        projects = resp.get_projects()
        for p in projects:
            name = p.get("projectName", "")
            if name.startswith(PROJECT_PREFIX):
                return name
        raise ConfigError(
            f"未找到以 '{PROJECT_PREFIX}' 开头的 SLS Project，"
            "请确认当前 AK/SK 有权限访问云防火墙日志"
        )
    except ConfigError:
        raise
    except Exception as e:
        raise ConfigError(f"探测 SLS Project 失败：{e}") from e


def derive_endpoint(project_name: str) -> str:
    """
    从 project 名称中提取 region 并构建 SLS endpoint。

    Project 命名格式：cloudfirewall-project-{uid}-{region}
    例如：cloudfirewall-project-1148122239160443-cn-hangzhou
    -> cn-hangzhou.log.aliyuncs.com

    Args:
        project_name: SLS Project 名称

    Returns:
        SLS endpoint 字符串
    """
    # 去掉 "cloudfirewall-project-" 前缀
    suffix = project_name[len(PROJECT_PREFIX) + 1:]  # skip the "-" after prefix
    # suffix 形如 "1148122239160443-cn-hangzhou"
    # region 是最后两段（如 cn-hangzhou）或更多段（如 ap-southeast-1）
    parts = suffix.split("-")
    # 第一段是 uid（纯数字），后面的都是 region
    region_parts = []
    found_region = False
    for part in parts:
        if found_region or not part.isdigit():
            found_region = True
            region_parts.append(part)
    if not region_parts:
        # fallback: 使用全局 endpoint
        return _GLOBAL_ENDPOINT
    region = "-".join(region_parts)
    return f"{region}.log.aliyuncs.com"


# 缓存已探测的 SLS 上下文，避免每次查询都重新探测
_sls_context_cache = None


def get_sls_context(config_path: str = "config/sls-config.json") -> dict:
    """
    获取完整的 SLS 上下文（AK/SK + 自动探测的 project/endpoint + 固定 logstore）。

    首次调用时探测并缓存结果，后续调用直接返回缓存。

    Returns:
        {
            "client": LogClient,
            "project": str,
            "logstore": str,
        }

    Raises:
        ConfigError: 配置或探测失败
    """
    global _sls_context_cache
    if _sls_context_cache is not None:
        return _sls_context_cache

    config = load_config(config_path)
    ak = config["access_key_id"]
    sk = config["access_key_secret"]

    # 用全局 endpoint 探测 project
    probe_client = create_sls_client(_GLOBAL_ENDPOINT, ak, sk)
    project = discover_project(probe_client)

    # 从 project 名称推导出正确的 region endpoint
    endpoint = derive_endpoint(project)
    client = create_sls_client(endpoint, ak, sk)

    _sls_context_cache = {
        "client": client,
        "project": project,
        "logstore": LOGSTORE,
    }
    return _sls_context_cache


def reset_sls_context():
    """清除缓存的 SLS 上下文（用于测试或重新探测）。"""
    global _sls_context_cache
    _sls_context_cache = None


def query_logs(
    client: LogClient,
    project: str,
    logstore: str,
    query: str,
    from_time: int,
    to_time: int,
) -> list:
    """
    执行 SLS 日志查询。

    Args:
        client: LogClient 实例
        project: SLS Project 名称
        logstore: SLS Logstore 名称
        query: SLS 查询语句
        from_time: 起始时间（Unix 时间戳）
        to_time: 结束时间（Unix 时间戳）

    Returns:
        日志记录列表，每条记录为 dict

    Raises:
        QueryError: SLS 查询失败时抛出，包含错误原因
    """
    try:
        request = GetLogsRequest(
            project=project,
            logstore=logstore,
            fromTime=from_time,
            toTime=to_time,
            query=query,
        )
        response = client.get_logs(request)
        return [log.get_contents() for log in response.get_logs()]
    except Exception as e:
        raise QueryError(str(e)) from e


# ---------------------------------------------------------------------------
# 数据模型
# ---------------------------------------------------------------------------

@dataclass
class QueryParams:
    """查询参数，用于构建 SLS 查询请求"""

    log_type: str
    sql: Optional[str] = None
    from_time: Optional[int] = None
    to_time: Optional[int] = None

    def to_query_string(self) -> str:
        """
        构建 SLS 查询字符串。

        - 无自定义 SQL 时：返回 "log_type : {log_type}"
        - 有自定义 SQL 时：返回 "log_type : {log_type} AND ({sql})"
        - SQL 中包含 "|" 时视为完整查询语句，直接拼接：
          "* and log_type : {log_type} AND ({search_part}) | {analysis_part}"
        """
        base = f"log_type : {self.log_type}"
        if self.sql:
            if "|" in self.sql:
                # 用户提供了完整的 "搜索 | 分析" 语句
                parts = self.sql.split("|", 1)
                search_part = parts[0].strip()
                analysis_part = parts[1].strip()
                if search_part and search_part != "*":
                    return f"* and {base} and {search_part} | {analysis_part}"
                else:
                    return f"* and {base} | {analysis_part}"
            return f"{base} AND ({self.sql})"
        return base

    def get_time_range(self) -> tuple:
        """返回 (from_time, to_time)，未指定时使用默认值（最近 1 小时）"""
        now = int(time.time())
        ft = self.from_time if self.from_time is not None else now - 3600
        tt = self.to_time if self.to_time is not None else now
        return (ft, tt)

    @staticmethod
    def from_dict(d: dict, log_type: str) -> "QueryParams":
        """从字典构建 QueryParams"""
        return QueryParams(
            log_type=log_type,
            sql=d.get("sql"),
            from_time=d.get("from_time"),
            to_time=d.get("to_time"),
        )


@dataclass
class QueryResult:
    """查询结果"""

    status: str
    data: Optional[list] = field(default_factory=list)
    count: int = 0
    message: Optional[str] = None

    def to_dict(self) -> dict:
        """序列化为字典"""
        result = {"status": self.status}
        if self.status == "success":
            result["data"] = self.data
            result["count"] = self.count
        if self.message is not None:
            result["message"] = self.message
        return result

    @staticmethod
    def from_dict(d: dict) -> "QueryResult":
        """从字典反序列化"""
        return QueryResult(
            status=d.get("status", "error"),
            data=d.get("data", []),
            count=d.get("count", 0),
            message=d.get("message"),
        )


# ---------------------------------------------------------------------------
# MCP 工具：告警日志查询
# ---------------------------------------------------------------------------

def query_alert_logs(
    sql: Optional[str] = None,
    from_time: Optional[int] = None,
    to_time: Optional[int] = None,
) -> dict:
    """
    MCP 工具：查询 NDR 告警日志。

    自动附加 log_type : ndr_attack_log 过滤条件。
    支持自定义 SQL 查询和用户指定时间范围，默认查询最近 1 小时。

    Args:
        sql: 自定义 SQL 查询（可选，自动附加 log_type 过滤）
        from_time: 起始时间戳（可选，默认 1 小时前）
        to_time: 结束时间戳（可选，默认当前时间）

    Returns:
        {"status": "success", "data": [...], "count": int}
        或 {"status": "error", "message": str}
    """
    try:
        ctx = get_sls_context()

        params = QueryParams(
            log_type="ndr_attack_log",
            sql=sql,
            from_time=from_time,
            to_time=to_time,
        )

        query_string = params.to_query_string()
        ft, tt = params.get_time_range()

        logs = query_logs(
            client=ctx["client"],
            project=ctx["project"],
            logstore=ctx["logstore"],
            query=query_string,
            from_time=ft,
            to_time=tt,
        )

        result = QueryResult(status="success", data=logs, count=len(logs))
        return result.to_dict()

    except Exception as e:
        result = QueryResult(status="error", message=str(e))
        return result.to_dict()


def query_protocol_logs(
    sql: Optional[str] = None,
    from_time: Optional[int] = None,
    to_time: Optional[int] = None,
) -> dict:
    """
    MCP 工具：查询 NDR 协议日志。

    自动附加 log_type : ndr_proto_log 过滤条件。
    支持自定义 SQL 查询和用户指定时间范围，默认查询最近 1 小时。

    Args:
        sql: 自定义 SQL 查询（可选，自动附加 log_type 过滤）
        from_time: 起始时间戳（可选，默认 1 小时前）
        to_time: 结束时间戳（可选，默认当前时间）

    Returns:
        {"status": "success", "data": [...], "count": int}
        或 {"status": "error", "message": str}
    """
    try:
        ctx = get_sls_context()

        params = QueryParams(
            log_type="ndr_proto_log",
            sql=sql,
            from_time=from_time,
            to_time=to_time,
        )

        query_string = params.to_query_string()
        ft, tt = params.get_time_range()

        logs = query_logs(
            client=ctx["client"],
            project=ctx["project"],
            logstore=ctx["logstore"],
            query=query_string,
            from_time=ft,
            to_time=tt,
        )

        result = QueryResult(status="success", data=logs, count=len(logs))
        return result.to_dict()

    except Exception as e:
        result = QueryResult(status="error", message=str(e))
        return result.to_dict()


# ---------------------------------------------------------------------------
# MCP 工具注册与路由（SLS）
# ---------------------------------------------------------------------------

SLS_TOOLS = [
    {
        "name": "query_ndr_alert_logs",
        "description": (
            "查询 NDR 告警日志。自动附加 log_type 过滤。"
            "告警日志中 req_trans_data、resp_trans_data 是重要的载荷分析字段，但未建立索引，"
            "查询时需使用扫描模式，例如："
            "* and log_type : ndr_attack_log | set session mode=scan; "
            "select req_trans_data, resp_trans_data, attacker_ip, victim_ip, attack_type "
            "常规查询示例：vul_level : 2"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": (
                        "自定义查询语句。简单搜索条件如 'vul_level : 2'；"
                        "需要查询未索引字段时使用扫描模式："
                        "'* | set session mode=scan; select req_trans_data, resp_trans_data'"
                    ),
                },
                "from_time": {
                    "type": "integer",
                    "description": "起始时间（Unix 时间戳）",
                },
                "to_time": {
                    "type": "integer",
                    "description": "结束时间（Unix 时间戳）",
                },
            },
        },
    },
    {
        "name": "query_ndr_protocol_logs",
        "description": (
            "查询 NDR 协议日志。自动附加 log_type 过滤。"
            "HTTP 协议日志中 request_header、request_body、response_header、response_info "
            "是重要的分析字段，但未建立索引。"
            "其他协议日志中 req_trans_data、resp_trans_data 是重要的分析字段，也未建立索引。"
            "查询未索引字段时需使用扫描模式，例如："
            "* and l7_protocol : HTTP | set session mode=scan; "
            "select request_header, request_body, response_header, response_info, src_ip, dst_ip "
            "或：* and l7_protocol : NTP | set session mode=scan; "
            "select req_trans_data, resp_trans_data "
            "常规查询示例：l7_protocol : HTTP"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": (
                        "自定义查询语句。简单搜索条件如 'l7_protocol : HTTP'；"
                        "需要查询未索引字段时使用扫描模式："
                        "'* and l7_protocol : HTTP | set session mode=scan; "
                        "select request_header, request_body, response_header, response_info'"
                    ),
                },
                "from_time": {
                    "type": "integer",
                    "description": "起始时间（Unix 时间戳）",
                },
                "to_time": {
                    "type": "integer",
                    "description": "结束时间（Unix 时间戳）",
                },
            },
        },
    },
]

# 工具名称到处理函数的映射
_SLS_TOOL_HANDLERS = {
    "query_ndr_alert_logs": query_alert_logs,
    "query_ndr_protocol_logs": query_protocol_logs,
}


def list_sls_tools() -> list:
    """返回所有 SLS 日志查询工具的元信息列表。"""
    return SLS_TOOLS


def call_sls_tool(name: str, arguments: dict) -> dict:
    """
    根据工具名称路由到对应的处理函数。

    Args:
        name: 工具名称
        arguments: 工具参数字典

    Returns:
        工具执行结果字典
    """
    handler = _SLS_TOOL_HANDLERS.get(name)
    if handler is None:
        return {"status": "error", "message": f"未知工具：{name}"}
    return handler(**arguments)


# ---------------------------------------------------------------------------
# CLI 入口：供 OpenClaw Agent 通过 Bash 工具调用
# ---------------------------------------------------------------------------

def _cli_main():
    """
    CLI 入口。用法:
        python {baseDir}/scripts/sls_query.py query_alert_logs [--sql SQL] [--from_time T] [--to_time T]
        python {baseDir}/scripts/sls_query.py query_protocol_logs [--sql SQL] [--from_time T] [--to_time T]
        python {baseDir}/scripts/sls_query.py list_tools
    """
    import argparse

    parser = argparse.ArgumentParser(description="NDR SLS 日志查询工具")
    parser.add_argument("command", choices=["query_alert_logs", "query_protocol_logs", "list_tools"],
                        help="要执行的命令")
    parser.add_argument("--sql", type=str, default=None, help="自定义 SQL 查询语句")
    parser.add_argument("--from_time", type=int, default=None, help="起始时间（Unix 时间戳）")
    parser.add_argument("--to_time", type=int, default=None, help="结束时间（Unix 时间戳）")

    args = parser.parse_args()

    # 使用脚本所在目录的上级目录下的 config/sls-config.json
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    config_path = os.path.join(base_dir, "config", "sls-config.json")

    reset_sls_context()
    # 预初始化 SLS 上下文
    get_sls_context(config_path)

    if args.command == "list_tools":
        print(json.dumps(list_sls_tools(), ensure_ascii=False, indent=2))
    elif args.command == "query_alert_logs":
        result = query_alert_logs(sql=args.sql, from_time=args.from_time, to_time=args.to_time)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.command == "query_protocol_logs":
        result = query_protocol_logs(sql=args.sql, from_time=args.from_time, to_time=args.to_time)
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    _cli_main()
