"""
NDR API 工具

调用阿里云 Agentic NDR OpenAPI 查询高危服务行为、资产信息等。
"""

import json
import os
from typing import Optional

from aliyunsdkcore.client import AcsClient
from aliyunsdkcore.acs_exception.exceptions import ClientException, ServerException


# ---------------------------------------------------------------------------
# 自定义异常
# ---------------------------------------------------------------------------

class ConfigError(Exception):
    """配置加载错误"""
    pass


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

# NDR API endpoint
NDR_ENDPOINT = "cn-hangzhou"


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
    加载 NDR API 鉴权配置。优先从配置文件读取，若文件不存在则降级到环境变量。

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
# NDR API 客户端
# ---------------------------------------------------------------------------

_ndr_api_client_cache = None


def get_ndr_api_client(config_path: str = "config/sls-config.json") -> AcsClient:
    """
    获取 NDR API 客户端。

    Returns:
        AcsClient 实例

    Raises:
        ConfigError: 配置加载失败
    """
    global _ndr_api_client_cache
    if _ndr_api_client_cache is not None:
        return _ndr_api_client_cache

    config = load_config(config_path)
    ak = config["access_key_id"]
    sk = config["access_key_secret"]

    _ndr_api_client_cache = AcsClient(ak, sk, NDR_ENDPOINT)
    return _ndr_api_client_cache


def reset_ndr_api_client():
    """清除缓存的 NDR API 客户端（用于测试或重新初始化）。"""
    global _ndr_api_client_cache
    _ndr_api_client_cache = None


# ---------------------------------------------------------------------------
# MCP 工具：查询高危服务行为（资产端口风险）
# ---------------------------------------------------------------------------

def query_asset_port_risk(
    page_size: Optional[int] = None,
    current_page: Optional[int] = None,
    risk_level: Optional[str] = None,
    asset_type: Optional[str] = None,
) -> dict:
    """
    MCP 工具：查询高危服务行为（DescribeAssetPortPublicRisk）。

    调用 NDR API 查询暴露在公网的高危端口和服务，帮助识别需要加固的资产。

    Args:
        page_size: 每页数量（默认 20）
        current_page: 当前页码（默认 1）
        risk_level: 风险等级过滤（HIGH/MEDIUM/LOW）
        asset_type: 资产类型过滤

    Returns:
        {"status": "success", "data": {...}, "total": int}
        或 {"status": "error", "message": str}
    """
    try:
        client = get_ndr_api_client()

        # 使用通用方式调用 NDR API
        from aliyunsdkcore.request import RpcRequest
        
        class DescribeAssetPortPublicRiskRequest(RpcRequest):
            def __init__(self):
                super(DescribeAssetPortPublicRiskRequest, self).__init__(
                    'Ndr', '2024-01-24', 'DescribeAssetPortPublicRisk', 'ndr', 'openAPI'
                )
                self.set_method('POST')
                self.set_protocol_type('https')
        
        request = DescribeAssetPortPublicRiskRequest()
        
        # 设置分页参数
        if page_size is not None:
            request.add_query_param('PageSize', str(page_size))
        if current_page is not None:
            request.add_query_param('CurrentPage', str(current_page))
        
        # 设置过滤条件
        if risk_level is not None:
            request.add_query_param('RiskLevel', risk_level)
        if asset_type is not None:
            request.add_query_param('AssetType', asset_type)

        # 发送请求
        response = client.do_action_with_exception(request)
        result_data = json.loads(response)

        return {
            "status": "success",
            "data": result_data,
            "total": result_data.get("TotalCount", 0)
        }

    except (ClientException, ServerException) as e:
        return {"status": "error", "message": f"NDR API 调用失败：{str(e)}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


# ---------------------------------------------------------------------------
# MCP 工具注册与路由（NDR API）
# ---------------------------------------------------------------------------

API_TOOLS = [
    {
        "name": "query_asset_port_risk",
        "description": (
            "查询高危服务行为（DescribeAssetPortPublicRisk）。"
            "调用 NDR API 查询暴露在公网的高危端口和服务，帮助识别需要加固的资产。"
            "支持按风险等级（HIGH/MEDIUM/LOW）和资产类型过滤。"
            "返回结果包含资产 IP、端口、服务名称、风险等级、暴露时间等信息。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "page_size": {
                    "type": "integer",
                    "description": "每页数量（默认 20）",
                },
                "current_page": {
                    "type": "integer",
                    "description": "当前页码（默认 1）",
                },
                "risk_level": {
                    "type": "string",
                    "description": "风险等级过滤（HIGH/MEDIUM/LOW）",
                },
                "asset_type": {
                    "type": "string",
                    "description": "资产类型过滤",
                },
            },
        },
    },
]

# 工具名称到处理函数的映射
_API_TOOL_HANDLERS = {
    "query_asset_port_risk": query_asset_port_risk,
}


def list_api_tools() -> list:
    """返回所有 NDR API 工具的元信息列表。"""
    return API_TOOLS


def call_api_tool(name: str, arguments: dict) -> dict:
    """
    根据工具名称路由到对应的处理函数。

    Args:
        name: 工具名称
        arguments: 工具参数字典

    Returns:
        工具执行结果字典
    """
    handler = _API_TOOL_HANDLERS.get(name)
    if handler is None:
        return {"status": "error", "message": f"未知工具：{name}"}
    return handler(**arguments)


# ---------------------------------------------------------------------------
# CLI 入口：供 OpenClaw Agent 通过 Bash 工具调用
# ---------------------------------------------------------------------------

def _cli_main():
    """
    CLI 入口。用法:
        python {baseDir}/scripts/ndr_api.py query_asset_port_risk [--page_size N] [--current_page N] [--risk_level LEVEL]
        python {baseDir}/scripts/ndr_api.py list_tools
    """
    import argparse

    parser = argparse.ArgumentParser(description="NDR API 工具")
    parser.add_argument("command", choices=["query_asset_port_risk", "list_tools"],
                        help="要执行的命令")
    parser.add_argument("--page_size", type=int, default=None, help="每页数量（用于 query_asset_port_risk）")
    parser.add_argument("--current_page", type=int, default=None, help="当前页码（用于 query_asset_port_risk）")
    parser.add_argument("--risk_level", type=str, default=None, help="风险等级过滤（用于 query_asset_port_risk）")
    parser.add_argument("--asset_type", type=str, default=None, help="资产类型过滤（用于 query_asset_port_risk）")

    args = parser.parse_args()

    # 使用脚本所在目录的上级目录下的 config/sls-config.json
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    config_path = os.path.join(base_dir, "config", "sls-config.json")

    reset_ndr_api_client()

    if args.command == "list_tools":
        print(json.dumps(list_api_tools(), ensure_ascii=False, indent=2))
    elif args.command == "query_asset_port_risk":
        result = query_asset_port_risk(
            page_size=args.page_size,
            current_page=args.current_page,
            risk_level=args.risk_level,
            asset_type=args.asset_type
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    _cli_main()
