"""
MCP 工具注册与路由测试：验证 list_tools、call_tool、TOOLS 定义的正确性。
"""

import os
import sys
from unittest.mock import patch, MagicMock

# 确保可以导入 scripts 模块
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scripts.ndr_query import (
    TOOLS,
    list_tools,
    call_tool,
)


# ---------------------------------------------------------------------------
# list_tools 测试
# ---------------------------------------------------------------------------

def test_list_tools_returns_two_tools():
    """list_tools() 应返回恰好 2 个工具"""
    tools = list_tools()
    assert len(tools) == 2, f"期望 2 个工具，实际 {len(tools)}"
    print("✅ test_list_tools_returns_two_tools PASSED")


def test_each_tool_has_required_fields():
    """每个工具定义必须包含 name、description、inputSchema"""
    tools = list_tools()
    for tool in tools:
        assert "name" in tool and isinstance(tool["name"], str) and tool["name"], \
            f"工具缺少有效的 name 字段: {tool}"
        assert "description" in tool and isinstance(tool["description"], str) and tool["description"], \
            f"工具缺少有效的 description 字段: {tool}"
        assert "inputSchema" in tool and isinstance(tool["inputSchema"], dict), \
            f"工具缺少有效的 inputSchema 字段: {tool}"
    print("✅ test_each_tool_has_required_fields PASSED")


def test_tool_names():
    """验证工具名称为 query_ndr_alert_logs 和 query_ndr_protocol_logs"""
    tools = list_tools()
    names = {t["name"] for t in tools}
    assert names == {"query_ndr_alert_logs", "query_ndr_protocol_logs"}, \
        f"工具名称不匹配: {names}"
    print("✅ test_tool_names PASSED")


def test_tool_descriptions_mention_scan_mode():
    """验证工具描述中包含扫描模式和未索引字段说明"""
    tools = list_tools()
    tool_map = {t["name"]: t for t in tools}

    # 告警日志工具应提及 req_trans_data, resp_trans_data 和扫描模式
    alert_desc = tool_map["query_ndr_alert_logs"]["description"]
    assert "req_trans_data" in alert_desc, f"告警工具描述应提及 req_trans_data: {alert_desc}"
    assert "resp_trans_data" in alert_desc, f"告警工具描述应提及 resp_trans_data: {alert_desc}"
    assert "scan" in alert_desc, f"告警工具描述应提及扫描模式: {alert_desc}"

    # 协议日志工具应提及 HTTP 未索引字段和扫描模式
    proto_desc = tool_map["query_ndr_protocol_logs"]["description"]
    assert "request_header" in proto_desc, f"协议工具描述应提及 request_header: {proto_desc}"
    assert "response_info" in proto_desc, f"协议工具描述应提及 response_info: {proto_desc}"
    assert "req_trans_data" in proto_desc, f"协议工具描述应提及 req_trans_data: {proto_desc}"
    assert "scan" in proto_desc, f"协议工具描述应提及扫描模式: {proto_desc}"

    print("✅ test_tool_descriptions_mention_scan_mode PASSED")


# ---------------------------------------------------------------------------
# call_tool 错误处理测试
# ---------------------------------------------------------------------------

def test_call_tool_unknown_name_returns_error():
    """call_tool 传入未知工具名称应返回 error"""
    result = call_tool("nonexistent_tool", {})
    assert result["status"] == "error", f"期望 status=error，实际: {result}"
    assert "未知工具" in result["message"], f"错误信息应包含 '未知工具': {result['message']}"
    print(f"✅ test_call_tool_unknown_name_returns_error PASSED (msg: {result['message']})")


# ---------------------------------------------------------------------------
# call_tool 路由测试（mock 底层函数）
# ---------------------------------------------------------------------------

def test_call_tool_routes_to_alert_logs():
    """call_tool('query_ndr_alert_logs', ...) 应路由到 query_alert_logs"""
    mock_result = {"status": "success", "data": [{"alert": "test"}], "count": 1}
    mock_fn = MagicMock(return_value=mock_result)
    with patch.dict("scripts.ndr_query._TOOL_HANDLERS", {"query_ndr_alert_logs": mock_fn}):
        result = call_tool("query_ndr_alert_logs", {"sql": "SELECT *"})
        mock_fn.assert_called_once_with(sql="SELECT *")
        assert result == mock_result
    print("✅ test_call_tool_routes_to_alert_logs PASSED")


def test_call_tool_routes_to_protocol_logs():
    """call_tool('query_ndr_protocol_logs', ...) 应路由到 query_protocol_logs"""
    mock_result = {"status": "success", "data": [{"proto": "HTTP"}], "count": 1}
    mock_fn = MagicMock(return_value=mock_result)
    with patch.dict("scripts.ndr_query._TOOL_HANDLERS", {"query_ndr_protocol_logs": mock_fn}):
        result = call_tool("query_ndr_protocol_logs", {"from_time": 1000, "to_time": 2000})
        mock_fn.assert_called_once_with(from_time=1000, to_time=2000)
        assert result == mock_result
    print("✅ test_call_tool_routes_to_protocol_logs PASSED")


def test_call_tool_routes_with_empty_args():
    """call_tool 传入空参数字典应正常路由"""
    mock_result = {"status": "success", "data": [], "count": 0}
    mock_fn = MagicMock(return_value=mock_result)
    with patch.dict("scripts.ndr_query._TOOL_HANDLERS", {"query_ndr_alert_logs": mock_fn}):
        result = call_tool("query_ndr_alert_logs", {})
        mock_fn.assert_called_once_with()
        assert result == mock_result
    print("✅ test_call_tool_routes_with_empty_args PASSED")


# ---------------------------------------------------------------------------
# 运行所有测试
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    tests = [
        test_list_tools_returns_two_tools,
        test_each_tool_has_required_fields,
        test_tool_names,
        test_tool_descriptions_mention_scan_mode,
        test_call_tool_unknown_name_returns_error,
        test_call_tool_routes_to_alert_logs,
        test_call_tool_routes_to_protocol_logs,
        test_call_tool_routes_with_empty_args,
    ]

    passed = 0
    failed = 0
    for test_fn in tests:
        try:
            test_fn()
            passed += 1
        except Exception as e:
            print(f"❌ {test_fn.__name__} FAILED: {e}")
            failed += 1

    print(f"\n{'='*50}")
    print(f"总计: {passed + failed} 个测试, {passed} 通过, {failed} 失败")
    if failed == 0:
        print("🎉 所有 MCP 工具测试通过！")
    else:
        print("⚠️ 有测试失败，请检查。")
