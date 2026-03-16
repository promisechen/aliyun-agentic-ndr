"""
端到端验证脚本：使用真实 AK/SK 验证 SLS 连接、鉴权和查询功能。

此脚本不纳入 CI，仅用于手动端到端验证。
运行方式: python tests/test_e2e.py (从 aliyun-agentic-ndr/ 目录)
"""

import json
import os
import sys
import time

# 确保可以导入 scripts 模块
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scripts.ndr_query import (
    load_config,
    create_sls_client,
    discover_project,
    derive_endpoint,
    get_sls_context,
    reset_sls_context,
    query_logs,
    query_alert_logs,
    query_protocol_logs,
    call_tool,
    ConfigError,
    QueryError,
    LOGSTORE,
    _GLOBAL_ENDPOINT,
)


def print_separator(title: str):
    print(f"\n{'=' * 60}")
    print(f"  {title}")
    print(f"{'=' * 60}")


def test_sls_connection_and_auth():
    """测试 1: SLS 连接、鉴权和自动探测"""
    print_separator("测试 1: SLS 连接、鉴权和自动探测")

    # 清除缓存，确保重新探测
    reset_sls_context()

    config = load_config("config/sls-config.json")
    print(f"✅ 配置加载成功（仅 AK/SK）")

    # 测试自动探测 project
    probe_client = create_sls_client(
        _GLOBAL_ENDPOINT, config["access_key_id"], config["access_key_secret"]
    )
    project = discover_project(probe_client)
    print(f"✅ 自动探测到 Project: {project}")

    endpoint = derive_endpoint(project)
    print(f"✅ 推导出 Endpoint: {endpoint}")
    print(f"   Logstore: {LOGSTORE}")

    # 用推导出的 endpoint 创建客户端并验证鉴权
    client = create_sls_client(endpoint, config["access_key_id"], config["access_key_secret"])
    now = int(time.time())
    logs = query_logs(
        client=client,
        project=project,
        logstore=LOGSTORE,
        query="* | SELECT count(*) as total",
        from_time=now - 3600,
        to_time=now,
    )
    print(f"✅ SLS 鉴权验证成功，查询返回 {len(logs)} 条记录")
    if logs:
        print(f"   结果: {json.dumps(logs[0], ensure_ascii=False)}")

    # 测试 get_sls_context 缓存
    reset_sls_context()
    ctx = get_sls_context("config/sls-config.json")
    assert ctx["project"] == project
    assert ctx["logstore"] == LOGSTORE
    print(f"✅ get_sls_context 自动探测并缓存成功")
    return True


def test_alert_log_query():
    """测试 2: 告警日志查询 (query_alert_logs)"""
    print_separator("测试 2: 告警日志查询 (query_alert_logs)")

    result = query_alert_logs()
    print(f"   status: {result['status']}")

    if result["status"] == "success":
        print(f"✅ 告警日志查询成功，返回 {result['count']} 条记录")
        if result["data"]:
            first = result["data"][0]
            print(f"   第一条记录字段: {list(first.keys())[:10]}...")
            # 打印部分关键字段
            for key in ["alert_uuid", "attacker_ip", "victim_ip", "attack_type", "vul_level"]:
                if key in first:
                    print(f"   {key}: {first[key]}")
        else:
            print("   ℹ️  当前时间范围内无告警日志（这是正常的）")
        return True
    else:
        print(f"❌ 告警日志查询失败: {result.get('message', 'unknown error')}")
        return False


def test_protocol_log_query():
    """测试 3: 协议日志查询 (query_protocol_logs)"""
    print_separator("测试 3: 协议日志查询 (query_protocol_logs)")

    result = query_protocol_logs()
    print(f"   status: {result['status']}")

    if result["status"] == "success":
        print(f"✅ 协议日志查询成功，返回 {result['count']} 条记录")
        if result["data"]:
            first = result["data"][0]
            print(f"   第一条记录字段: {list(first.keys())[:10]}...")
            for key in ["src_ip", "dst_ip", "dst_port", "l7_protocol", "log_type"]:
                if key in first:
                    print(f"   {key}: {first[key]}")
        else:
            print("   ℹ️  当前时间范围内无协议日志（这是正常的）")
        return True
    else:
        print(f"❌ 协议日志查询失败: {result.get('message', 'unknown error')}")
        return False


def test_custom_sql_query():
    """测试 4: 自定义 SQL 查询"""
    print_separator("测试 4: 自定义 SQL 查询")

    # 测试告警日志的自定义 SQL
    # 注意: query_alert_logs 会自动附加 "log_type : ndr_attack_log" 前缀
    # 最终查询为 "log_type : ndr_attack_log AND ({sql})"
    # 所以用户 SQL 应该是额外的搜索条件（不含 | 分析语句）
    print("  4a. 告警日志自定义 SQL (附加搜索条件):")
    alert_sql = "vul_level : 2"
    result_alert = query_alert_logs(sql=alert_sql)
    print(f"   status: {result_alert['status']}")
    if result_alert["status"] == "success":
        print(f"✅ 告警日志自定义 SQL 查询成功，返回 {result_alert['count']} 条记录")
        if result_alert["data"]:
            print(f"   结果: {json.dumps(result_alert['data'][:3], ensure_ascii=False)}")
    else:
        print(f"   ⚠️  查询返回错误: {result_alert.get('message', '')}")

    # 测试协议日志的自定义 SQL
    print("\n  4b. 协议日志自定义 SQL (附加搜索条件):")
    proto_sql = "l7_protocol : HTTP"
    result_proto = query_protocol_logs(sql=proto_sql)
    print(f"   status: {result_proto['status']}")
    if result_proto["status"] == "success":
        print(f"✅ 协议日志自定义 SQL 查询成功，返回 {result_proto['count']} 条记录")
        if result_proto["data"]:
            print(f"   结果: {json.dumps(result_proto['data'][:3], ensure_ascii=False)}")
    else:
        print(f"   ⚠️  查询返回错误: {result_proto.get('message', '')}")

    # 测试通过 call_tool 路由调用
    print("\n  4c. 通过 call_tool 路由调用:")
    routed_result = call_tool("query_ndr_alert_logs", {})
    print(f"   status: {routed_result['status']}")
    if routed_result["status"] == "success":
        print(f"✅ call_tool 路由调用成功，返回 {routed_result['count']} 条记录")
    else:
        print(f"   ⚠️  路由调用返回错误: {routed_result.get('message', '')}")

    # 只要所有查询都没有鉴权/连接错误就算通过
    all_results = [result_alert, result_proto, routed_result]
    return all(r["status"] == "success" for r in all_results)


def test_wider_time_range():
    """测试 5: 扩大时间范围查询（最近 7 天）"""
    print_separator("测试 5: 扩大时间范围查询（最近 7 天）")

    now = int(time.time())
    seven_days_ago = now - 7 * 24 * 3600

    result_alert = query_alert_logs(from_time=seven_days_ago, to_time=now)
    print(f"   告警日志 (7天): status={result_alert['status']}, count={result_alert.get('count', 'N/A')}")

    result_proto = query_protocol_logs(from_time=seven_days_ago, to_time=now)
    print(f"   协议日志 (7天): status={result_proto['status']}, count={result_proto.get('count', 'N/A')}")

    if result_alert["status"] == "success" and result_proto["status"] == "success":
        print(f"✅ 扩大时间范围查询成功")
        return True
    else:
        print(f"⚠️  部分查询失败")
        return False


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("🚀 NDR Skill 端到端验证")
    print(f"   工作目录: {os.getcwd()}")
    print(f"   配置文件: config/sls-config.json")

    tests = [
        ("SLS 连接和鉴权", test_sls_connection_and_auth),
        ("告警日志查询", test_alert_log_query),
        ("协议日志查询", test_protocol_log_query),
        ("自定义 SQL 查询", test_custom_sql_query),
        ("扩大时间范围查询", test_wider_time_range),
    ]

    results = []
    for name, test_fn in tests:
        try:
            passed = test_fn()
            results.append((name, passed))
        except Exception as e:
            print(f"❌ {name} 异常: {type(e).__name__}: {e}")
            results.append((name, False))

    # 汇总
    print_separator("验证结果汇总")
    passed_count = 0
    for name, passed in results:
        status = "✅ PASS" if passed else "❌ FAIL"
        print(f"  {status} - {name}")
        if passed:
            passed_count += 1

    total = len(results)
    print(f"\n  总计: {total} 项测试, {passed_count} 通过, {total - passed_count} 失败")

    if passed_count == total:
        print("\n🎉 所有端到端验证通过！SLS 连接、鉴权和查询功能正常。")
    else:
        print("\n⚠️  部分验证未通过，请检查上方输出。")
        sys.exit(1)
