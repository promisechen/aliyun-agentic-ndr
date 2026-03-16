"""
Smoke test: 验证基础模块（Config Loader, SLS Client Wrapper, 数据模型）可正常导入和使用。
"""

import json
import os
import sys
import tempfile
import time

# 确保可以导入 scripts 模块
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scripts.ndr_query import (
    ConfigError,
    QueryError,
    QueryParams,
    QueryResult,
    load_config,
    create_sls_client,
    derive_endpoint,
    REQUIRED_CONFIG_FIELDS,
    ENV_VAR_MAP,
    LOGSTORE,
    PROJECT_PREFIX,
)


# ---------------------------------------------------------------------------
# Config Loader 测试
# ---------------------------------------------------------------------------

def test_load_config_from_file():
    """测试从临时配置文件加载配置"""
    config_data = {
        "access_key_id": "test_ak",
        "access_key_secret": "test_sk",
    }
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False
    ) as f:
        json.dump(config_data, f)
        tmp_path = f.name

    try:
        result = load_config(tmp_path)
        assert result == config_data, f"配置加载结果不匹配: {result}"
        print("✅ test_load_config_from_file PASSED")
    finally:
        os.unlink(tmp_path)


def test_load_config_missing_field():
    """测试配置文件缺少必要字段时抛出 ConfigError"""
    config_data = {
        "access_key_id": "test_ak",
        # 缺少 access_key_secret
    }
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False
    ) as f:
        json.dump(config_data, f)
        tmp_path = f.name

    try:
        try:
            load_config(tmp_path)
            assert False, "应该抛出 ConfigError"
        except ConfigError as e:
            msg = str(e)
            assert "access_key_secret" in msg, f"错误信息应包含缺失字段名: {msg}"
            print(f"✅ test_load_config_missing_field PASSED (error: {msg})")
    finally:
        os.unlink(tmp_path)


def test_load_config_file_not_exist():
    """测试配置文件不存在时降级到环境变量（环境变量也未设置时报错）"""
    # 清除可能存在的环境变量
    for env_var in ENV_VAR_MAP.values():
        os.environ.pop(env_var, None)

    try:
        load_config("/tmp/nonexistent_config_12345.json")
        assert False, "应该抛出 ConfigError"
    except ConfigError as e:
        msg = str(e)
        assert "环境变量" in msg or "不存在" in msg, f"错误信息应提及环境变量或文件不存在: {msg}"
        print(f"✅ test_load_config_file_not_exist PASSED (error: {msg})")


def test_load_config_env_fallback():
    """测试配置文件不存在时从环境变量加载"""
    env_values = {
        "ALIBABA_CLOUD_ACCESS_KEY_ID": "env_ak",
        "ALIBABA_CLOUD_ACCESS_KEY_SECRET": "env_sk",
    }
    # 设置环境变量
    for k, v in env_values.items():
        os.environ[k] = v

    try:
        result = load_config("/tmp/nonexistent_config_12345.json")
        assert result["access_key_id"] == "env_ak"
        assert result["access_key_secret"] == "env_sk"
        print("✅ test_load_config_env_fallback PASSED")
    finally:
        # 清理环境变量
        for k in env_values:
            os.environ.pop(k, None)


# ---------------------------------------------------------------------------
# QueryParams 测试
# ---------------------------------------------------------------------------

def test_query_params_basic():
    """测试 QueryParams 基本功能"""
    params = QueryParams(log_type="ndr_attack_log")
    assert params.to_query_string() == "log_type : ndr_attack_log"
    print("✅ test_query_params_basic PASSED")


def test_query_params_with_sql():
    """测试 QueryParams 带自定义 SQL"""
    params = QueryParams(log_type="ndr_proto_log", sql="src_ip = '1.2.3.4'")
    qs = params.to_query_string()
    assert "ndr_proto_log" in qs
    assert "src_ip = '1.2.3.4'" in qs
    print(f"✅ test_query_params_with_sql PASSED (query: {qs})")


def test_query_params_scan_mode():
    """测试 QueryParams 扫描模式 SQL（含 | 分隔符）"""
    # HTTP 协议扫描模式
    params = QueryParams(
        log_type="ndr_proto_log",
        sql="* and l7_protocol : HTTP | set session mode=scan; select request_header, response_info"
    )
    qs = params.to_query_string()
    assert "log_type : ndr_proto_log" in qs
    assert "l7_protocol : HTTP" in qs
    assert "set session mode=scan" in qs
    assert "request_header" in qs
    assert "response_info" in qs
    print(f"✅ test_query_params_scan_mode PASSED (query: {qs})")


def test_query_params_scan_mode_star_only():
    """测试 QueryParams 扫描模式 SQL（搜索条件仅为 *）"""
    params = QueryParams(
        log_type="ndr_attack_log",
        sql="* | set session mode=scan; select req_trans_data, resp_trans_data"
    )
    qs = params.to_query_string()
    assert "log_type : ndr_attack_log" in qs
    assert "set session mode=scan" in qs
    assert "req_trans_data" in qs
    # 搜索条件为 * 时不应重复出现额外搜索条件
    assert qs.startswith("* and log_type : ndr_attack_log |")
    print(f"✅ test_query_params_scan_mode_star_only PASSED (query: {qs})")


def test_query_params_scan_mode_with_filter():
    """测试 QueryParams 扫描模式 SQL（带额外搜索条件）"""
    params = QueryParams(
        log_type="ndr_proto_log",
        sql="* and l7_protocol : NTP | set session mode=scan; select req_trans_data, resp_trans_data"
    )
    qs = params.to_query_string()
    assert "log_type : ndr_proto_log" in qs
    assert "l7_protocol : NTP" in qs
    assert "set session mode=scan" in qs
    assert "req_trans_data" in qs
    assert "resp_trans_data" in qs
    print(f"✅ test_query_params_scan_mode_with_filter PASSED (query: {qs})")


def test_query_params_time_range_default():
    """测试 QueryParams 默认时间范围（最近 1 小时）"""
    params = QueryParams(log_type="ndr_attack_log")
    ft, tt = params.get_time_range()
    now = int(time.time())
    # 允许几秒误差
    assert abs(tt - now) < 5, f"to_time 应接近当前时间: {tt} vs {now}"
    assert abs(ft - (now - 3600)) < 5, f"from_time 应接近 1 小时前: {ft} vs {now - 3600}"
    print("✅ test_query_params_time_range_default PASSED")


def test_query_params_time_range_custom():
    """测试 QueryParams 自定义时间范围"""
    params = QueryParams(log_type="ndr_attack_log", from_time=1000, to_time=2000)
    ft, tt = params.get_time_range()
    assert ft == 1000 and tt == 2000
    print("✅ test_query_params_time_range_custom PASSED")


def test_query_params_from_dict():
    """测试 QueryParams.from_dict"""
    d = {"sql": "SELECT *", "from_time": 100, "to_time": 200}
    params = QueryParams.from_dict(d, "ndr_attack_log")
    assert params.log_type == "ndr_attack_log"
    assert params.sql == "SELECT *"
    assert params.from_time == 100
    assert params.to_time == 200
    print("✅ test_query_params_from_dict PASSED")


# ---------------------------------------------------------------------------
# QueryResult 测试
# ---------------------------------------------------------------------------

def test_query_result_success():
    """测试 QueryResult 成功结果序列化"""
    result = QueryResult(status="success", data=[{"ip": "1.2.3.4"}], count=1)
    d = result.to_dict()
    assert d["status"] == "success"
    assert d["count"] == 1
    assert len(d["data"]) == 1
    print(f"✅ test_query_result_success PASSED (dict: {d})")


def test_query_result_error():
    """测试 QueryResult 错误结果序列化"""
    result = QueryResult(status="error", message="SLS query failed")
    d = result.to_dict()
    assert d["status"] == "error"
    assert d["message"] == "SLS query failed"
    assert "data" not in d  # error 结果不应包含 data
    print(f"✅ test_query_result_error PASSED (dict: {d})")


def test_query_result_roundtrip():
    """测试 QueryResult 序列化/反序列化往返"""
    original = QueryResult(status="success", data=[{"a": "1"}, {"b": "2"}], count=2)
    d = original.to_dict()
    restored = QueryResult.from_dict(d)
    assert restored.status == original.status
    assert restored.data == original.data
    assert restored.count == original.count
    print("✅ test_query_result_roundtrip PASSED")


# ---------------------------------------------------------------------------
# 异常类测试
# ---------------------------------------------------------------------------

def test_custom_exceptions():
    """测试自定义异常类"""
    try:
        raise ConfigError("test config error")
    except ConfigError as e:
        assert str(e) == "test config error"

    try:
        raise QueryError("test query error")
    except QueryError as e:
        assert str(e) == "test query error"

    print("✅ test_custom_exceptions PASSED")


# ---------------------------------------------------------------------------
# create_sls_client 测试（仅验证函数可调用，不实际连接）
# ---------------------------------------------------------------------------

def test_create_sls_client():
    """测试 create_sls_client 可正常创建 LogClient 实例"""
    from aliyun.log import LogClient

    client = create_sls_client(
        "cn-hangzhou.log.aliyuncs.com", "fake_ak", "fake_sk"
    )
    assert isinstance(client, LogClient)
    print("✅ test_create_sls_client PASSED")


def test_derive_endpoint():
    """测试从 project 名称推导 endpoint"""
    ep = derive_endpoint("cloudfirewall-project-1148122239160443-cn-hangzhou")
    assert ep == "cn-hangzhou.log.aliyuncs.com", f"endpoint 不匹配: {ep}"

    ep2 = derive_endpoint("cloudfirewall-project-123456-ap-southeast-1")
    assert ep2 == "ap-southeast-1.log.aliyuncs.com", f"endpoint 不匹配: {ep2}"
    print("✅ test_derive_endpoint PASSED")


def test_logstore_constant():
    """测试 logstore 常量"""
    assert LOGSTORE == "cloudfirewall-logstore"
    print("✅ test_logstore_constant PASSED")


# ---------------------------------------------------------------------------
# 运行所有测试
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    tests = [
        test_load_config_from_file,
        test_load_config_missing_field,
        test_load_config_file_not_exist,
        test_load_config_env_fallback,
        test_query_params_basic,
        test_query_params_with_sql,
        test_query_params_scan_mode,
        test_query_params_scan_mode_star_only,
        test_query_params_scan_mode_with_filter,
        test_query_params_time_range_default,
        test_query_params_time_range_custom,
        test_query_params_from_dict,
        test_query_result_success,
        test_query_result_error,
        test_query_result_roundtrip,
        test_custom_exceptions,
        test_create_sls_client,
        test_derive_endpoint,
        test_logstore_constant,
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
        print("🎉 所有测试通过！基础模块功能正常。")
    else:
        print("⚠️ 有测试失败，请检查。")
