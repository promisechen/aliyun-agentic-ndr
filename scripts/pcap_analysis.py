"""
NDR PCAP 报文分析工具

基于第一期报文留存接口实现：
- 报文留存过滤规则接口
- 报文留存全局配置接口  
- 用量相关接口
- 报文记录检索接口
- PCAP生成任务接口
"""

import json
import os
import time
from typing import Optional, List, Dict, Any
from dataclasses import dataclass, asdict

from aliyunsdkcore.client import AcsClient
from aliyunsdkcore.request import RpcRequest
from aliyunsdkcore.acs_exception.exceptions import ClientException, ServerException


class ConfigError(Exception):
    """配置加载错误"""
    pass


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

NDR_ENDPOINT = "cn-hangzhou"
REQUIRED_CONFIG_FIELDS = ["access_key_id", "access_key_secret"]
ENV_VAR_MAP = {
    "access_key_id": "ALIBABA_CLOUD_ACCESS_KEY_ID",
    "access_key_secret": "ALIBABA_CLOUD_ACCESS_KEY_SECRET",
}

# 协议映射
PROTOCOL_MAP = {
    "TCP": 0,
    "UDP": 1,
    "ICMP": 2,
    "OTHER": 3,
}

# 来源类型
ORIGIN_MANUAL = 1  # 手动留存
ORIGIN_AUTO = 2    # 自动留存

# 网络类型
NET_TYPE_PUBLIC = 0   # 公网
NET_TYPE_PRIVATE = 1  # 私网


# ---------------------------------------------------------------------------
# 配置加载
# ---------------------------------------------------------------------------

def load_config(config_path: str = "config/sls-config.json") -> dict:
    """加载 NDR API 鉴权配置"""
    config = {}
    if os.path.exists(config_path):
        with open(config_path, "r", encoding="utf-8") as f:
            config = json.load(f)
        missing = [f for f in REQUIRED_CONFIG_FIELDS if not config.get(f)]
        if missing:
            raise ConfigError(f"配置文件缺少必要字段：{', '.join(missing)}")
    else:
        for field, env_var in ENV_VAR_MAP.items():
            value = os.environ.get(env_var)
            if value:
                config[field] = value
        missing = [f for f in REQUIRED_CONFIG_FIELDS if not config.get(f)]
        if missing:
            raise ConfigError(f"配置文件不存在且环境变量未设置：{', '.join(missing)}")
    return config


# ---------------------------------------------------------------------------
# NDR API 客户端
# ---------------------------------------------------------------------------

_ndr_api_client_cache = None


def get_ndr_api_client(config_path: str = "config/sls-config.json") -> AcsClient:
    """获取 NDR API 客户端"""
    global _ndr_api_client_cache
    if _ndr_api_client_cache is not None:
        return _ndr_api_client_cache

    config = load_config(config_path)
    ak = config["access_key_id"]
    sk = config["access_key_secret"]

    _ndr_api_client_cache = AcsClient(ak, sk, NDR_ENDPOINT)
    return _ndr_api_client_cache


def reset_ndr_api_client():
    """清除缓存的 NDR API 客户端"""
    global _ndr_api_client_cache
    _ndr_api_client_cache = None


def _call_ndr_api(action: str, params: dict = None) -> dict:
    """
    调用 NDR OpenAPI
    
    Args:
        action: API Action 名称
        params: 业务参数
        
    Returns:
        API 响应结果
    """
    try:
        client = get_ndr_api_client()

        # 创建请求类
        class NdrRequest(RpcRequest):
            def __init__(self):
                super(NdrRequest, self).__init__(
                    'Ndr', '2024-01-24', action, 'ndr', 'openAPI'
                )
                self.set_method('POST')
                self.set_protocol_type('https')

        request = NdrRequest()
        
        # 添加 Origin header（必须在实例化后添加）
        request.add_header('Origin', 'https://ndr.console.aliyun.com')

        # 添加业务参数
        if params:
            for key, value in params.items():
                if value is not None:
                    if isinstance(value, list):
                        # 数组参数：使用 Flat format (e.g., FlowIdList.1, FlowIdList.2)
                        for i, item in enumerate(value, 1):
                            request.add_query_param(f"{key}.{i}", str(item))
                    elif isinstance(value, dict):
                        request.add_query_param(key, json.dumps(value))
                    else:
                        request.add_query_param(key, str(value))

        # 发送请求
        response = client.do_action_with_exception(request)
        result_data = json.loads(response)

        return {"status": "success", "data": result_data}

    except (ClientException, ServerException) as e:
        return {"status": "error", "message": f"NDR API 调用失败：{str(e)}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


# ---------------------------------------------------------------------------
# 辅助函数
# ---------------------------------------------------------------------------

def _build_query(
    ip: Optional[str] = None,
    ip2: Optional[str] = None,
    port: Optional[int] = None,
    port2: Optional[int] = None,
    proto: Optional[str] = None,
    bpf: Optional[str] = None,
    net_type: Optional[int] = None,
    vpc_instance_id: Optional[str] = None,
) -> Optional[str]:
    """
    构建 Query 查询条件
    
    Args:
        ip: 源ip or 目的ip
        ip2: 源ip or 目的ip
        port: 源port or 目的port
        port2: 源port or 目的port
        proto: 协议 (TCP/UDP/ICMP/OTHER)
        bpf: bpf 语句
        net_type: 网络类型 (0公网, 1私网)
        vpc_instance_id: VPC实例ID
        
    Returns:
        JSON 格式的查询字符串
    """
    query = {}
    if ip:
        query["ip"] = ip
    if ip2:
        query["ip2"] = ip2
    if port is not None:
        query["port"] = port
    if port2 is not None:
        query["port2"] = port2
    if proto:
        query["proto"] = PROTOCOL_MAP.get(proto.upper(), 0)
    if bpf:
        query["bpf"] = bpf
    if net_type is not None:
        query["netType"] = net_type
    if vpc_instance_id:
        query["vpcInstanceId"] = vpc_instance_id
    
    return json.dumps(query) if query else None


def _sec_to_ms(timestamp: int) -> int:
    """秒级时间戳转毫秒级"""
    if timestamp < 1e12:  # 判断是秒级还是毫秒级
        return timestamp * 1000
    return timestamp


# ---------------------------------------------------------------------------
# 报文留存过滤规则接口
# ---------------------------------------------------------------------------

def create_packet_filter_rule(
    name: str,
    filter_type: int,
    content: dict,
    max_bytes_per_flow: Optional[int] = None,
    time_type: Optional[int] = None,
    time_config: Optional[str] = None,
) -> dict:
    """
    创建报文留存过滤规则 (CreatePacketFilterRule)
    
    Args:
        name: 规则名称，限制50个字符
        filter_type: 1白名单, 2黑名单
        content: 规则内容 (dict，会被转为JSON字符串)
        max_bytes_per_flow: 每条流最大留存字节数 (1024~500*1024*1024)
        time_type: 时间配置类型 (1不限制, 2固定时长, 3单次时间段, 4重复周期)
        time_config: 时间配置字符串
    """
    params = {
        "Name": name,
        "FilterType": filter_type,
        "Content": json.dumps(content),
    }
    if max_bytes_per_flow:
        params["MaxBytesPerFlow"] = max_bytes_per_flow
    if time_type:
        params["TimeType"] = time_type
    if time_config:
        params["TimeConfig"] = time_config
    
    return _call_ndr_api("CreatePacketFilterRule", params)


def list_packet_filter_rule(
    search_type: Optional[str] = None,
    search_value: Optional[str] = None,
    filter_status: Optional[int] = None,
    order_by: Optional[str] = None,
    order_type: Optional[str] = None,
    page: Optional[int] = None,
    page_size: Optional[int] = None,
) -> dict:
    """
    列出报文留存过滤规则 (ListPacketFilterRule)
    
    Args:
        search_type: 搜索类型 (name)
        search_value: 搜索值
        filter_status: 规则状态 (1未执行, 2进行中, 3暂停中, 4已完成)
        order_by: 排序字段 (createTime, startTime, endTime)
        order_type: 排序方式 (desc, asc)
        page: 页码，默认1
        page_size: 每页条数，默认20
    """
    params = {}
    if search_type:
        params["SearchType"] = search_type
    if search_value:
        params["SearchValue"] = search_value
    if filter_status:
        params["FilterStatus"] = filter_status
    if order_by:
        params["OrderBy"] = order_by
    if order_type:
        params["OrderType"] = order_type
    if page:
        params["Page"] = page
    if page_size:
        params["PageSize"] = page_size
    
    return _call_ndr_api("ListPacketFilterRule", params)


def describe_packet_filter_rule(filter_rule_id: int) -> dict:
    """
    获取报文留存过滤规则详情 (DescribePacketFilterRule)
    
    Args:
        filter_rule_id: 规则ID
    """
    return _call_ndr_api("DescribePacketFilterRule", {"FilterRuleId": filter_rule_id})


def update_packet_filter_rule(
    filter_rule_id: int,
    name: str,
    filter_type: int,
    content: dict,
    max_bytes_per_flow: Optional[int] = None,
    time_type: Optional[int] = None,
    time_config: Optional[str] = None,
) -> dict:
    """
    更新报文留存过滤规则 (UpdatePacketFilterRule)
    
    Args:
        filter_rule_id: 规则ID
        name: 规则名称
        filter_type: 1白名单, 2黑名单
        content: 规则内容
        max_bytes_per_flow: 每条流最大留存字节数
        time_type: 时间配置类型
        time_config: 时间配置
    """
    params = {
        "FilterRuleId": filter_rule_id,
        "Name": name,
        "FilterType": filter_type,
        "Content": json.dumps(content),
    }
    if max_bytes_per_flow:
        params["MaxBytesPerFlow"] = max_bytes_per_flow
    if time_type:
        params["TimeType"] = time_type
    if time_config:
        params["TimeConfig"] = time_config
    
    return _call_ndr_api("UpdatePacketFilterRule", params)


def stop_packet_filter_rule(filter_rule_id: int) -> dict:
    """
    停止报文留存过滤规则 (StopPacketFilterRule)
    
    Args:
        filter_rule_id: 规则ID
    """
    return _call_ndr_api("StopPacketFilterRule", {"FilterRuleId": filter_rule_id})


def delete_packet_filter_rule(filter_rule_id_list: List[int]) -> dict:
    """
    删除报文留存过滤规则 (DeletePacketFilterRule)
    
    Args:
        filter_rule_id_list: 规则ID列表
    """
    return _call_ndr_api("DeletePacketFilterRule", {"FilterRuleIdList": filter_rule_id_list})


# ---------------------------------------------------------------------------
# 报文留存全局配置接口
# ---------------------------------------------------------------------------

def describe_packet_global_config() -> dict:
    """
    获取报文留存全局配置 (DescribePacketGlobalConfig)
    """
    return _call_ndr_api("DescribePacketGlobalConfig")


def update_packet_global_config(alert_save_mode: str) -> dict:
    """
    更新报文留存全局配置 (UpdatePacketGlobalConfig)
    
    Args:
        alert_save_mode: 攻击报文留存模式 (1tuple, 2tuple, 5tuple)
    """
    return _call_ndr_api("UpdatePacketGlobalConfig", {"AlertSaveMode": alert_save_mode})


# ---------------------------------------------------------------------------
# 用量相关接口
# ---------------------------------------------------------------------------

def describe_packet_used_bytes() -> dict:
    """
    获取报文当前存储用量 (DescribePacketUsedBytes)
    
    Returns:
        PacketUsedBytes: 手动留存用量/总使用量
        PacketQuotaBytes: 上限
        AttackPacketUsedBytes: 攻击报文用量
        AttackPacketQuotaBytes: 攻击报文留存上限
    """
    return _call_ndr_api("DescribePacketUsedBytes")


def modify_packet_quota(packet_quota_bytes: int) -> dict:
    """
    设置报文留存容量上限 (ModifyPacketQuota)
    
    Args:
        packet_quota_bytes: 容量上限（字节）
    """
    return _call_ndr_api("ModifyPacketQuota", {"PacketQuotaBytes": packet_quota_bytes})


def describe_clear_packet_auth_info() -> dict:
    """
    查询清空报文可用次数 (DescribeClearPacketAuthInfo)
    
    Returns:
        AvailableTimes: 可用的清理次数
        RuningPacketFilterRuleCount: 当前还在运行的报文过滤规则数量
    """
    return _call_ndr_api("DescribeClearPacketAuthInfo")


def clear_packet(origins: List[int]) -> dict:
    """
    清空报文存储用量 (ClearPacket)
    
    Args:
        origins: 要清理的报文类型列表 [1手动留存, 2自动留存]，当前仅支持1
    """
    return _call_ndr_api("ClearPacket", {"Origins": origins})


def describe_clear_packet_progress() -> dict:
    """
    查询清空报文进度 (DescribeClearPacketProgress)
    
    Returns:
        startTime: 开始时间
        status: 0待执行, 1进行中, 2完成, 3失败
        progress: 进度 (0-1)
    """
    return _call_ndr_api("DescribeClearPacketProgress")


def cancel_clear_packet() -> dict:
    """
    取消进行中的清空报文 (CancelClearPacket)
    """
    return _call_ndr_api("CancelClearPacket")


# ---------------------------------------------------------------------------
# 报文记录检索接口
# ---------------------------------------------------------------------------

def list_packet_record(
    origin: int,
    query: Optional[str] = None,
    from_time: Optional[int] = None,
    to_time: Optional[int] = None,
    order_by: Optional[str] = None,
    order_type: Optional[str] = None,
    page: Optional[int] = None,
    page_size: Optional[int] = None,
) -> dict:
    """
    列出报文记录 (ListPacketRecord)
    
    Args:
        origin: 来源 (1手动留存, 2自动留存)
        query: 查询条件 (JSON字符串，可用_build_query构建)
        from_time: 查询开始时间 (毫秒级时间戳)
        to_time: 查询结束时间 (毫秒级时间戳)
        order_by: 排序字段 (startTime)
        order_type: 排序方式 (desc, asc)
        page: 页码，默认1
        page_size: 每页条数，默认20
        
    Returns:
        List: 报文记录列表
            - FlowId: 流ID
            - NetType: 网络类型 (0公网, 1私网)
            - SrcIp, SrcPort, SrcVpcInstanceId
            - DstIp, DstPort, DstVpcInstanceId
            - L4Protocol: 协议 (0tcp, 1udp, 2icmp, 3other)
            - Origin: 数据来源
    """
    params = {"Origin": origin}
    if query:
        params["Query"] = query
    if from_time:
        params["FromTime"] = _sec_to_ms(from_time)
    if to_time:
        params["ToTime"] = _sec_to_ms(to_time)
    if order_by:
        params["OrderBy"] = order_by
    if order_type:
        params["OrderType"] = order_type
    if page:
        params["Page"] = page
    if page_size:
        params["PageSize"] = page_size
    
    result = _call_ndr_api("ListPacketRecord", params)
    if result["status"] == "success":
        result["total"] = result["data"].get("TotalCount", 0)
    return result


def list_packet_record_summary(
    origin: int,
    flow_id_list: List[str],
    net_type: Optional[int] = None,
    query: Optional[str] = None,
    from_time: Optional[int] = None,
    to_time: Optional[int] = None,
) -> dict:
    """
    列出报文记录统计信息 (ListPacketRecordSummery)
    
    Args:
        origin: 来源 (1手动留存, 2自动留存)
        flow_id_list: 流ID列表
        net_type: 网络类型 (0公网, 1私网)
        query: 查询条件
        from_time: 查询开始时间 (毫秒级)
        to_time: 查询结束时间 (毫秒级)
        
    Returns:
        TotalCount: 总数
        List: 统计列表
            - FlowId: 流ID
            - StartTime, EndTime: 毫秒级时间戳
            - PacketNum: 报文个数
            - PacketBytes: 报文字节数
    """
    params = {
        "Origin": origin,
        "FlowIdList": flow_id_list,
    }
    if net_type is not None:
        params["NetType"] = net_type
    if query:
        params["Query"] = query
    if from_time:
        params["FromTime"] = _sec_to_ms(from_time)
    if to_time:
        params["ToTime"] = _sec_to_ms(to_time)
    
    return _call_ndr_api("ListPacketRecordSummery", params)


def describe_packet_record_total_count(
    origin: int,
    net_type: Optional[int] = None,
    query: Optional[str] = None,
    from_time: Optional[int] = None,
    to_time: Optional[int] = None,
) -> dict:
    """
    获取报文记录总量信息 (DescribePacketRecordTotalCount)
    
    Args:
        origin: 来源 (1手动留存, 2自动留存)
        net_type: 网络类型
        query: 查询条件
        from_time: 开始时间 (毫秒级)
        to_time: 结束时间 (毫秒级)
        
    Returns:
        TotalFlowCount: 总流数
        TotalPacketCount: 总报文数
    """
    params = {"Origin": origin}
    if net_type is not None:
        params["NetType"] = net_type
    if query:
        params["Query"] = query
    if from_time:
        params["FromTime"] = _sec_to_ms(from_time)
    if to_time:
        params["ToTime"] = _sec_to_ms(to_time)
    
    return _call_ndr_api("DescribePacketRecordTotalCount", params)


def describe_packet_record_ip_statistics(
    origin: int,
    net_type: Optional[int] = None,
    query: Optional[str] = None,
    from_time: Optional[int] = None,
    to_time: Optional[int] = None,
) -> dict:
    """
    获取报文记录IP维度统计信息 (DescribePacketRecordIpStatistics)
    
    Returns:
        TopIpList: IP地址top10
        TopPeerIpList: 对端IP地址top10
    """
    params = {"Origin": origin}
    if net_type is not None:
        params["NetType"] = net_type
    if query:
        params["Query"] = query
    if from_time:
        params["FromTime"] = _sec_to_ms(from_time)
    if to_time:
        params["ToTime"] = _sec_to_ms(to_time)
    
    return _call_ndr_api("DescribePacketRecordIpStatistics", params)


def describe_packet_record_port_statistics(
    origin: int,
    net_type: Optional[int] = None,
    query: Optional[str] = None,
    from_time: Optional[int] = None,
    to_time: Optional[int] = None,
) -> dict:
    """
    获取报文记录端口维度统计信息 (DescribePacketRecordPortStatistics)
    
    Returns:
        TopPortList: 端口top10
        TopPeerPortList: 对端端口top10
    """
    params = {"Origin": origin}
    if net_type is not None:
        params["NetType"] = net_type
    if query:
        params["Query"] = query
    if from_time:
        params["FromTime"] = _sec_to_ms(from_time)
    if to_time:
        params["ToTime"] = _sec_to_ms(to_time)
    
    return _call_ndr_api("DescribePacketRecordPortStatistics", params)


def describe_packet_record_protocol_statistics(
    origin: int,
    net_type: Optional[int] = None,
    query: Optional[str] = None,
    from_time: Optional[int] = None,
    to_time: Optional[int] = None,
) -> dict:
    """
    获取报文记录协议维度统计信息 (DescribePacketRecordProtocolStatistics)
    
    Returns:
        TopProtocolList: IP协议top列表
    """
    params = {"Origin": origin}
    if net_type is not None:
        params["NetType"] = net_type
    if query:
        params["Query"] = query
    if from_time:
        params["FromTime"] = _sec_to_ms(from_time)
    if to_time:
        params["ToTime"] = _sec_to_ms(to_time)
    
    return _call_ndr_api("DescribePacketRecordProtocolStatistics", params)


def describe_packet_record_histograms(
    origin: int,
    net_type: Optional[int] = None,
    query: Optional[str] = None,
    from_time: Optional[int] = None,
    to_time: Optional[int] = None,
) -> dict:
    """
    获取报文记录时间分布统计信息 (DescribePacketRecordHistograms)
    
    Returns:
        List: 时间分布列表 (默认返回60个元素)
            - FromTime, ToTime: 毫秒时间戳
            - PktCount: 报文数
    """
    params = {"Origin": origin}
    if net_type is not None:
        params["NetType"] = net_type
    if query:
        params["Query"] = query
    if from_time:
        params["FromTime"] = _sec_to_ms(from_time)
    if to_time:
        params["ToTime"] = _sec_to_ms(to_time)
    
    return _call_ndr_api("DescribePacketRecordHistograms", params)


# ---------------------------------------------------------------------------
# PCAP生成任务接口
# ---------------------------------------------------------------------------

def create_pcap_task(
    origin: int,
    flow_id_list: Optional[List[str]] = None,
    query: Optional[str] = None,
    from_time: Optional[int] = None,
    to_time: Optional[int] = None,
) -> dict:
    """
    创建生成PCAP包任务 (CreatePcapTask)
    
    Args:
        origin: 来源 (1手动留存, 2自动留存)
        flow_id_list: 选择的流id列表，支持同时下载多条流
        query: 查询条件，用于全量下载
        from_time: 查询开始时间 (毫秒级时间戳)
        to_time: 查询结束时间 (毫秒级时间戳)
        
    Returns:
        PcapTaskId: 任务ID
    """
    params = {"Origin": origin}
    if flow_id_list:
        params["FlowIdList"] = flow_id_list
    if query:
        params["Query"] = query
    if from_time:
        params["FromTime"] = _sec_to_ms(from_time)
    if to_time:
        params["ToTime"] = _sec_to_ms(to_time)
    
    return _call_ndr_api("CreatePcapTask", params)


def list_pcap_task(
    search_type: Optional[str] = None,
    search_value: Optional[str] = None,
    order_by: Optional[str] = None,
    order_type: Optional[str] = None,
    page: Optional[int] = None,
    page_size: Optional[int] = None,
) -> dict:
    """
    列出PCAP生成任务 (ListPcapTask)
    
    Args:
        search_type: 搜索项 (pcapTaskId, query)
        search_value: 搜索值
        order_by: 排序字段 (startTime)
        order_type: 排序方式 (desc, asc)
        page: 页码，默认1
        page_size: 每页条数，默认20
        
    Returns:
        TotalCount: 总数
        List: 任务列表
            - Id: 任务ID
            - CreateTime: 创建时间
            - Query: 检索条件
            - FlowIdList: 流ID列表
            - StartTime, EndTime: 秒级时间戳
            - RemainTime: 任务有效期天数
            - PacketCount: 报文数
            - TaskStatus: 0未执行, 1进行中, 2已结束
    """
    params = {}
    if search_type:
        params["SearchType"] = search_type
    if search_value:
        params["SearchValue"] = search_value
    if order_by:
        params["OrderBy"] = order_by
    if order_type:
        params["OrderType"] = order_type
    if page:
        params["Page"] = page
    if page_size:
        params["PageSize"] = page_size
    
    result = _call_ndr_api("ListPcapTask", params)
    if result["status"] == "success":
        result["total"] = result["data"].get("TotalCount", 0)
    return result


def stop_pcap_task(pcap_task_id: int) -> dict:
    """
    停止生成PCAP包任务 (StopPcapTask)
    
    Args:
        pcap_task_id: 任务ID
    """
    return _call_ndr_api("StopPcapTask", {"PcapTaskId": pcap_task_id})


def delete_pcap_task(pcap_task_id: int) -> dict:
    """
    删除生成PCAP包任务 (DeletePcapTask)
    
    Args:
        pcap_task_id: 任务ID
    """
    return _call_ndr_api("DeletePcapTask", {"PcapTaskId": pcap_task_id})


def describe_pcap_task_download_url(pcap_task_id: int) -> dict:
    """
    获取生成PCAP包任务的下载链接 (DescribePcapTaskDownloadUrl)
    
    Args:
        pcap_task_id: 任务ID
        
    Returns:
        PcapDownloadUrl: 下载链接
        ExpiredAt: 过期时间 (秒级)
    """
    return _call_ndr_api("DescribePcapTaskDownloadUrl", {"PcapTaskId": pcap_task_id})


def describe_pcap_task_running_count() -> dict:
    """
    获取未完成的PCAP包任务数量 (DescribePcapTaskRunningCount)
    
    Returns:
        PcapTaskRunningCount: 进行中任务数量
    """
    return _call_ndr_api("DescribePcapTaskRunningCount")


def download_pcap_file(
    pcap_task_id: int,
    output_path: Optional[str] = None,
    timeout: int = 30,
) -> dict:
    """
    获取PCAP下载链接并立即下载文件
    
    由于下载链接有效期很短（约60秒），此方法会：
    1. 立即获取下载链接
    2. 使用curl立即下载文件
    
    Args:
        pcap_task_id: 任务ID
        output_path: 输出文件路径，默认为 /tmp/pcap_task_{id}.pcap
        timeout: 下载超时时间（秒）
        
    Returns:
        {"status": "success", "file_path": "...", "file_size": xxx}
        或 {"status": "error", "message": "..."}
    """
    import subprocess
    import os
    
    # 步骤1: 获取下载链接
    url_result = describe_pcap_task_download_url(pcap_task_id)
    
    if url_result["status"] != "success":
        return url_result
    
    download_url = url_result["data"].get("Data", {}).get("PcapDownloadUrl")
    if not download_url:
        return {
            "status": "error",
            "message": "任务尚未完成，暂无下载链接",
        }
    
    # 步骤2: 确定输出路径
    if not output_path:
        output_path = f"/tmp/pcap_task_{pcap_task_id}.pcap"
    
    # 步骤3: 立即下载（使用curl，添加Referer头）
    try:
        cmd = [
            "curl", "-L", "-o", output_path,
            "-H", "Referer: https://ndr.console.aliyun.com/",
            "--max-time", str(timeout),
            download_url
        ]
        
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        
        if result.returncode != 0:
            stderr = result.stderr.decode('utf-8') if result.stderr else ""
            return {
                "status": "error",
                "message": f"下载失败: {stderr}",
            }
        
        # 检查文件大小
        file_size = os.path.getsize(output_path)
        
        # 检查是否是XML错误（文件太小可能是错误信息）
        if file_size < 1000:
            with open(output_path, 'r') as f:
                content = f.read()
            if 'Error' in content or 'AccessDenied' in content:
                return {
                    "status": "error",
                    "message": "下载链接已过期或无权访问，请重新获取",
                    "detail": content[:200],
                }
        
        return {
            "status": "success",
            "data": {
                "file_path": output_path,
                "file_size": file_size,
                "task_id": pcap_task_id,
                "message": f"PCAP文件已下载: {output_path} ({file_size} bytes)",
            }
        }
        
    except Exception as e:
        return {
            "status": "error",
            "message": f"下载过程出错: {str(e)}",
        }


def create_and_download_pcap_task(
    origin: int,
    output_path: Optional[str] = None,
    flow_id_list: Optional[List[str]] = None,
    query: Optional[str] = None,
    from_time: Optional[int] = None,
    to_time: Optional[int] = None,
    wait_for_completion: bool = True,
    poll_interval: int = 5,
    max_wait_time: int = 300,
) -> dict:
    """
    创建PCAP任务并等待完成后自动下载
    
    完整工作流：
    1. 创建PCAP下载任务
    2. 轮询等待任务完成
    3. 获取下载链接并立即下载
    
    Args:
        origin: 来源 (1手动留存, 2自动留存)
        output_path: 输出文件路径
        flow_id_list: 流ID列表
        query: 查询条件JSON字符串
        from_time: 开始时间 (秒级时间戳)
        to_time: 结束时间 (秒级时间戳)
        wait_for_completion: 是否等待任务完成
        poll_interval: 轮询间隔（秒）
        max_wait_time: 最大等待时间（秒）
        
    Returns:
        包含任务ID和下载文件路径的结果
    """
    import time as time_module
    
    # 步骤1: 创建任务
    create_result = create_pcap_task(
        origin=origin,
        flow_id_list=flow_id_list,
        query=query,
        from_time=from_time,
        to_time=to_time,
    )
    
    if create_result["status"] != "success":
        return create_result
    
    pcap_task_id = create_result["data"].get("Data", {}).get("PcapTaskId")
    if not pcap_task_id:
        return {
            "status": "error",
            "message": "创建任务成功但未返回 TaskId",
        }
    
    # 如果不等待完成，直接返回任务ID
    if not wait_for_completion:
        return {
            "status": "success",
            "data": {
                "task_id": pcap_task_id,
                "message": "任务已创建，请稍后手动下载",
            }
        }
    
    # 步骤2: 等待任务完成
    elapsed_time = 0
    while elapsed_time < max_wait_time:
        # 获取任务列表查看状态
        task_list = list_pcap_task(search_type="pcapTaskId", search_value=str(pcap_task_id))
        
        if task_list["status"] == "success":
            tasks = task_list["data"].get("Data", {}).get("List", [])
            if tasks:
                task_status = tasks[0].get("TaskStatus")
                if task_status == 2:  # 2 = 已结束
                    break
        
        time_module.sleep(poll_interval)
        elapsed_time += poll_interval
    
    # 步骤3: 下载文件
    download_result = download_pcap_file(pcap_task_id, output_path)
    
    if download_result["status"] != "success":
        return {
            "status": "success",
            "data": {
                "task_id": pcap_task_id,
                "message": f"任务已完成，但下载失败: {download_result.get('message')}",
            }
        }
    
    return {
        "status": "success",
        "data": {
            "task_id": pcap_task_id,
            "file_path": download_result["data"]["file_path"],
            "file_size": download_result["data"]["file_size"],
            "message": f"任务创建并下载成功: {download_result['data']['file_path']}",
        }
    }


# ---------------------------------------------------------------------------
# 基于五元组的便捷工作流
# ---------------------------------------------------------------------------

def query_and_create_pcap_task_by_five_tuple(
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    protocol: Optional[str] = None,
    from_time: Optional[int] = None,
    to_time: Optional[int] = None,
    origin: int = ORIGIN_MANUAL,
    net_type: Optional[int] = None,
    auto_create_task: bool = True,
) -> dict:
    """
    基于五元组查询报文记录并可选创建PCAP下载任务
    
    工作流程：
    1. 根据五元组构建查询条件
    2. 查询匹配的报文记录 (ListPacketRecord)
    3. 获取流ID列表
    4. 创建PCAP下载任务 (CreatePcapTask)
    
    Args:
        src_ip: 源IP
        dst_ip: 目的IP
        src_port: 源端口
        dst_port: 目的端口
        protocol: 协议 (TCP/UDP/ICMP/OTHER)
        from_time: 开始时间 (秒级时间戳，会自动转为毫秒)
        to_time: 结束时间 (秒级时间戳)
        origin: 来源 (1手动留存, 2自动留存)
        net_type: 网络类型 (0公网, 1私网)
        auto_create_task: 是否自动创建下载任务
        
    Returns:
        包含查询结果和任务信息的字典
    """
    # 构建查询条件
    query = _build_query(
        ip=src_ip,
        ip2=dst_ip,
        port=src_port,
        port2=dst_port,
        proto=protocol,
        net_type=net_type,
    )
    
    # 查询报文记录
    record_result = list_packet_record(
        origin=origin,
        query=query,
        from_time=from_time,
        to_time=to_time,
        page=1,
        page_size=100,  # 获取最多100条流
    )
    
    if record_result["status"] != "success":
        return record_result
    
    records = record_result["data"].get("List", [])
    if not records:
        return {
            "status": "success",
            "data": {
                "records": [],
                "record_count": 0,
                "task_created": False,
                "message": "未找到匹配的报文记录",
            }
        }
    
    # 提取流ID列表
    flow_id_list = [r["FlowId"] for r in records if "FlowId" in r]
    
    result = {
        "status": "success",
        "data": {
            "records": records,
            "record_count": len(records),
            "flow_id_list": flow_id_list,
            "task_created": False,
        }
    }
    
    # 自动创建PCAP任务
    if auto_create_task and flow_id_list:
        task_result = create_pcap_task(
            origin=origin,
            flow_id_list=flow_id_list,
            from_time=from_time,
            to_time=to_time,
        )
        
        if task_result["status"] == "success":
            result["data"]["task_created"] = True
            result["data"]["task_id"] = task_result["data"].get("PcapTaskId")
            result["data"]["task_info"] = task_result["data"]
        else:
            result["data"]["task_error"] = task_result.get("message")
    
    return result


# ---------------------------------------------------------------------------
# MCP 工具注册
# ---------------------------------------------------------------------------

PCAP_TOOLS = [
    {
        "name": "list_packet_record",
        "description": "列出报文记录。根据来源类型、时间范围和查询条件检索报文流记录。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "origin": {"type": "integer", "description": "来源 (1手动留存, 2自动留存)"},
                "query": {"type": "string", "description": "查询条件JSON字符串"},
                "from_time": {"type": "integer", "description": "开始时间 (秒级时间戳)"},
                "to_time": {"type": "integer", "description": "结束时间 (秒级时间戳)"},
                "page": {"type": "integer", "description": "页码，默认1"},
                "page_size": {"type": "integer", "description": "每页条数，默认20"},
            },
            "required": ["origin"],
        },
    },
    {
        "name": "create_pcap_task",
        "description": "创建PCAP下载任务。根据流ID列表或查询条件生成PCAP包下载任务。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "origin": {"type": "integer", "description": "来源 (1手动留存, 2自动留存)"},
                "flow_id_list": {"type": "array", "description": "流ID列表"},
                "query": {"type": "string", "description": "查询条件JSON字符串"},
                "from_time": {"type": "integer", "description": "开始时间 (秒级时间戳)"},
                "to_time": {"type": "integer", "description": "结束时间 (秒级时间戳)"},
            },
            "required": ["origin"],
        },
    },
    {
        "name": "describe_pcap_task_download_url",
        "description": "获取PCAP任务下载链接。查询指定任务的下载URL和过期时间。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pcap_task_id": {"type": "integer", "description": "任务ID"},
            },
            "required": ["pcap_task_id"],
        },
    },
    {
        "name": "download_pcap_file",
        "description": "获取PCAP下载链接并立即下载文件。由于链接有效期很短（约60秒），此方法会自动获取链接并立即下载。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pcap_task_id": {"type": "integer", "description": "任务ID"},
                "output_path": {"type": "string", "description": "输出文件路径，默认为/tmp/pcap_task_{id}.pcap"},
                "timeout": {"type": "integer", "description": "下载超时时间（秒），默认30"},
            },
            "required": ["pcap_task_id"],
        },
    },
    {
        "name": "list_pcap_task",
        "description": "列出PCAP生成任务。查询所有PCAP下载任务的状态和详情。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "search_type": {"type": "string", "description": "搜索类型 (pcapTaskId, query)"},
                "search_value": {"type": "string", "description": "搜索值"},
                "page": {"type": "integer", "description": "页码"},
                "page_size": {"type": "integer", "description": "每页条数"},
            },
        },
    },
    {
        "name": "query_and_create_pcap_task_by_five_tuple",
        "description": "基于五元组查询报文并创建PCAP任务。根据源IP、目的IP、端口、协议等条件自动查询并创建下载任务。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "src_ip": {"type": "string", "description": "源IP"},
                "dst_ip": {"type": "string", "description": "目的IP"},
                "src_port": {"type": "integer", "description": "源端口"},
                "dst_port": {"type": "integer", "description": "目的端口"},
                "protocol": {"type": "string", "description": "协议 (TCP/UDP/ICMP)"},
                "from_time": {"type": "integer", "description": "开始时间 (秒级时间戳)"},
                "to_time": {"type": "integer", "description": "结束时间 (秒级时间戳)"},
                "origin": {"type": "integer", "description": "来源 (1手动留存, 2自动留存)，默认1"},
                "net_type": {"type": "integer", "description": "网络类型 (0公网, 1私网)"},
                "auto_create_task": {"type": "boolean", "description": "是否自动创建任务，默认true"},
            },
        },
    },
    {
        "name": "describe_packet_used_bytes",
        "description": "获取报文当前存储用量。查询手动留存和攻击报文的存储使用情况。",
        "inputSchema": {"type": "object"},
    },
    {
        "name": "list_packet_filter_rule",
        "description": "列出报文留存过滤规则。查询所有报文过滤规则的状态和详情。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter_status": {"type": "integer", "description": "规则状态 (1未执行, 2进行中, 3暂停中, 4已完成)"},
                "page": {"type": "integer", "description": "页码"},
                "page_size": {"type": "integer", "description": "每页条数"},
            },
        },
    },
]

_PCAP_HANDLERS = {
    "list_packet_record": list_packet_record,
    "create_pcap_task": create_pcap_task,
    "describe_pcap_task_download_url": describe_pcap_task_download_url,
    "download_pcap_file": lambda **kwargs: download_pcap_file(
        pcap_task_id=kwargs.get("pcap_task_id") or kwargs.get("task_id"),
        output_path=kwargs.get("output_path") or kwargs.get("output"),
        timeout=kwargs.get("timeout", 30),
    ),
    "list_pcap_task": list_pcap_task,
    "query_and_create_pcap_task_by_five_tuple": query_and_create_pcap_task_by_five_tuple,
    "describe_packet_used_bytes": describe_packet_used_bytes,
    "list_packet_filter_rule": list_packet_filter_rule,
}


def list_pcap_tools() -> list:
    """返回所有 PCAP 工具的元信息列表"""
    return PCAP_TOOLS


def call_pcap_tool(name: str, args: dict) -> dict:
    """根据工具名称路由到对应的处理函数"""
    handler = _PCAP_HANDLERS.get(name)
    if not handler:
        return {"status": "error", "message": f"未知工具：{name}"}
    return handler(**args)


# ---------------------------------------------------------------------------
# CLI 入口
# ---------------------------------------------------------------------------

def _cli_main():
    import argparse
    
    parser = argparse.ArgumentParser(description="NDR PCAP 报文分析工具")
    subparsers = parser.add_subparsers(dest="command", help="可用命令")
    
    # list_tools
    subparsers.add_parser("list_tools", help="列出所有可用工具")
    
    # list_packet_record
    list_record = subparsers.add_parser("list_packet_record", help="列出报文记录")
    list_record.add_argument("--origin", type=int, required=True, help="来源 (1手动留存, 2自动留存)")
    list_record.add_argument("--src_ip", help="源IP")
    list_record.add_argument("--dst_ip", help="目的IP")
    list_record.add_argument("--src_port", type=int, help="源端口")
    list_record.add_argument("--dst_port", type=int, help="目的端口")
    list_record.add_argument("--protocol", choices=["TCP", "UDP", "ICMP", "OTHER"], help="协议")
    list_record.add_argument("--net_type", type=int, choices=[0, 1], help="网络类型 (0公网, 1私网)")
    list_record.add_argument("--from_time", type=int, help="开始时间 (秒级时间戳)")
    list_record.add_argument("--to_time", type=int, help="结束时间 (秒级时间戳)")
    list_record.add_argument("--page", type=int, default=1, help="页码")
    list_record.add_argument("--page_size", type=int, default=20, help="每页条数")
    
    # create_pcap_task
    create_task = subparsers.add_parser("create_pcap_task", help="创建PCAP下载任务")
    create_task.add_argument("--origin", type=int, required=True, help="来源 (1手动留存, 2自动留存)")
    create_task.add_argument("--flow_ids", help="流ID列表，逗号分隔")
    create_task.add_argument("--src_ip", help="源IP (用于Query查询)")
    create_task.add_argument("--dst_ip", help="目的IP (用于Query查询)")
    create_task.add_argument("--src_port", type=int, help="源端口 (用于Query查询)")
    create_task.add_argument("--dst_port", type=int, help="目的端口 (用于Query查询)")
    create_task.add_argument("--protocol", choices=["TCP", "UDP", "ICMP", "OTHER"], help="协议 (用于Query查询)")
    create_task.add_argument("--net_type", type=int, choices=[0, 1], help="网络类型 (0公网, 1私网)")
    create_task.add_argument("--bpf", help="BPF过滤语句")
    create_task.add_argument("--from_time", type=int, help="开始时间 (秒级时间戳)")
    create_task.add_argument("--to_time", type=int, help="结束时间 (秒级时间戳)")
    
    # describe_pcap_task_download_url
    task_url = subparsers.add_parser("describe_pcap_task_download_url", help="获取任务下载链接")
    task_url.add_argument("--task_id", type=int, required=True, help="任务ID")
    
    # download_pcap_file
    download_cmd = subparsers.add_parser("download_pcap_file", help="获取链接并立即下载PCAP文件")
    download_cmd.add_argument("--task_id", type=int, required=True, help="任务ID")
    download_cmd.add_argument("--output", help="输出文件路径")
    download_cmd.add_argument("--timeout", type=int, default=30, help="下载超时时间（秒）")
    
    # list_pcap_task
    list_task = subparsers.add_parser("list_pcap_task", help="列出PCAP任务")
    list_task.add_argument("--page", type=int, default=1, help="页码")
    list_task.add_argument("--page_size", type=int, default=20, help="每页条数")
    
    # query_and_create_pcap_task_by_five_tuple
    five_tuple = subparsers.add_parser("query_and_create_pcap_task_by_five_tuple", help="基于五元组查询并创建任务")
    five_tuple.add_argument("--src_ip", help="源IP")
    five_tuple.add_argument("--dst_ip", help="目的IP")
    five_tuple.add_argument("--src_port", type=int, help="源端口")
    five_tuple.add_argument("--dst_port", type=int, help="目的端口")
    five_tuple.add_argument("--protocol", choices=["TCP", "UDP", "ICMP", "OTHER"], help="协议")
    five_tuple.add_argument("--from_time", type=int, help="开始时间")
    five_tuple.add_argument("--to_time", type=int, help="结束时间")
    five_tuple.add_argument("--origin", type=int, default=1, help="来源 (1手动, 2自动)")
    five_tuple.add_argument("--net_type", type=int, choices=[0, 1], help="网络类型")
    five_tuple.add_argument("--no_create", action="store_true", help="不自动创建任务")
    
    # describe_packet_used_bytes
    subparsers.add_parser("describe_packet_used_bytes", help="获取存储用量")
    
    # list_packet_filter_rule
    list_rule = subparsers.add_parser("list_packet_filter_rule", help="列出过滤规则")
    list_rule.add_argument("--filter_status", type=int, choices=[1, 2, 3, 4], help="规则状态")
    list_rule.add_argument("--page", type=int, default=1, help="页码")
    list_rule.add_argument("--page_size", type=int, default=20, help="每页条数")
    
    args = parser.parse_args()
    
    if args.command == "list_tools":
        print(json.dumps(list_pcap_tools(), indent=2, ensure_ascii=False))
    
    elif args.command == "list_packet_record":
        query = _build_query(
            ip=args.src_ip,
            ip2=args.dst_ip,
            port=args.src_port,
            port2=args.dst_port,
            proto=args.protocol,
            net_type=args.net_type,
        )
        result = list_packet_record(
            origin=args.origin,
            query=query,
            from_time=args.from_time,
            to_time=args.to_time,
            page=args.page,
            page_size=args.page_size,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
    
    elif args.command == "create_pcap_task":
        flow_id_list = args.flow_ids.split(",") if args.flow_ids else None
        
        # 构建Query查询条件（如果提供了IP、端口等参数）
        query = None
        if any([args.src_ip, args.dst_ip, args.src_port, args.dst_port, args.protocol, args.net_type is not None, args.bpf]):
            query = _build_query(
                ip=args.src_ip,
                ip2=args.dst_ip,
                port=args.src_port,
                port2=args.dst_port,
                proto=args.protocol,
                net_type=args.net_type,
                bpf=args.bpf,
            )
        
        result = create_pcap_task(
            origin=args.origin,
            flow_id_list=flow_id_list,
            query=query,
            from_time=args.from_time,
            to_time=args.to_time,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
    
    elif args.command == "describe_pcap_task_download_url":
        result = describe_pcap_task_download_url(args.task_id)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    
    elif args.command == "download_pcap_file":
        result = download_pcap_file(args.task_id, args.output, args.timeout)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    
    elif args.command == "list_pcap_task":
        result = list_pcap_task(page=args.page, page_size=args.page_size)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    
    elif args.command == "query_and_create_pcap_task_by_five_tuple":
        result = query_and_create_pcap_task_by_five_tuple(
            src_ip=args.src_ip,
            dst_ip=args.dst_ip,
            src_port=args.src_port,
            dst_port=args.dst_port,
            protocol=args.protocol,
            from_time=args.from_time,
            to_time=args.to_time,
            origin=args.origin,
            net_type=args.net_type,
            auto_create_task=not args.no_create,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
    
    elif args.command == "describe_packet_used_bytes":
        result = describe_packet_used_bytes()
        print(json.dumps(result, indent=2, ensure_ascii=False))
    
    elif args.command == "list_packet_filter_rule":
        result = list_packet_filter_rule(
            filter_status=args.filter_status,
            page=args.page,
            page_size=args.page_size,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
    
    else:
        parser.print_help()


if __name__ == "__main__":
    _cli_main()
