#!/usr/bin/env python3
"""
DPI 分析工具 - 简单模式

使用方式:
  python dpi_simple.py start    # 开始采集（收集进程 + 开始抓包）
  python dpi_simple.py stop     # 停止采集并分析

输出:
  - process_table.json    # 进程连接信息
  - capture.pcap          # 原始 PCAP 报文
  - report.json           # 分析报告
  - flows/                # 按流保存的原始数据
"""

import os
import sys
import json
import struct
import socket
import subprocess
import argparse
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Set
from dataclasses import dataclass, field
from collections import defaultdict


# ============================================================================
# 数据模型
# ============================================================================

@dataclass
class ProcessInfo:
    pid: int
    name: str
    cmdline: str


@dataclass
class FiveTuple:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    
    def __hash__(self):
        return hash((self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol))
    
    def __eq__(self, other):
        return (self.src_ip == other.src_ip and self.dst_ip == other.dst_ip and
                self.src_port == other.src_port and self.dst_port == other.dst_port and
                self.protocol == other.protocol)
    
    def to_dict(self):
        return {
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol
        }


@dataclass
class Packet:
    timestamp: float
    five_tuple: FiveTuple
    payload: bytes
    flags: str
    direction: str  # 'request' or 'response'


@dataclass
class Flow:
    five_tuple: FiveTuple
    process: Optional[ProcessInfo]
    packets: List[Packet] = field(default_factory=list)
    host: str = ""
    sni: str = ""
    l7_proto: str = ""  # 应用层协议，来自 tshark 解析，如 http/ssl/ssh/dns
    flow_direction: str = ""  # 'inbound' 本地为服务端 | 'outbound' 本地为客户端 | 'unknown'
    handshake_complete: Optional[bool] = None  # TCP 三次握手是否完整，UDP/非 TCP 为 None
    dpi: dict = field(default_factory=dict)  # tshark DPI 解析结果
    
    def to_dict(self):
        req_cnt  = sum(1 for p in self.packets if p.direction == 'request')
        resp_cnt = sum(1 for p in self.packets if p.direction == 'response')
        
        return {
            "five_tuple": self.five_tuple.to_dict(),
            "l7_proto": self.l7_proto,
            "flow_direction": self.flow_direction,
            "handshake_complete": self.handshake_complete,
            "dpi": self.dpi,
            "process": {
                "pid": self.process.pid if self.process else 0,
                "name": self.process.name if self.process else "unknown",
                "cmdline": self.process.cmdline[:200] if self.process else ""
            },
            "host": self.host,
            "sni": self.sni,
            "packet_count": len(self.packets),
            "request_pkt_cnt": req_cnt,
            "response_pkt_cnt": resp_cnt,
            "packets": [
                {
                    "timestamp": datetime.fromtimestamp(p.timestamp).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                    "direction": p.direction,
                    "flags": p.flags,
                    "payload_preview": self._bytes_to_preview(p.payload[:200]) if p.payload else ""
                }
                for p in self.packets[:50]
            ]
        }
    
    def _bytes_to_preview(self, data: bytes) -> str:
        """可打印字符保留原样，不可打印字符用 \\xNN 表示"""
        if not data:
            return ""
        try:
            result = []
            for b in data:
                c = chr(b)
                if 32 <= b < 127 or c in '\n\r\t':
                    result.append(c)
                else:
                    result.append(f'\\x{b:02x}')
            return ''.join(result)
        except:
            return data.hex()


# ============================================================================
# 进程采集
# ============================================================================

def collect_processes(output_file: str):
    """采集进程连接信息"""
    print("[1/3] 采集进程连接信息...")
    
    connections = []
    local_ips = get_local_ips()
    
    # 解析 /proc/net/tcp
    for proto, filepath in [('tcp', '/proc/net/tcp'), ('tcp', '/proc/net/tcp6'),
                            ('udp', '/proc/net/udp'), ('udp', '/proc/net/udp6')]:
        try:
            with open(filepath, 'r') as f:
                lines = f.readlines()[1:]
            
            for line in lines:
                parts = line.split()
                if len(parts) < 10:
                    continue
                
                local_addr, rem_addr, state, inode = parts[1], parts[2], parts[3], parts[9]
                src_ip, src_port = parse_addr(local_addr)
                dst_ip, dst_port = parse_addr(rem_addr)
                is_listen = (state == '0A')
                
                # 查找进程
                pid, name, cmdline = find_process_by_inode(inode)
                
                # 排除 SSH
                if name.lower() in {'sshd', 'ssh', 'scp', 'sftp'}:
                    continue
                
                if pid:
                    connections.append({
                        "pid": pid,
                        "name": name,
                        "cmdline": cmdline,
                        "src_ip": src_ip,
                        "src_port": src_port,
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "protocol": proto,
                        "is_listen": is_listen
                    })
        except:
            pass
    
    # 保存
    data = {
        "timestamp": datetime.now().isoformat(),
        "local_ips": list(local_ips),
        "connections": connections
    }
    
    with open(output_file, 'w') as f:
        json.dump(data, f, indent=2)
    
    print(f"    采集到 {len(connections)} 个非 SSH 进程连接")
    return connections, local_ips


def get_local_ips() -> Set[str]:
    """获取本机 IP"""
    ips = {'127.0.0.1'}
    try:
        result = subprocess.run(['ip', 'addr', 'show'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for line in result.stdout.decode('utf-8', errors='ignore').split('\n'):
            if 'inet ' in line and '/' in line:
                ip = line.strip().split()[1].split('/')[0]
                ips.add(ip)
    except:
        pass
    return ips


def parse_addr(addr_str: str) -> Tuple[str, int]:
    """解析地址"""
    if ':' not in addr_str:
        return '0.0.0.0', 0
    ip_hex, port_hex = addr_str.split(':')
    port = int(port_hex, 16)
    if len(ip_hex) == 8:
        ip = '.'.join([str(int(ip_hex[i:i+2], 16)) for i in [6, 4, 2, 0]])
    else:
        ip = '0.0.0.0'
    return ip, port


def find_process_by_inode(inode: str) -> Tuple[Optional[int], str, str]:
    """通过 inode 查找进程"""
    try:
        for pid_dir in os.listdir('/proc'):
            if not pid_dir.isdigit():
                continue
            pid = int(pid_dir)
            try:
                for fd in os.listdir(f'/proc/{pid}/fd'):
                    try:
                        link = os.readlink(f'/proc/{pid}/fd/{fd}')
                        if f'socket:[{inode}]' in link:
                            with open(f'/proc/{pid}/comm', 'r') as f:
                                name = f.read().strip()
                            with open(f'/proc/{pid}/cmdline', 'r') as f:
                                cmdline = f.read().replace('\x00', ' ').strip()
                            return pid, name, cmdline
                    except:
                        continue
            except:
                continue
    except:
        pass
    return None, "", ""


# ============================================================================
# PCAP 抓取
# ============================================================================

def start_capture(output_file: str) -> int:
    """开始 PCAP 抓取，返回进程 PID。使用 any 接口同时抓所有网卡（含 lo）"""
    print("[2/3] 开始 PCAP 报文抓取...")
    
    # 优先使用 any 接口（抓所有网卡含 lo），若不支持则回退到具体接口
    interface = 'any'
    
    # 检查 any 接口是否可用（部分环境不支持）
    check = subprocess.run(['tcpdump', '-i', 'any', '-c', '1', '--immediate-mode', '-w', '/dev/null'],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3)
    if check.returncode != 0:
        # 回退：找默认路由网卡，再额外单独处理 lo
        interface = None
        try:
            result = subprocess.run(['ip', 'route', 'show', 'default'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for line in result.stdout.decode('utf-8', errors='ignore').split('\n'):
                if 'dev' in line:
                    interface = line.split()[line.split().index('dev') + 1]
                    break
        except:
            pass
        if not interface:
            for iface in ['eth0', 'ens33', 'ens160']:
                if os.path.exists(f'/sys/class/net/{iface}'):
                    interface = iface
                    break
        if not interface:
            print("    错误: 无法找到网络接口")
            return 0
    
    # 使用 nohup 让进程在后台持续运行
    cmd = f'nohup tcpdump -i {interface} -w {output_file} > /dev/null 2>&1 & echo $!'
    
    try:
        result = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        pid = int(result.stdout.decode().strip())
        print(f"    接口: {interface}（含 lo 回环流量）" if interface == 'any' else f"    接口: {interface}")
        print(f"    输出: {output_file}")
        print(f"    进程 PID: {pid}")
        return pid
    except Exception as e:
        print(f"    启动失败: {e}")
        return 0


def stop_capture(proc: subprocess.Popen) -> bool:
    """停止 PCAP 抓取"""
    if proc:
        try:
            proc.terminate()
            proc.wait(timeout=5)
            return True
        except:
            proc.kill()
            return True
    return False


# ============================================================================
# DPI 分析
# ============================================================================

def analyze_pcap(pcap_file: str, process_table_file: str, output_dir: str):
    """分析 PCAP 文件"""
    print("[3/3] 执行 DPI 分析...")
    
    # 加载进程表
    process_table = {}
    local_ips = set()
    listen_ports = set()  # 本地监听端口集合: {(port, proto), ...}
    try:
        with open(process_table_file, 'r') as f:
            data = json.load(f)
        local_ips = set(data.get('local_ips', []))
        for conn in data.get('connections', []):
            key = (conn['src_ip'], conn['src_port'], conn['dst_ip'], conn['dst_port'])
            process_table[key] = ProcessInfo(conn['pid'], conn['name'], conn['cmdline'])
            # 反向键
            key2 = (conn['dst_ip'], conn['dst_port'], conn['src_ip'], conn['src_port'])
            process_table[key2] = ProcessInfo(conn['pid'], conn['name'], conn['cmdline'])
            # 收集监听端口
            if conn.get('is_listen'):
                listen_ports.add((conn['src_port'], conn['protocol']))
    except Exception as e:
        print(f"    加载进程表失败: {e}")
    
    print(f"    检测到 {len(listen_ports)} 个本地监听端口")
    
    # 解析 PCAP
    packets, pcap_global_header, raw_packets = parse_pcap(pcap_file)
    print(f"    解析 {len(packets)} 个报文")
    
    # 聚合流
    flows = aggregate_flows(packets, process_table, local_ips, listen_ports)
    print(f"    聚合 {len(flows)} 个流")
    
    # DPI 解析（tshark）
    dpi_parse(flows, pcap_file)
    
    # 保存结果
    os.makedirs(output_dir, exist_ok=True)
    
    # 1. 保存所有流
    flows_data = [f.to_dict() for f in flows.values()]
    with open(os.path.join(output_dir, "flows.json"), 'w') as f:
        json.dump(flows_data, f, indent=2, ensure_ascii=False)
    
    # 2. 按进程聚合 - 四层结构
    by_process = build_by_process(flows)
    with open(os.path.join(output_dir, "by_process.json"), 'w') as f:
        json.dump(by_process, f, indent=2, ensure_ascii=False)
    
    # 3. 按 Host/SNI 聚合
    by_host = build_by_host(flows)
    with open(os.path.join(output_dir, "by_host.json"), 'w') as f:
        json.dump(by_host, f, indent=2, ensure_ascii=False)
    
    # 4. 按 SNI 聚合（TLS/SSL/HTTPS 专用）
    by_sni = build_by_sni(flows)
    with open(os.path.join(output_dir, "by_sni.json"), 'w') as f:
        json.dump(by_sni, f, indent=2, ensure_ascii=False)
    
    # 5. 按 JA3 聚合（进程 x SNI 交叉分析）
    by_ja3 = build_by_ja3(flows)
    with open(os.path.join(output_dir, "by_ja3.json"), 'w') as f:
        json.dump(by_ja3, f, indent=2, ensure_ascii=False)
    
    # 6. 生成摘要报告
    report = _build_report(
        packets, flows, by_process, by_host, by_sni, by_ja3, pcap_file
    )
    with open(os.path.join(output_dir, "report.json"), 'w') as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    
    # 6. 保存原始流数据（每个流一个文件）
    flows_dir = os.path.join(output_dir, "flows")
    os.makedirs(flows_dir, exist_ok=True)
    
    for i, flow in enumerate(flows.values()):
        filename = f"flow_{i:04d}_{flow.five_tuple.src_ip}_{flow.five_tuple.dst_ip}.json"
        with open(os.path.join(flows_dir, filename), 'w') as f:
            json.dump(flow.to_dict(), f, indent=2, ensure_ascii=False)
    
    print(f"    输出目录: {output_dir}")
    print(f"    - report.json: 摘要报告")
    print(f"    - flows.json: 所有流数据")
    print(f"    - by_process.json: 按进程聚合")
    print(f"    - by_host.json: 按 Host 聚合")
    print(f"    - by_sni.json: 按 SNI 聚合")
    print(f"    - by_ja3.json: 按 JA3 指纹聚合（进程 x SNI 交叉）")
    print(f"    - flows/: 单个流原始数据 ({len(flows)} 个文件)")
    
    # 7. 按进程分割 PCAP 文件
    task_name = os.path.basename(os.path.dirname(output_dir))  # 时间戳目录名
    split_pcap_by_process(flows, pcap_global_header, raw_packets, packets, task_name, output_dir)
    
    return report


def _build_report(packets, flows, by_process, by_host, by_sni, by_ja3, pcap_file) -> dict:
    """
    构建摘要报告。结构：

      基础信息: timestamp / pcap_file / total_packets / total_flows / processes

      inbound  (服务端视角 - 本机对外提供的服务)
        本机被访问的 services: ip:port -> { l7_proto, host, sni, ja3s, total_flows, src_ips, processes }
        访问者概况: src_ips列表、各源 IP 访问次数

      outbound (客户端视角 - 本机主动访问外部服务)
        访问目标 destinations: ip:port -> { l7_proto, host, sni, ja3s, total_flows, src_ips, processes }
        本机访问进程: 各进程访问次数、访问目标数

      summary_by_process: 保留，每个进程连接数统计
    """
    # ------------------------------------------------------------------ #
    # 逐流遍历，按方向分区聚合
    # ------------------------------------------------------------------ #
    inbound_services  = {}   # "dst_ip:dst_port" -> node
    outbound_dests    = {}   # "dst_ip:dst_port" -> node
    inbound_src_ips   = {}   # src_ip -> 访问次数
    outbound_processes = {}  # proc_name -> { flow_count, dst_count }

    for flow in flows.values():
        ft        = flow.five_tuple
        direction = flow.flow_direction or 'unknown'
        ep_key    = f"{ft.dst_ip}:{ft.dst_port}"
        proto     = flow.l7_proto or 'unknown'
        host      = flow.host or flow.sni or ''
        sni       = flow.sni or ''
        ssl       = flow.dpi.get('ssl', {})
        ja3       = ssl.get('ja3', '')
        proc_name = flow.process.name if flow.process else 'unknown'
        req_cnt   = sum(1 for p in flow.packets if p.direction == 'request')
        rsp_cnt   = sum(1 for p in flow.packets if p.direction == 'response')

        if direction == 'inbound':
            # ---- 服务端视角 ----
            node = inbound_services.setdefault(ep_key, {
                "dst_ip":       ft.dst_ip,
                "dst_port":     ft.dst_port,
                "l7_proto":     proto,
                "host":         host,
                "sni":          sni,
                "ja3s":         {},    # ja3 -> 出现次数
                "total_flows":  0,
                "total_req_pkts": 0,
                "total_rsp_pkts": 0,
                "src_ips":      {},    # src_ip -> 访问次数
                "processes":    {},    # proc_name -> 次数
            })
            node["total_flows"]    += 1
            node["total_req_pkts"] += req_cnt
            node["total_rsp_pkts"] += rsp_cnt
            node["src_ips"][ft.src_ip]  = node["src_ips"].get(ft.src_ip, 0) + 1
            node["processes"][proc_name] = node["processes"].get(proc_name, 0) + 1
            if ja3:
                node["ja3s"][ja3] = node["ja3s"].get(ja3, 0) + 1
            # host/sni/proto 取首次有内容的
            if not node["host"] and host:
                node["host"] = host
            if not node["sni"] and sni:
                node["sni"] = sni
            if node["l7_proto"] == 'unknown' and proto != 'unknown':
                node["l7_proto"] = proto
            # 全局访问者概况
            inbound_src_ips[ft.src_ip] = inbound_src_ips.get(ft.src_ip, 0) + 1

        elif direction == 'outbound':
            # ---- 客户端视角 ----
            node = outbound_dests.setdefault(ep_key, {
                "dst_ip":       ft.dst_ip,
                "dst_port":     ft.dst_port,
                "l7_proto":     proto,
                "host":         host,
                "sni":          sni,
                "ja3s":         {},    # ja3 -> 出现次数
                "total_flows":  0,
                "total_req_pkts": 0,
                "total_rsp_pkts": 0,
                "src_ips":      {},    # 本机源 IP -> 次数
                "processes":    {},    # proc_name -> 次数
            })
            node["total_flows"]    += 1
            node["total_req_pkts"] += req_cnt
            node["total_rsp_pkts"] += rsp_cnt
            node["src_ips"][ft.src_ip]   = node["src_ips"].get(ft.src_ip, 0) + 1
            node["processes"][proc_name] = node["processes"].get(proc_name, 0) + 1
            if ja3:
                node["ja3s"][ja3] = node["ja3s"].get(ja3, 0) + 1
            if not node["host"] and host:
                node["host"] = host
            if not node["sni"] and sni:
                node["sni"] = sni
            if node["l7_proto"] == 'unknown' and proto != 'unknown':
                node["l7_proto"] = proto
            # 全局本机访问进程概况
            if proc_name not in outbound_processes:
                outbound_processes[proc_name] = {"flow_count": 0, "dst_set": set()}
            outbound_processes[proc_name]["flow_count"] += 1
            outbound_processes[proc_name]["dst_set"].add(ep_key)

    # ------------------------------------------------------------------ #
    # 整理汇总层级指标
    # ------------------------------------------------------------------ #
    # inbound: 服务端概况 - 从 by_host 和 by_sni 提取汇总信息
    http_hosts  = list(by_host.get('http', {}).keys())
    other_hosts = list(by_host.get('other', {}).keys())
    sni_list    = [k for k in by_sni.keys() if not k.startswith('[no-sni]')]
    ja3_list    = [k for k in by_ja3.keys() if k != 'no-ja3']

    # outbound: 整理进程概况（set 不可序列化，转为 count）
    outbound_proc_summary = {
        pname: {
            "flow_count": v["flow_count"],
            "dst_count":  len(v["dst_set"])
        }
        for pname, v in outbound_processes.items()
    }

    # summary_by_process（保留旧字段）
    summary_by_process = {
        proc_key: {
            "flow_count": sum(
                len(ep["connections"])
                for direction in ("inbound", "outbound", "unknown")
                for ep in by_process[proc_key][direction].values()
            )
        }
        for proc_key in by_process
    }

    return {
        # 基础信息
        "timestamp":      datetime.now().isoformat(),
        "pcap_file":      pcap_file,
        "total_packets":  len(packets),
        "total_flows":    len(flows),
        "processes":      list(by_process.keys()),

        # 服务端视角（inbound）
        "inbound": {
            "total_services":    len(inbound_services),   # 本机对外暴露的服务数
            "total_src_ips":     len(inbound_src_ips),    # 不重复访问者 IP 数
            "http_hosts":        http_hosts,              # HTTP 服务 host 列表
            "other_hosts":       other_hosts,             # 非 HTTP host/ip:port 列表
            "sni_list":          sni_list,                # 本机被访问的 SNI 列表
            "ja3_list":          ja3_list,                # 访问者使用的 JA3 指纹列表
            "src_ips":           inbound_src_ips,         # 访问者 IP -> 访问次数
            "services":          inbound_services,        # ip:port -> 服务详情
        },

        # 客户端视角（outbound）
        "outbound": {
            "total_destinations": len(outbound_dests),        # 访问外部目标数
            "total_processes":    len(outbound_processes),    # 发起访问的进程数
            "http_hosts":         [                           # 访问的 HTTP host
                h for h, n in by_host.get('http', {}).items()
                if n.get('service_type') == 'external'
            ],
            "sni_list":           sni_list,                   # 访问的 SNI 列表
            "ja3_list":           ja3_list,                   # 本机使用的 JA3 指纹列表
            "processes":          outbound_proc_summary,      # 进程 -> 访问次数+目标数
            "destinations":       outbound_dests,             # ip:port -> 目标详情
        },

        # 保留旧字段
        "summary_by_process": summary_by_process,
    }


def build_by_ja3(flows: Dict[FiveTuple, 'Flow']) -> dict:
    """
    按 JA3 指纹聚合 TLS/SSL/HTTPS 流。结构：

      L1: ja3指纹
        - ja3_raw / cipher_suite / tls_versions
        - total_flows / 报文统计
        - by_process:  进程名 -> { 达到的 SNI 列表、流量统计、样本 }
        - by_sni:      SNI     -> { 访问该 SNI 的进程列表、流量统计、样本 }

    进程和 SNI 两个维度交叉统计，方便识别：
      - 某 JA3 由哪些进程使用？访问哪些实际服务？
      - 某 JA3 访问了哪些 SNI？是否存在异常跳转？
    """
    result = {}
    SSL_PROTOS = {'SSL', 'TLS', 'HTTPS'}

    for flow in flows.values():
        proto = flow.l7_proto or ''
        ssl   = flow.dpi.get('ssl', {})
        if proto not in SSL_PROTOS and not ssl:
            continue

        ft       = flow.five_tuple
        ja3      = ssl.get('ja3', '')
        ja3_raw  = ssl.get('ja3_raw', '')
        tls_ver  = ssl.get('tls_version', '')
        cipher   = ssl.get('cipher_suite', '')
        sni      = ssl.get('sni') or flow.sni or ''
        sni_key  = sni if sni else f"[no-sni]{ft.dst_ip}"
        ja3_key  = ja3 if ja3 else 'no-ja3'

        proc_name = flow.process.name if flow.process else 'unknown'
        req_cnt   = sum(1 for p in flow.packets if p.direction == 'request')
        rsp_cnt   = sum(1 for p in flow.packets if p.direction == 'response')

        # ---- L1: JA3 节点 ----
        ja3_node = result.setdefault(ja3_key, {
            "ja3":          ja3,
            "ja3_raw":      ja3_raw,
            "cipher_suite": cipher,
            "tls_versions": {},       # version -> 次数
            "total_flows":  0,
            "total_req_pkts": 0,
            "total_rsp_pkts": 0,
            "handshake_complete_cnt":   0,
            "handshake_incomplete_cnt": 0,
            # 进程维度：进程 -> 该进程对应的 sni 交叉分组
            "by_process":   {},       # proc_name -> { sni_stats, 统计, 样本 }
            # SNI 维度：SNI -> 访问该 SNI 的进程交叉分组
            "by_sni":       {}        # sni_key -> { proc_stats, 统计, 样本 }
        })

        # L1 汇总统计
        ja3_node["total_flows"]    += 1
        ja3_node["total_req_pkts"] += req_cnt
        ja3_node["total_rsp_pkts"] += rsp_cnt
        if tls_ver:
            ja3_node["tls_versions"][tls_ver] = ja3_node["tls_versions"].get(tls_ver, 0) + 1
        if flow.handshake_complete:
            ja3_node["handshake_complete_cnt"] += 1
        elif flow.handshake_complete is False:
            ja3_node["handshake_incomplete_cnt"] += 1

        # ---- L2a: by_process 维度 ----
        proc_node = ja3_node["by_process"].setdefault(proc_name, {
            "process":        proc_name,
            "total_flows":    0,
            "total_req_pkts": 0,
            "total_rsp_pkts": 0,
            # 该进程用此 JA3 访问过的所有 SNI
            "sni_stats":  {},         # sni_key -> 访问次数
            # 样本（handshake_complete=True）
            "samples":    []
        })
        proc_node["total_flows"]    += 1
        proc_node["total_req_pkts"] += req_cnt
        proc_node["total_rsp_pkts"] += rsp_cnt
        proc_node["sni_stats"][sni_key] = proc_node["sni_stats"].get(sni_key, 0) + 1
        if len(proc_node["samples"]) < 3 and flow.handshake_complete is True:
            proc_node["samples"].append(_build_ja3_sample(flow, ft, sni_key, tls_ver))

        # ---- L2b: by_sni 维度 ----
        sni_node = ja3_node["by_sni"].setdefault(sni_key, {
            "sni":            sni,
            "dst_ip":         ft.dst_ip,
            "dst_port":       ft.dst_port,
            "total_flows":    0,
            "total_req_pkts": 0,
            "total_rsp_pkts": 0,
            # 访问该 SNI 时用此 JA3 的所有进程
            "process_stats": {},      # proc_name -> 访问次数
            # 来源 IP 统计
            "src_ips":        {},     # src_ip -> 次数
            # 样本（handshake_complete=True）
            "samples":        []
        })
        sni_node["total_flows"]    += 1
        sni_node["total_req_pkts"] += req_cnt
        sni_node["total_rsp_pkts"] += rsp_cnt
        sni_node["process_stats"][proc_name] = sni_node["process_stats"].get(proc_name, 0) + 1
        sni_node["src_ips"][ft.src_ip] = sni_node["src_ips"].get(ft.src_ip, 0) + 1
        if len(sni_node["samples"]) < 3 and flow.handshake_complete is True:
            sni_node["samples"].append(_build_ja3_sample(flow, ft, sni_key, tls_ver))

    return result


def _build_ja3_sample(flow, ft, sni_key: str, tls_ver: str) -> dict:
    """JA3 分析用的样本条目"""
    sample = {
        "src_ip":            ft.src_ip,
        "src_port":          ft.src_port,
        "dst_ip":            ft.dst_ip,
        "dst_port":          ft.dst_port,
        "sni":               sni_key,
        "tls_version":       tls_ver,
        "process":           flow.process.name if flow.process else 'unknown',
        "flow_direction":    flow.flow_direction,
        "handshake_complete": flow.handshake_complete,
        "packet_count":      len(flow.packets),
        "request_pkt_cnt":   sum(1 for p in flow.packets if p.direction == 'request'),
        "response_pkt_cnt":  sum(1 for p in flow.packets if p.direction == 'response'),
    }
    req_pkts = [p for p in flow.packets if p.direction == 'request'  and p.payload][:1]
    rsp_pkts = [p for p in flow.packets if p.direction == 'response' and p.payload][:1]
    if req_pkts:
        sample["request_payload"]  = flow._bytes_to_preview(req_pkts[0].payload[:300])
    if rsp_pkts:
        sample["response_payload"] = flow._bytes_to_preview(rsp_pkts[0].payload[:300])
    return sample


def build_by_sni(flows: Dict[FiveTuple, 'Flow']) -> dict:
    """
    按 SNI 聚合 TLS/SSL/HTTPS 流。结构：

      L1: sni          (如 cms-cloudmonitor.aliyun.com)
        - 目的 IP / 端口统计
        - TLS 版本分布
        - 证书信息
      L2: ja3          (md5 指纹字符串)
        - 来源 IP 统计
        - 访问进程列表
        - 连接统计
        - 数据样本
    """
    result = {}
    SSL_PROTOS = {'SSL', 'TLS', 'HTTPS'}

    for flow in flows.values():
        proto = flow.l7_proto or ''
        ssl   = flow.dpi.get('ssl', {})
        if proto not in SSL_PROTOS and not ssl:
            continue

        ft  = flow.five_tuple
        sni = ssl.get('sni') or flow.sni or ''
        # 如果没有 SNI，用目的 IP 作为键（未解密的直连流）
        sni_key = sni if sni else f"[no-sni]{ft.dst_ip}"

        ja3     = ssl.get('ja3', '')
        ja3_raw = ssl.get('ja3_raw', '')
        tls_ver = ssl.get('tls_version', '')
        cipher  = ssl.get('cipher_suite', '')
        cert    = ssl.get('certificate', {})

        # ---- L1: SNI 节点 ----
        sni_node = result.setdefault(sni_key, {
            "sni":              sni,
            "l7_proto":         proto or 'SSL',
            # 目的端点统计
            "dst_endpoints":    {},   # "ip:port" -> 次数
            # TLS 版本分布
            "tls_versions":     {},   # version -> 次数
            # 证书信息（取首次见到的）
            "certificate":      {},
            # 连接计数
            "total_flows":      0,
            "total_req_pkts":   0,
            "total_rsp_pkts":   0,
            # JA3 分组
            "ja3_groups":       {}
        })

        sni_node["total_flows"]    += 1
        sni_node["total_req_pkts"] += sum(1 for p in flow.packets if p.direction == 'request')
        sni_node["total_rsp_pkts"] += sum(1 for p in flow.packets if p.direction == 'response')

        # 目的端点统计
        ep = f"{ft.dst_ip}:{ft.dst_port}"
        sni_node["dst_endpoints"][ep] = sni_node["dst_endpoints"].get(ep, 0) + 1

        # TLS 版本统计
        if tls_ver:
            sni_node["tls_versions"][tls_ver] = sni_node["tls_versions"].get(tls_ver, 0) + 1

        # 证书信息（只保留首次有内容的）
        if not sni_node["certificate"] and cert:
            sni_node["certificate"] = cert

        # ---- L2: JA3 分组 ----
        ja3_key = ja3 if ja3 else 'no-ja3'
        ja3_node = sni_node["ja3_groups"].setdefault(ja3_key, {
            "ja3":            ja3,
            "ja3_raw":        ja3_raw,
            "cipher_suite":   cipher,
            # 来源 IP 统计
            "src_ips":        {},   # ip -> 次数
            # 访问进程
            "processes":      {},   # proc_name -> 次数
            # 连接统计
            "total_flows":    0,
            "total_req_pkts": 0,
            "total_rsp_pkts": 0,
            # 流方向分布
            "flow_directions": {},
            # handshake 完整率
            "handshake_complete_cnt": 0,
            "handshake_incomplete_cnt": 0,
            # 数据样本（加密流 payload 前几字节）
            "samples":        []
        })

        # 来源 IP
        src_ip = ft.src_ip
        ja3_node["src_ips"][src_ip] = ja3_node["src_ips"].get(src_ip, 0) + 1

        # 进程
        proc_name = flow.process.name if flow.process else "unknown"
        ja3_node["processes"][proc_name] = ja3_node["processes"].get(proc_name, 0) + 1

        # 连接统计
        ja3_node["total_flows"]    += 1
        ja3_node["total_req_pkts"] += sum(1 for p in flow.packets if p.direction == 'request')
        ja3_node["total_rsp_pkts"] += sum(1 for p in flow.packets if p.direction == 'response')

        # 方向分布
        fd = flow.flow_direction or 'unknown'
        ja3_node["flow_directions"][fd] = ja3_node["flow_directions"].get(fd, 0) + 1

        # 握手完成统计
        if flow.handshake_complete:
            ja3_node["handshake_complete_cnt"] += 1
        elif flow.handshake_complete is False:
            ja3_node["handshake_incomplete_cnt"] += 1

        # 数据样本（每个 JA3 最多 3 条）
        if len(ja3_node["samples"]) < 3:
            sample = {
                "src_ip":            ft.src_ip,
                "src_port":          ft.src_port,
                "dst_ip":            ft.dst_ip,
                "dst_port":          ft.dst_port,
                "process":           proc_name,
                "flow_direction":    flow.flow_direction,
                "handshake_complete": flow.handshake_complete,
                "packet_count":      len(flow.packets),
                "request_pkt_cnt":   sum(1 for p in flow.packets if p.direction == 'request'),
                "response_pkt_cnt":  sum(1 for p in flow.packets if p.direction == 'response'),
            }
            # 加密流 payload 前几字节（保留密文特征）
            req_pkts = [p for p in flow.packets if p.direction == 'request'  and p.payload][:1]
            rsp_pkts = [p for p in flow.packets if p.direction == 'response' and p.payload][:1]
            if req_pkts:
                sample["request_payload"]  = flow._bytes_to_preview(req_pkts[0].payload[:300])
            if rsp_pkts:
                sample["response_payload"] = flow._bytes_to_preview(rsp_pkts[0].payload[:300])
            ja3_node["samples"].append(sample)

    return result


def _flow_service_type(flow_direction: str) -> str:
    """根据连接方向推断服务类型：inbound=内部服务，outbound=外部服务"""
    if flow_direction == 'inbound':
        return 'internal'   # 本机对外提供的服务（被访问方）
    elif flow_direction == 'outbound':
        return 'external'   # 本机主动访问的外部服务
    return 'unknown'


def build_by_host(flows: Dict[FiveTuple, 'Flow']) -> dict:
    """
    按 Host 聚合流，分两个顶层分区：
      http:  HTTP 协议专用结构（三层）
      other: 非 HTTP 的其他协议（简化视图）

    HTTP 结构：
      L1: host     (如 metrichub-cn-beijing.aliyun.com)
        - service_type: internal（inbound） | external（outbound） | unknown
      L2: url      (如 /agent/metrics/putLines)
        - 访问来源统计 (src_ips)
        - UA 统计 (user_agents)
        - 请求 / 响应统计
        - 请求 & 响应样本 (samples, 仅 handshake_complete=True 的流)
    """
    http_section  = {}   # host -> { url -> {...} }
    other_section = {}   # host_or_ip:port -> { flows: [...] }

    for flow in flows.values():
        dpi   = flow.dpi
        http  = dpi.get('http', {})
        ft    = flow.five_tuple
        proto = flow.l7_proto or 'unknown'

        if proto == 'HTTP' or http:
            # ---- HTTP 分支 ----
            host_key = flow.host or ft.dst_ip
            url_key  = http.get('uri') or http.get('full_uri') or '/'
            # 取纯路径部分（去掉开头的 http://host）
            if url_key.startswith('http'):
                from urllib.parse import urlparse
                url_key = urlparse(url_key).path or '/'

            svc_type = _flow_service_type(flow.flow_direction)
            host_node = http_section.setdefault(host_key, {
                "host":           host_key,
                "l7_proto":       "HTTP",
                "service_type":   svc_type,   # internal / external / unknown
                "total_flows":    0,
                "total_req_pkts": 0,
                "total_rsp_pkts": 0,
                "urls":           {}
            })
            # 若有更明确的方向则更新（unknown 可被覆盖）
            if host_node["service_type"] == 'unknown' and svc_type != 'unknown':
                host_node["service_type"] = svc_type
            host_node["total_flows"]    += 1
            host_node["total_req_pkts"] += sum(1 for p in flow.packets if p.direction == 'request')
            host_node["total_rsp_pkts"] += sum(1 for p in flow.packets if p.direction == 'response')

            url_node = host_node["urls"].setdefault(url_key, {
                "url":              url_key,
                "method":           http.get('method', ''),
                "content_type":     http.get('content_type', ''),
                "response_codes":   [],     # 收集所有响应码
                "src_ips":          {},     # src_ip -> 访问次数
                "user_agents":      {},     # ua -> 次数
                "total_req_pkts":   0,
                "total_rsp_pkts":   0,
                "request_headers_sample":  {},
                "response_headers_sample": {},
                "samples":          []      # 请求/响应内容样本（仅握手完整的流）
            })

            # 访问源 IP 统计
            src_ip = ft.src_ip
            url_node["src_ips"][src_ip] = url_node["src_ips"].get(src_ip, 0) + 1

            # UA 统计
            ua = http.get('user_agent', '')
            if ua:
                url_node["user_agents"][ua] = url_node["user_agents"].get(ua, 0) + 1

            # 响应码
            code = http.get('response_code', '')
            if code and code not in url_node["response_codes"]:
                url_node["response_codes"].append(code)

            # 请求/响应方法补充
            if not url_node["method"] and http.get('method'):
                url_node["method"] = http['method']

            # 报文统计
            url_node["total_req_pkts"] += sum(1 for p in flow.packets if p.direction == 'request')
            url_node["total_rsp_pkts"] += sum(1 for p in flow.packets if p.direction == 'response')

            # 头域样本（取首次有内容的）
            if not url_node["request_headers_sample"] and http.get('request_headers'):
                url_node["request_headers_sample"] = http['request_headers']
            if not url_node["response_headers_sample"] and http.get('response_headers'):
                url_node["response_headers_sample"] = http['response_headers']

            # 请求/响应内容样本（每个 url 最多 3 条，仅 handshake_complete=True 的流）
            if len(url_node["samples"]) < 3 and flow.handshake_complete is True:
                sample = {
                    "src_ip":       ft.src_ip,
                    "src_port":     ft.src_port,
                    "process":      flow.process.name if flow.process else "unknown",
                    "flow_direction": flow.flow_direction,
                    "handshake_complete": flow.handshake_complete,
                }
                if http.get('body_preview'):
                    sample["request_body_preview"] = http['body_preview']
                if http.get('full_uri'):
                    sample["full_uri"] = http['full_uri']
                # payload 样本
                req_payloads = [p for p in flow.packets if p.direction == 'request' and p.payload][:1]
                rsp_payloads = [p for p in flow.packets if p.direction == 'response' and p.payload][:1]
                if req_payloads:
                    sample["request_payload"] = flow._bytes_to_preview(req_payloads[0].payload[:400])
                if rsp_payloads:
                    sample["response_payload"] = flow._bytes_to_preview(rsp_payloads[0].payload[:400])
                url_node["samples"].append(sample)

        else:
            # ---- 非 HTTP 分支 ----
            host_key = flow.host or flow.sni or f"{ft.dst_ip}:{ft.dst_port}"
            svc_type = _flow_service_type(flow.flow_direction)
            node = other_section.setdefault(host_key, {
                "host":           host_key,
                "dst_ip":         ft.dst_ip,
                "dst_port":       ft.dst_port,
                "l7_proto":       proto,
                "sni":            flow.sni,
                "service_type":   svc_type,   # internal / external / unknown
                "total_flows":    0,
                "total_req_pkts": 0,
                "total_rsp_pkts": 0,
                "src_ips":        {},
                "processes":      set(),
                "connections":    []
            })
            # 若有更明确的方向则更新
            if node["service_type"] == 'unknown' and svc_type != 'unknown':
                node["service_type"] = svc_type
            node["total_flows"]    += 1
            node["total_req_pkts"] += sum(1 for p in flow.packets if p.direction == 'request')
            node["total_rsp_pkts"] += sum(1 for p in flow.packets if p.direction == 'response')

            src_ip = ft.src_ip
            node["src_ips"][src_ip] = node["src_ips"].get(src_ip, 0) + 1

            proc_name = flow.process.name if flow.process else "unknown"
            node["processes"].add(proc_name)

            # connections 样本仅保留 handshake_complete=True 的流（最多 5 条）
            if len(node["connections"]) < 5 and flow.handshake_complete is True:
                node["connections"].append({
                    "src_ip":   ft.src_ip,
                    "src_port": ft.src_port,
                    "process":  proc_name,
                    "flow_direction": flow.flow_direction,
                    "packet_count":   len(flow.packets),
                    "handshake_complete": flow.handshake_complete,
                    "payload_samples": _build_payload_samples(flow)
                })

    # set 不可序列化，转列表
    for node in other_section.values():
        node["processes"] = sorted(node["processes"])

    return {"http": http_section, "other": other_section}


def build_by_process(flows: Dict[FiveTuple, 'Flow']) -> dict:
    """
    按进程聚合流，生成四层结构：
      L1: 进程键  "<进程名>_<PID>"
      L2: 方向   "inbound" | "outbound" | "unknown"
      L3: 目的端点  "<dst_ip>:<dst_port>"  含 L7 应用层信息
      L4: 连接详情列表  含源 IP、报文统计、DPI层文本
    """
    result = {}

    for flow in flows.values():
        proc = flow.process
        proc_name = proc.name if proc else "unknown"
        proc_pid  = proc.pid  if proc else 0
        proc_key  = f"{proc_name}_{proc_pid}"

        direction = flow.flow_direction or "unknown"

        ft = flow.five_tuple
        dst_endpoint = f"{ft.dst_ip}:{ft.dst_port}"

        # ---- L1: 进程 ----
        proc_node = result.setdefault(proc_key, {
            "process": {
                "name": proc_name,
                "pid": proc_pid,
                "cmdline": (proc.cmdline[:200] if proc else "")
            },
            "inbound":  {},
            "outbound": {},
            "unknown":  {}
        })

        # ---- L2: 方向 ----
        dir_node = proc_node[direction]

        # ---- L3: 目的端点（首次见到时创建） ----
        if dst_endpoint not in dir_node:
            dir_node[dst_endpoint] = {
                "dst_ip":    ft.dst_ip,
                "dst_port":  ft.dst_port,
                "l7_proto":  flow.l7_proto or "unknown",
                "host":      flow.host,
                "sni":       flow.sni,
                # DPI 摘要信息
                "dpi_summary": _build_dpi_summary(flow),
                # 该目的端点的所有连接列表
                "connections": []
            }
        ep_node = dir_node[dst_endpoint]

        # 第二次见到同一端点时，补充 l7/host/sni （取首次非空的）
        if not ep_node["l7_proto"] or ep_node["l7_proto"] == "unknown":
            ep_node["l7_proto"] = flow.l7_proto or "unknown"
        if not ep_node["host"] and flow.host:
            ep_node["host"] = flow.host
        if not ep_node["sni"] and flow.sni:
            ep_node["sni"] = flow.sni
        # 合并 dpi_summary
        _merge_dpi_summary(ep_node["dpi_summary"], flow)

        # ---- L4: 单条连接 ----
        conn = {
            "src_ip":              ft.src_ip,
            "src_port":            ft.src_port,
            "transport_proto":     ft.protocol,
            "handshake_complete":  flow.handshake_complete,
            "packet_count":        len(flow.packets),
            "request_pkt_cnt":     sum(1 for p in flow.packets if p.direction == 'request'),
            "response_pkt_cnt":    sum(1 for p in flow.packets if p.direction == 'response'),
            # 展示前少量 payload （帮助大模型理解流内容）
            "payload_samples":     _build_payload_samples(flow),
        }
        ep_node["connections"].append(conn)

    return result


def _build_dpi_summary(flow: 'Flow') -> dict:
    """从 flow.dpi 提取关键 DPI 属性摘要"""
    summary = {}
    dpi = flow.dpi

    # HTTP
    http = dpi.get('http', {})
    if http:
        for k in ('method', 'uri', 'full_uri', 'version',
                  'user_agent', 'referer', 'content_type',
                  'content_encoding', 'response_code', 'server',
                  'request_headers', 'response_headers'):
            if http.get(k):
                summary[k] = http[k]
        if http.get('body_preview'):
            summary['body_preview'] = http['body_preview']

    # SSL/TLS
    ssl = dpi.get('ssl', {})
    if ssl:
        for k in ('tls_version', 'ja3', 'ja3_raw', 'cipher_suite'):
            if ssl.get(k):
                summary[k] = ssl[k]
        cert = ssl.get('certificate', {})
        if cert:
            summary['cert'] = {
                k: cert[k] for k in ('common_names', 'san_dns', 'validity_start', 'issuer_fields')
                if cert.get(k)
            }

    # 其他协议层字段
    other = dpi.get('other', {})
    if other and other.get('fields'):
        # 取前 10 个字段，避免过长
        fields = dict(list(other['fields'].items())[:10])
        if fields:
            summary['proto_fields'] = fields

    return summary


def _merge_dpi_summary(existing: dict, flow: 'Flow'):
    """将后续流的 DPI 信息合并到已有 summary（不覆盖，补充空字段）"""
    new = _build_dpi_summary(flow)
    for k, v in new.items():
        if k not in existing or not existing[k]:
            existing[k] = v
        elif k == 'request_headers' and isinstance(v, dict):
            existing[k].update({hk: hv for hk, hv in v.items() if hk not in existing[k]})
        elif k == 'response_headers' and isinstance(v, dict):
            existing[k].update({hk: hv for hk, hv in v.items() if hk not in existing[k]})


def _build_payload_samples(flow: 'Flow') -> list:
    """每个方向各取最多 2 条有 payload 的报文作为样本"""
    samples = []
    req_done = resp_done = 0
    for pkt in flow.packets:
        if not pkt.payload:
            continue
        if pkt.direction == 'request' and req_done < 2:
            samples.append({
                "direction": "request",
                "flags": pkt.flags,
                "timestamp": datetime.fromtimestamp(pkt.timestamp).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "preview": flow._bytes_to_preview(pkt.payload[:300])
            })
            req_done += 1
        elif pkt.direction == 'response' and resp_done < 2:
            samples.append({
                "direction": "response",
                "flags": pkt.flags,
                "timestamp": datetime.fromtimestamp(pkt.timestamp).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "preview": flow._bytes_to_preview(pkt.payload[:300])
            })
            resp_done += 1
        if req_done >= 2 and resp_done >= 2:
            break
    return samples


def split_pcap_by_process(flows: Dict[FiveTuple, Flow], global_header: bytes,
                         raw_packets: List[Tuple[bytes, bytes]], packets: List[dict],
                         task_name: str, output_dir: str):
    """按进程分割 PCAP 文件，文件名为: 任务目录名_进程名_PID.pcap"""
    print("    按进程分割 PCAP 文件...")
    
    pcap_dir = os.path.join(output_dir, "pcap_by_process")
    os.makedirs(pcap_dir, exist_ok=True)
    
    # 构建五元组 -> 进程信息的映射（正向+反向）
    tuple_to_process = {}  # (src_ip, dst_ip, src_port, dst_port, proto) -> (proc_name, pid)
    for ft, flow in flows.items():
        proc_key = (flow.process.name, flow.process.pid) if flow.process else ("unknown", 0)
        # 正向
        tuple_to_process[(ft.src_ip, ft.dst_ip, ft.src_port, ft.dst_port, ft.protocol)] = proc_key
        # 反向
        tuple_to_process[(ft.dst_ip, ft.src_ip, ft.dst_port, ft.src_port, ft.protocol)] = proc_key
    
    # 遍历每个解析后的报文，通过五元组匹配进程
    process_raw_idxs = defaultdict(list)  # (proc_name, pid) -> [raw_idx, ...]
    for pkt in packets:
        raw_idx = pkt.get('_raw_idx')
        if raw_idx is None:
            continue
        key = (pkt['src_ip'], pkt['dst_ip'], pkt['src_port'], pkt['dst_port'], pkt['protocol'])
        proc_key = tuple_to_process.get(key, ("unknown", 0))
        process_raw_idxs[proc_key].append(raw_idx)
    
    if not process_raw_idxs:
        print("    未找到可关联进程的报文，跳过分割")
        return
    
    # 为每个进程写入分割 PCAP
    file_count = 0
    for (proc_name, pid), idx_list in process_raw_idxs.items():
        if not idx_list:
            continue
        
        # 文件名: 任务名_进程名_PID.pcap
        safe_name = proc_name.replace('/', '_').replace(' ', '_').replace('\\', '_')
        filename = f"{task_name}_{safe_name}_{pid}.pcap"
        filepath = os.path.join(pcap_dir, filename)
        
        with open(filepath, 'wb') as f:
            f.write(global_header)
            for idx in sorted(idx_list):
                pkt_hdr, pkt_data = raw_packets[idx]
                f.write(pkt_hdr)
                f.write(pkt_data)
        
        file_count += 1
        print(f"      {filename} ({len(idx_list)} 个报文)")
    
    print(f"    - pcap_by_process/: 按进程分割的 PCAP ({file_count} 个文件)")


def parse_pcap(pcap_file: str) -> Tuple[List[dict], bytes, List[Tuple[bytes, bytes]]]:
    """解析 PCAP 文件，返回 (解析后报文列表, 全局头部, [(报文头, 报文数据), ...])"""
    packets = []
    global_header = b""
    raw_packets = []  # 保留原始二进制数据用于分割
    
    try:
        with open(pcap_file, 'rb') as f:
            # 全局头部
            global_header = f.read(24)
            if len(global_header) < 24:
                return packets, global_header, raw_packets
            
            magic = struct.unpack('I', global_header[0:4])[0]
            little_endian = magic in [0xa1b2c3d4, 0xa1b23c4d]
            ts_resolution = 1e-9 if magic in [0xa1b23c4d, 0x4d3cb2a1] else 1e-6
            endian = '<' if little_endian else '>'
            # 读取 linktype：全局头字节 20-23
            linktype = struct.unpack(f'{endian}I', global_header[20:24])[0]
            # linktype=1: 以太网; linktype=113: Linux SLL (tcpdump -i any)
            
            while True:
                pkt_header = f.read(16)
                if len(pkt_header) < 16:
                    break
                
                ts_sec, ts_usec, incl_len, _ = struct.unpack(f'{endian}IIII', pkt_header)
                timestamp = ts_sec + ts_usec * ts_resolution
                
                pkt_data = f.read(incl_len)
                if len(pkt_data) < incl_len:
                    break
                
                # 保留原始数据
                raw_packets.append((pkt_header, pkt_data))
                
                # 解析
                pkt = parse_packet(timestamp, pkt_data, linktype)
                if pkt:
                    pkt['_raw_idx'] = len(raw_packets) - 1  # 关联原始数据索引
                    packets.append(pkt)
    except Exception as e:
        print(f"解析 PCAP 失败: {e}")
    
    return packets, global_header, raw_packets


def parse_packet(timestamp: float, data: bytes, linktype: int = 1) -> Optional[dict]:
    """解析单个报文，支持 linktype=1（以太网）和 linktype=113（Linux SLL，tcpdump -i any）"""
    # linktype=1: 以太网，IP 偏移 14
    # linktype=113: Linux SLL，帧头 16 字节，IP 偏移 16
    if linktype == 113:
        ip_offset = 16
        if len(data) < ip_offset:
            return None
        eth_type = struct.unpack('!H', data[14:16])[0]
    else:
        ip_offset = 14
        if len(data) < ip_offset:
            return None
        eth_type = struct.unpack('!H', data[12:14])[0]

    if eth_type != 0x0800:  # 只处理 IPv4
        return None

    ip_data = data[ip_offset:]
    if len(ip_data) < 20:
        return None
    
    version_ihl = ip_data[0]
    ihl = (version_ihl & 0x0f) * 4
    protocol = ip_data[9]
    
    src_ip = '.'.join(str(b) for b in ip_data[12:16])
    dst_ip = '.'.join(str(b) for b in ip_data[16:20])
    
    transport = ip_data[ihl:]
    src_port = dst_port = 0
    payload = b""
    flags = ""
    
    if protocol == 6 and len(transport) >= 20:  # TCP
        src_port, dst_port = struct.unpack('!HH', transport[0:4])
        data_offset = (transport[12] >> 4) * 4
        flags_val = transport[13]
        
        if flags_val & 0x01: flags += "F"
        if flags_val & 0x02: flags += "S"
        if flags_val & 0x04: flags += "R"
        if flags_val & 0x08: flags += "P"
        if flags_val & 0x10: flags += "A"
        if flags_val & 0x20: flags += "U"
        
        if len(transport) > data_offset:
            payload = transport[data_offset:]
    
    elif protocol == 17 and len(transport) >= 8:  # UDP
        src_port, dst_port = struct.unpack('!HH', transport[0:4])
        if len(transport) > 8:
            payload = transport[8:]
    
    return {
        'timestamp': timestamp,
        'src_ip': src_ip, 'dst_ip': dst_ip,
        'src_port': src_port, 'dst_port': dst_port,
        'protocol': 'TCP' if protocol == 6 else 'UDP',
        'payload': payload,
        'flags': flags,
    }


def aggregate_flows(packets: List[dict], process_table: dict, local_ips: set,
                   listen_ports: set = None) -> Dict[FiveTuple, Flow]:
    """聚合流到五元组，根据监听端口判断流方向并确定src=客户端/dst=服务端"""
    flows = {}
    if listen_ports is None:
        listen_ports = set()
    
    for pkt in packets:
        # 确定本地为哪一端
        if pkt['src_ip'] in local_ips:
            local_ip, local_port = pkt['src_ip'], pkt['src_port']
            remote_ip, remote_port = pkt['dst_ip'], pkt['dst_port']
        else:
            local_ip, local_port = pkt['dst_ip'], pkt['dst_port']
            remote_ip, remote_port = pkt['src_ip'], pkt['src_port']
        
        # 判断流方向
        if (local_port, pkt['protocol']) in listen_ports:
            flow_dir = 'inbound'   # 本地监听 => 本地为服务端
        elif (remote_port, pkt['protocol']) in listen_ports:
            flow_dir = 'outbound'  # 远端监听 => 本地为客户端
        elif local_port > 1024 and remote_port <= 1024:
            flow_dir = 'outbound'
        elif remote_port > 1024 and local_port <= 1024:
            flow_dir = 'inbound'
        else:
            flow_dir = 'unknown'
        
        # 根据方向确定 five_tuple 中 src=客户端 dst=服务端
        if flow_dir == 'inbound':
            # 本地为服务端：客户端=远端，服务端=本地
            client_ip, client_port = remote_ip, remote_port
            server_ip, server_port = local_ip, local_port
        elif flow_dir == 'outbound':
            # 本地为客户端：客户端=本地，服务端=远端
            client_ip, client_port = local_ip, local_port
            server_ip, server_port = remote_ip, remote_port
        else:
            # 方向未知：保持原来的本地为src的语义
            client_ip, client_port = local_ip, local_port
            server_ip, server_port = remote_ip, remote_port
        
        five_tuple = FiveTuple(client_ip, server_ip, client_port, server_port, pkt['protocol'])
        
        if five_tuple not in flows:
            proc = process_table.get((local_ip, local_port, remote_ip, remote_port))
            flow = Flow(five_tuple, proc)
            flow.flow_direction = flow_dir
            # TCP 初始化握手标记
            if pkt['protocol'] == 'TCP':
                flow.handshake_complete = False
            flows[five_tuple] = flow
        
        flow = flows[five_tuple]
        
        # 检测 TCP 三次握手: SYN 和 SYN+ACK
        if pkt['protocol'] == 'TCP' and flow.handshake_complete is False:
            flags = pkt['flags']
            existing_flags = [p.flags for p in flow.packets]
            # 客户端发出 SYN（不带ACK）
            has_syn     = any(f == 'S' for f in existing_flags) or flags == 'S'
            # 服务端回复 SYN+ACK
            has_syn_ack = any('S' in f and 'A' in f for f in existing_flags) or ('S' in flags and 'A' in flags)
            if has_syn and has_syn_ack:
                flow.handshake_complete = True
        
        # 确定报文请求/响应方向（客户端发出=request，服务端发出=response）
        direction = 'request' if pkt['src_ip'] == client_ip else 'response'
        
        flow.packets.append(Packet(
            timestamp=pkt['timestamp'],
            five_tuple=five_tuple,
            payload=pkt['payload'],
            flags=pkt['flags'],
            direction=direction
        ))
    
    return flows


def dpi_parse(flows: Dict[FiveTuple, Flow], pcap_file: str = None):
    """DPI 解析：使用 tshark，不可用时回退手工解析"""
    if pcap_file and _check_tshark():
        _dpi_parse_tshark(flows, pcap_file)
    else:
        _dpi_parse_fallback(flows)


def _check_tshark() -> bool:
    """tshark 是否可用"""
    try:
        r = subprocess.run(['tshark', '--version'],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return r.returncode == 0
    except:
        return False


def _deep_find_all(obj, key, results=None):
    """DFS 搜索嵌套 dict 中的所有指定 key 值"""
    if results is None:
        results = []
    if isinstance(obj, dict):
        if key in obj:
            results.append(obj[key])
        for v in obj.values():
            _deep_find_all(v, key, results)
    elif isinstance(obj, list):
        for item in obj:
            _deep_find_all(item, key, results)
    return results


def _deep_find(obj, key):
    """DFS 搜索嵌套 dict 中的第一个指定 key 值"""
    r = _deep_find_all(obj, key)
    return r[0] if r else None


def _dpi_parse_tshark(flows: Dict[FiveTuple, Flow], pcap_file: str):
    """使用 tshark 解析整个 PCAP，按五元组将 DPI 结果回写到 flow.dpi"""
    # 构建五元组 -> flow 映射表（正向+反向）
    tuple_to_flow = {}
    for ft, flow in flows.items():
        k1 = (ft.src_ip, ft.dst_ip, ft.src_port, ft.dst_port, ft.protocol.lower())
        k2 = (ft.dst_ip, ft.src_ip, ft.dst_port, ft.src_port, ft.protocol.lower())
        tuple_to_flow[k1] = flow
        tuple_to_flow[k2] = flow

    # 运行 tshark 输出完整 JSON
    print("    [tshark] 正在解析 PCAP...")
    try:
        result = subprocess.run(
            ['tshark', '-r', pcap_file, '-T', 'json'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        pkts = json.loads(result.stdout.decode('utf-8', errors='ignore'))
    except Exception as e:
        print(f"    tshark 解析失败: {e}，退回手工解析")
        _dpi_parse_fallback(flows)
        return

    print(f"    [tshark] 解析 {len(pkts)} 帧，按五元组关联...")

    # 按帧处理，将解析结果聚合到 flow.dpi
    for pkt in pkts:
        try:
            layers = pkt['_source']['layers']
            ip = layers.get('ip', {})
            src_ip = ip.get('ip.src', '')
            dst_ip = ip.get('ip.dst', '')
            if not src_ip or not dst_ip:
                continue

            # 传输层端口
            tcp = layers.get('tcp', {})
            udp = layers.get('udp', {})
            if tcp:
                src_port = int(tcp.get('tcp.srcport', 0))
                dst_port = int(tcp.get('tcp.dstport', 0))
                proto = 'tcp'
            elif udp:
                src_port = int(udp.get('udp.srcport', 0))
                dst_port = int(udp.get('udp.dstport', 0))
                proto = 'udp'
            else:
                continue

            key = (src_ip, dst_ip, src_port, dst_port, proto)
            flow = tuple_to_flow.get(key)
            if flow is None:
                continue

            protos_str = layers.get('frame', {}).get('frame.protocols', '')

            # 从 protocols 字符串提取 L7 协议名
            skip_l3l4 = {'eth', 'ethertype', 'ip', 'ipv6', 'tcp', 'udp', 'icmp', 'arp', 'data', ''}
            # 只保留常见的应用层协议名，过滤 tshark 内部标签（如 data-text-lines、vssmonitoring 等）
            known_l7 = {
                'ssl', 'tls', 'http', 'http2', 'dns', 'ssh', 'ftp', 'smtp',
                'pop', 'imap', 'dhcp', 'ntp', 'sip', 'rtsp', 'quic',
                'mysql', 'postgres', 'redis', 'mongo', 'grpc'
            }
            proto_parts = [p for p in protos_str.split(':') if p.lower() not in skip_l3l4]
            l7 = ''
            for p in reversed(proto_parts):
                if p.lower() in known_l7:
                    l7 = p.upper()
                    break
            if l7 and not flow.l7_proto:
                flow.l7_proto = l7

            # SSL/TLS
            if 'ssl' in layers:
                _extract_ssl(flow, layers['ssl'], protos_str)
            # HTTP
            elif 'http' in layers:
                _extract_http(flow, layers['http'])
            # 其他协议
            else:
                _extract_other(flow, layers, protos_str)

        except Exception:
            continue

    # 回写 host/sni/l7_proto 到 flow 顶层字段
    for flow in flows.values():
        if not flow.host:
            flow.host = flow.dpi.get('http', {}).get('host', '')
        if not flow.sni:
            flow.sni = flow.dpi.get('ssl', {}).get('sni', '')
        # l7_proto 如果还没设置（未匹配到帧），根据知名端口做兜底
        # 取两端中较小的端口（更可能是服务端端口）
        if not flow.l7_proto:
            ft = flow.five_tuple
            well_known_port = min(ft.src_port, ft.dst_port)
            port_map = {
                21: 'FTP', 22: 'SSH', 25: 'SMTP', 53: 'DNS',
                80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS',
                3306: 'MySQL', 5432: 'PostgreSQL', 6379: 'Redis',
                8080: 'HTTP', 8443: 'HTTPS', 27017: 'MongoDB'
            }
            flow.l7_proto = port_map.get(well_known_port, 'unknown')

    matched = sum(1 for f in flows.values() if f.dpi)
    print(f"    [tshark] 完成，{matched}/{len(flows)} 个流有 DPI 结果")


def _extract_ssl(flow: 'Flow', ssl_layer: dict, protos_str: str):
    """SSL/TLS 层提取 SNI、JA3 指纹、证书信息、TLS 版本"""
    info = flow.dpi.setdefault('ssl', {})

    # --- SNI (Client Hello 中的 server_name 扩展) ---
    sni_vals = _deep_find_all(ssl_layer, 'ssl.handshake.extensions_server_name')
    if sni_vals and not info.get('sni'):
        # 清洗 SNI：只保留可打印 ASCII 字符（字母、数字、点、短横线），去除控制字符和多余字节
        import re as _re
        raw_sni = sni_vals[0] if isinstance(sni_vals[0], str) else ''
        clean_sni = _re.sub(r'[^a-zA-Z0-9._\-]', '', raw_sni)
        if clean_sni:
            info['sni'] = clean_sni

    # --- TLS 版本 ---
    ver_map = {
        '0x0301': 'TLS 1.0', '0x00000301': 'TLS 1.0',
        '0x0302': 'TLS 1.1', '0x00000302': 'TLS 1.1',
        '0x0303': 'TLS 1.2', '0x00000303': 'TLS 1.2',
        '0x0304': 'TLS 1.3', '0x00000304': 'TLS 1.3',
    }
    # 优先取握手版本
    handshake_ver = _deep_find(ssl_layer, 'ssl.handshake.version')
    record_ver = _deep_find(ssl_layer, 'ssl.record.version')
    ver_raw = handshake_ver or record_ver
    if ver_raw and 'tls_version' not in info:
        info['tls_version'] = ver_map.get(ver_raw, ver_raw)

    # --- JA3 指纹（从 Client Hello 计算） ---
    # tshark 2.6 不直接输出 ja3，手工从 ClientHello 字段计算
    # 格式: SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
    if 'ja3' not in info:
        hs_type = _deep_find(ssl_layer, 'ssl.handshake.type')
        if hs_type == '1':  # ClientHello
            try:
                import hashlib
                # TLS 版本号（十进制）
                ver_hex = _deep_find(ssl_layer, 'ssl.handshake.version') or '0x0303'
                ver_int = int(ver_hex, 16)

                # 密码套件列表
                cipher_vals = _deep_find_all(ssl_layer, 'ssl.handshake.ciphersuite')
                # 过滤 GREASE 值（0x?a?a 格式）
                ciphers = [int(c) for c in cipher_vals
                           if int(c) not in (
                               0x0a0a,0x1a1a,0x2a2a,0x3a3a,0x4a4a,
                               0x5a5a,0x6a6a,0x7a7a,0x8a8a,0x9a9a,
                               0xaaaa,0xbaba,0xcaca,0xdada,0xeaea,0xfafa)]

                # 扩展类型列表
                ext_types = _deep_find_all(ssl_layer, 'ssl.handshake.extension.type')
                extensions = [int(e) for e in ext_types
                              if int(e) not in (
                                  0x0a0a,0x1a1a,0x2a2a,0x3a3a,0x4a4a,
                                  0x5a5a,0x6a6a,0x7a7a,0x8a8a,0x9a9a,
                                  0xaaaa,0xbaba,0xcaca,0xdada,0xeaea,0xfafa)]

                # 椭圆曲线组
                groups = _deep_find_all(ssl_layer, 'ssl.handshake.extensions_supported_group')
                ec_groups = [int(g, 16) if g.startswith('0x') else int(g)
                             for g in groups]

                # 椭圆曲线点格式
                ec_formats = _deep_find_all(ssl_layer, 'ssl.handshake.extensions_ec_point_format')
                ec_fmt = [int(f) for f in ec_formats]

                ja3_str = (
                    f"{ver_int},{'-'.join(str(c) for c in ciphers)},"
                    f"{'-'.join(str(e) for e in extensions)},"
                    f"{'-'.join(str(g) for g in ec_groups)},"
                    f"{'-'.join(str(f) for f in ec_fmt)}"
                )
                info['ja3'] = hashlib.md5(ja3_str.encode()).hexdigest()
                info['ja3_raw'] = ja3_str
            except Exception:
                pass

    # --- 证书信息 (Server Certificate) ---
    hs_type = _deep_find(ssl_layer, 'ssl.handshake.type')
    if hs_type == '11' or _deep_find(ssl_layer, 'ssl.handshake.certificate') is not None:
        cert_info = {}

        # 证书中的 CN / SANs
        cn_vals = _deep_find_all(ssl_layer, 'x509sat.uTF8String')
        if cn_vals:
            cert_info['common_names'] = list(dict.fromkeys(cn_vals))  # 去重保序

        dns_names = _deep_find_all(ssl_layer, 'x509ce.dNSName')
        if dns_names:
            cert_info['san_dns'] = list(dict.fromkeys(dns_names))

        # 有效期
        not_before = _deep_find(ssl_layer, 'pkix1explicit.generalTime')
        if not_before:
            cert_info['validity_start'] = not_before

        # 颁发者
        issuer_vals = _deep_find_all(ssl_layer, 'x509sat.printableString')
        if issuer_vals:
            cert_info['issuer_fields'] = list(dict.fromkeys(issuer_vals))

        if cert_info:
            info['certificate'] = cert_info

    # --- 密码套件（保存可读名称）---
    if 'cipher_suite' not in info:
        cs = _deep_find(ssl_layer, 'ssl.handshake.ciphersuite')
        if cs:
            info['cipher_suite'] = cs


def _extract_http(flow: 'Flow', http_layer: dict):
    """HTTP 层提取 host、uri、所有头域、body（支持 gzip 解压）"""
    import gzip
    info = flow.dpi.setdefault('http', {})

    # --- 请求行 / 响应行 基本字段 ---
    # 请求
    for src_key, dst_key in [
        ('http.host',                  'host'),
        ('http.request.method',        'method'),
        ('http.request.uri',           'uri'),
        ('http.request.full_uri',      'full_uri'),
        ('http.request.version',       'version'),
        ('http.user_agent',            'user_agent'),
        ('http.referer',               'referer'),
        ('http.cookie',                'cookie'),
        ('http.content_type',          'content_type'),
        ('http.content_encoding',      'content_encoding'),
        ('http.transfer_encoding',     'transfer_encoding'),
        ('http.content_length_header', 'content_length'),
        ('http.authorization',         'authorization'),
        # 响应
        ('http.response.code',         'response_code'),
        ('http.response.phrase',       'response_phrase'),
        ('http.server',                'server'),
        ('http.location',              'location'),
        ('http.set_cookie',            'set_cookie'),
    ]:
        val = http_layer.get(src_key)
        if val and dst_key not in info:
            info[dst_key] = val

    # --- 所有请求头（http.request.line 包含非标准头） ---
    req_lines = http_layer.get('http.request.line')
    if req_lines:
        if isinstance(req_lines, str):
            req_lines = [req_lines]
        headers = {}
        for line in req_lines:
            line = line.strip().rstrip('\r\n')
            if ':' in line:
                k, _, v = line.partition(':')
                headers[k.strip()] = v.strip()
        if headers:
            info.setdefault('request_headers', {}).update(headers)

    # --- 所有响应头 ---
    resp_lines = http_layer.get('http.response.line')
    if resp_lines:
        if isinstance(resp_lines, str):
            resp_lines = [resp_lines]
        headers = {}
        for line in resp_lines:
            line = line.strip().rstrip('\r\n')
            if ':' in line:
                k, _, v = line.partition(':')
                headers[k.strip()] = v.strip()
        if headers:
            info.setdefault('response_headers', {}).update(headers)

    # --- Body ---
    # tshark 的 http.file_data 是明文（已reassemble），data 是十六进制
    body_text = http_layer.get('http.file_data')
    if body_text is None:
        # 尝试从 data 字段取十六进制
        body_hex = http_layer.get('data')
        if body_hex and isinstance(body_hex, str):
            try:
                raw_bytes = bytes(int(b, 16) for b in body_hex.split(':') if b)
                encoding = info.get('content_encoding', '')
                if 'gzip' in encoding.lower():
                    try:
                        raw_bytes = gzip.decompress(raw_bytes)
                    except Exception:
                        pass
                body_text = raw_bytes.decode('utf-8', errors='replace')
            except Exception:
                body_text = body_hex[:400]

    if body_text:
        # 如果 file_data 是明文字符串，仍检查 gzip
        encoding = info.get('content_encoding', '')
        if isinstance(body_text, str) and 'gzip' in encoding.lower():
            try:
                raw_bytes = bytes(int(b, 16) for b in body_text.split(':') if b)
                body_text = gzip.decompress(raw_bytes).decode('utf-8', errors='replace')
            except Exception:
                pass
        # 截取前 500 字符
        if 'body_preview' not in info:
            info['body_preview'] = body_text[:500] if isinstance(body_text, str) else str(body_text)[:500]


def _extract_other(flow: 'Flow', layers: dict, protos_str: str):
    """其他协议：按 tshark 原始 JSON 返回，保存协议名和关键字段"""
    proto_parts = [p for p in protos_str.split(':') if p]
    skip = {'eth', 'ethertype', 'ip', 'ipv6', 'tcp', 'udp', 'icmp', 'arp', 'data'}
    app_protos = [p for p in proto_parts if p.lower() not in skip]
    if not app_protos:
        return

    proto_name = app_protos[-1].upper()
    proto_key  = app_protos[-1].lower()

    # 获取该协议的原始 tshark 层 dict
    proto_layer = layers.get(proto_key, {})

    info = flow.dpi.setdefault('other', {})
    # 如果同一流有多帧，保留已有的协议条目并更新
    if info.get('protocol', proto_name) == proto_name:
        info['protocol'] = proto_name
        if proto_layer and isinstance(proto_layer, dict):
            # 去掉 *_tree 的嵌套展开字段，只保留叶子值
            def _flatten_leaf(obj, out, prefix=''):
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        if k.endswith('_tree'):
                            continue
                        if isinstance(v, (str, int, float)):
                            out[k] = v
                        elif isinstance(v, dict):
                            _flatten_leaf(v, out, k)
                        elif isinstance(v, list):
                            for i, item in enumerate(v):
                                _flatten_leaf(item, out, f'{k}[{i}]')
            flat = {}
            _flatten_leaf(proto_layer, flat)
            # 首次写入或更新（不覆盖已有的）
            existing_fields = info.get('fields', {})
            existing_fields.update({k: v for k, v in flat.items()
                                     if k not in existing_fields})
            if existing_fields:
                info['fields'] = existing_fields


def _dpi_parse_fallback(flows: Dict[FiveTuple, Flow]):
    """tshark 不可用时的手工 DPI 回退"""
    for flow in flows.values():
        for pkt in flow.packets:
            payload = pkt.payload
            if not payload:
                continue
            # HTTP Host
            if b'Host:' in payload:
                try:
                    for line in payload.split(b'\r\n'):
                        if line.startswith(b'Host:'):
                            flow.host = line.split(b':', 1)[1].strip().decode('utf-8', errors='ignore')
                            break
                except:
                    pass
            # TLS SNI (\x16=TLS record)
            if payload[0:1] == b'\x16' and len(payload) > 43:
                try:
                    import re
                    domains = re.findall(rb'[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}', payload)
                    if domains:
                        flow.sni = domains[0].decode('utf-8', errors='ignore')
                except:
                    pass


# ============================================================================
# 主程序
# ============================================================================

def background_collector(output_dir: str, stop_event):
    """后台持续采集进程连接"""
    import time
    import sys
    all_connections_file = os.path.join(output_dir, "all_connections.jsonl")
    seen = set()
    
    sys.stderr.write("[采集器] 开始持续采集进程连接...\n")
    sys.stderr.flush()
    
    while not stop_event.is_set():
        try:
            connections = []
            # 采集所有连接
            for proto, filepath in [('tcp', '/proc/net/tcp'), ('tcp', '/proc/net/tcp6'),
                                    ('udp', '/proc/net/udp'), ('udp', '/proc/net/udp6')]:
                try:
                    with open(filepath, 'r') as f:
                        lines = f.readlines()[1:]
                    for line in lines:
                        parts = line.split()
                        if len(parts) < 10:
                            continue
                        local_addr, rem_addr, state, inode = parts[1], parts[2], parts[3], parts[9]
                        src_ip, src_port = parse_addr(local_addr)
                        dst_ip, dst_port = parse_addr(rem_addr)
                        is_listen = (state == '0A')
                        pid, name, cmdline = find_process_by_inode(inode)
                        if name.lower() in {'sshd', 'ssh', 'scp', 'sftp'}:
                            continue
                        if pid:
                            connections.append({
                                "pid": pid, "name": name, "cmdline": cmdline,
                                "src_ip": src_ip, "src_port": src_port,
                                "dst_ip": dst_ip, "dst_port": dst_port,
                                "protocol": proto, "is_listen": is_listen
                            })
                except:
                    pass
            
            # 写入新连接
            new_count = 0
            with open(all_connections_file, 'a') as f:
                for conn in connections:
                    key = (conn['src_ip'], conn['src_port'], conn['dst_ip'], conn['dst_port'], conn['protocol'])
                    if key not in seen:
                        seen.add(key)
                        f.write(json.dumps(conn) + '\n')
                        f.flush()
                        new_count += 1
            
            if new_count > 0:
                sys.stderr.write(f"[采集器] 新增 {new_count} 个连接，总计 {len(seen)} 个\n")
                sys.stderr.flush()
            
            # 采集间隔 500ms，进程连接变化不需要高频轮询
            time.sleep(0.5)
        except Exception as e:
            sys.stderr.write(f"[采集器] 错误: {e}\n")
            sys.stderr.flush()
            time.sleep(0.1)


def cmd_start(foreground=False):
    """开始采集。默认后台运行，传 foreground=True 时在当前进程执行（供后台子进程使用）"""
    import multiprocessing

    PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    # ── 非前台模式：将自身用 nohup 重新后台启动，立即返回 ──
    if not foreground:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir = os.path.join(PROJECT_ROOT, "test_report", timestamp)
        os.makedirs(output_dir, exist_ok=True)
        log_file = os.path.join(output_dir, "start.log")
        script = os.path.abspath(__file__)
        cmd = f'nohup python3 {script} start --foreground --output-dir {output_dir} > {log_file} 2>&1 & echo $!'
        result = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        bg_pid = result.stdout.decode().strip()
        print(f"采集已在后台启动 (PID: {bg_pid})")
        print(f"数据目录: {output_dir}")
        print(f"日志文件: {log_file}")
        print(f"停止命令: python3 {script} stop")
        return

    # ── 前台模式（后台子进程实际执行的逻辑）──
    # output_dir 由调用方通过 --output-dir 传入，已在上面创建好
    import argparse as _ap
    _parser = _ap.ArgumentParser(add_help=False)
    _parser.add_argument('--output-dir', dest='output_dir', default=None)
    _args, _ = _parser.parse_known_args()
    output_dir = _args.output_dir
    if not output_dir:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir = os.path.join(PROJECT_ROOT, "test_report", timestamp)
        os.makedirs(output_dir, exist_ok=True)

    print("=" * 60)
    print("DPI 分析 - 开始采集")
    print("=" * 60)

    # 启动后台持续采集进程
    stop_event = multiprocessing.Event()
    collector_proc = multiprocessing.Process(
        target=background_collector,
        args=(output_dir, stop_event)
    )
    collector_proc.start()

    # 保存进程信息（含自身 PID，供 stop 杀掉整个后台进程组）
    with open(os.path.join(output_dir, ".collector_info"), 'w') as f:
        json.dump({"pid": collector_proc.pid, "ppid": os.getpid()}, f)

    # 保存当前会话标记
    with open(os.path.join(PROJECT_ROOT, "test_report", ".current_session"), 'w') as f:
        f.write(output_dir)

    print(f"    进程持续采集已启动 (PID: {collector_proc.pid})")
    print(f"    采集模式: 持续采集 (500ms间隔)")
    print(f"    所有连接将实时保存到: all_connections.jsonl")

    # 开始抓包
    pcap_file = os.path.join(output_dir, "capture.pcap")
    pid = start_capture(pcap_file)

    if pid > 0:
        # 保存抓包 PID
        with open(os.path.join(output_dir, ".capture_pid"), 'w') as f:
            f.write(str(pid))

        print("\n" + "=" * 60)
        print("采集已启动！")
        print(f"数据目录: {output_dir}")
        print("=" * 60)
        print("\n请执行需要分析的操作...")
        print("完成后运行: python3 dpi_simple.py stop")

        # 前台模式需保持进程存活，否则 collector_proc 会被孤立
        collector_proc.join()


def cmd_stop():
    """停止采集并分析"""
    # 固定使用项目根目录下的 test_report
    PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # aliyun-agentic-ndr/
    test_report_dir = os.path.join(PROJECT_ROOT, "test_report")
    if not os.path.exists(test_report_dir):
        print("错误: 未找到 test_report 目录，请先执行 start")
        return
    
    # 优先使用当前会话标记
    session_file = os.path.join(test_report_dir, ".current_session")
    if os.path.exists(session_file):
        with open(session_file, 'r') as f:
            output_dir = f.read().strip()
        os.remove(session_file)  # 使用后删除
    else:
        # 获取所有时间戳子目录，找最新的
        subdirs = [d for d in os.listdir(test_report_dir) 
                   if os.path.isdir(os.path.join(test_report_dir, d)) and d[0].isdigit()]
        if not subdirs:
            print("错误: 未找到采集目录，请先执行 start")
            return
        latest_dir = sorted(subdirs)[-1]
        output_dir = os.path.join(test_report_dir, latest_dir)
    
    print("=" * 60)
    print("DPI 分析 - 停止并分析")
    print(f"目标目录: {output_dir}")
    print("=" * 60)
    
    # 停止后台进程采集
    print("[1/4] 停止进程连接采集...")
    collector_info_file = os.path.join(output_dir, ".collector_info")
    if os.path.exists(collector_info_file):
        try:
            with open(collector_info_file, 'r') as f:
                info = json.load(f)
                collector_pid = info.get("pid")
            if collector_pid:
                os.kill(collector_pid, 15)
                print(f"    已停止采集进程 (PID: {collector_pid})")
        except Exception as e:
            print(f"    停止采集进程时出错: {e}")
        os.remove(collector_info_file)
    
    # 停止抓包
    print("[2/4] 停止 PCAP 抓取...")
    pid_file = os.path.join(output_dir, ".capture_pid")
    if os.path.exists(pid_file):
        with open(pid_file, 'r') as f:
            pid = int(f.read().strip())
        try:
            os.kill(pid, 15)
            print("    已停止抓包进程")
        except:
            pass
        os.remove(pid_file)
    
    # 合并所有采集的连接数据
    print("[3/4] 合并进程连接数据...")
    all_connections_file = os.path.join(output_dir, "all_connections.jsonl")
    process_file = os.path.join(output_dir, "process_table.json")
    
    all_connections = []
    if os.path.exists(all_connections_file):
        with open(all_connections_file, 'r') as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        all_connections.append(json.loads(line))
                    except:
                        pass
        print(f"    从 all_connections.jsonl 加载了 {len(all_connections)} 条连接记录")
    
    # 保存合并后的进程表
    local_ips = get_local_ips()
    data = {
        "timestamp": datetime.now().isoformat(),
        "local_ips": list(local_ips),
        "connections": all_connections
    }
    with open(process_file, 'w') as f:
        json.dump(data, f, indent=2)
    print(f"    已保存到 process_table.json")
    
    # 分析
    print("[4/4] 执行 DPI 分析...")
    pcap_file = os.path.join(output_dir, "capture.pcap")
    report_dir = os.path.join(output_dir, "output")
    
    if not os.path.exists(pcap_file):
        print("    错误: 未找到 PCAP 文件")
        return

    # 直接前台分析，输出到终端
    analyze_pcap(pcap_file, process_file, report_dir)
    print("\n" + "=" * 60)
    print("分析完成！")
    print(f"输出目录: {report_dir}")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(description="DPI 分析工具 - 简单模式")
    parser.add_argument('command', choices=['start', 'stop'], help='start: 开始采集, stop: 停止并分析')
    parser.add_argument('--foreground', action='store_true', help='前台执行（供 start 内部使用）')
    parser.add_argument('--output-dir', dest='output_dir', default=None, help='指定输出目录（供 start 内部使用）')
    args = parser.parse_args()

    if args.command == 'start':
        cmd_start(foreground=args.foreground)
    elif args.command == 'stop':
        cmd_stop()


if __name__ == '__main__':
    main()
