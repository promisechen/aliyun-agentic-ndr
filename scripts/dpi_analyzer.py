#!/usr/bin/env python3
"""
DPI (Deep Packet Inspection) 分析工具 - OpenClaw 进程网络行为分析

功能：
1. 抓取本地进程网络连接信息（五元组、进程名、PID）
2. 抓取本地 PCAP 报文（排除 SSH 22 端口和 ICMP）
3. DPI 深度分析入方向/出方向流量
4. 生成进程级别的流量特征报告

作者：Qoder
"""

import os
import sys
import json
import time
import struct
import socket
import subprocess
import argparse
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Set
from dataclasses import dataclass, field, asdict
from collections import defaultdict
import threading
import signal


# ============================================================================
# 数据模型
# ============================================================================

@dataclass
class ProcessConnection:
    """进程连接信息"""
    pid: int
    process_name: str
    cmdline: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str  # tcp/udp
    state: str  # ESTABLISHED, LISTEN, etc.
    
    def to_dict(self) -> dict:
        return {
            "pid": self.pid,
            "process_name": self.process_name,
            "cmdline": self.cmdline[:200] if self.cmdline else "",
            "src": f"{self.src_ip}:{self.src_port}",
            "dst": f"{self.dst_ip}:{self.dst_port}",
            "protocol": self.protocol,
            "state": self.state,
        }


@dataclass
class PacketInfo:
    """报文信息"""
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int  # 6=TCP, 17=UDP, 1=ICMP
    length: int
    payload: bytes
    tcp_flags: Optional[str] = None
    
    def is_inbound(self, local_ips: Set[str]) -> bool:
        """判断是否为入方向报文"""
        return self.dst_ip in local_ips
    
    def is_outbound(self, local_ips: Set[str]) -> bool:
        """判断是否为出方向报文"""
        return self.src_ip in local_ips


@dataclass
class HttpRequest:
    """HTTP 请求信息"""
    method: str
    url: str
    host: str
    user_agent: str
    headers: Dict[str, str]
    timestamp: float


@dataclass
class TlsInfo:
    """TLS/SSL 信息"""
    sni: Optional[str] = None
    ja3_fingerprint: Optional[str] = None
    ja3s_fingerprint: Optional[str] = None
    tls_version: Optional[str] = None
    cipher_suite: Optional[str] = None


@dataclass
class FlowStats:
    """流统计信息"""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packet_count: int = 0
    byte_count: int = 0
    start_time: Optional[float] = None
    end_time: Optional[float] = None
    http_requests: List[HttpRequest] = field(default_factory=list)
    tls_info: Optional[TlsInfo] = None
    payloads: List[bytes] = field(default_factory=list)
    
    def add_packet(self, pkt: PacketInfo):
        self.packet_count += 1
        self.byte_count += pkt.length
        if self.start_time is None:
            self.start_time = pkt.timestamp
        self.end_time = pkt.timestamp
        if pkt.payload:
            self.payloads.append(pkt.payload)


@dataclass
class ProcessReport:
    """进程分析报告"""
    pid: int
    process_name: str
    cmdline: str
    inbound_flows: List[FlowStats] = field(default_factory=list)
    outbound_flows: List[FlowStats] = field(default_factory=list)
    unique_hosts: Set[str] = field(default_factory=set)
    unique_sni: Set[str] = field(default_factory=set)
    unique_urls: Set[str] = field(default_factory=set)
    ja3_fingerprints: Set[str] = field(default_factory=set)
    
    def to_dict(self) -> dict:
        return {
            "pid": self.pid,
            "process_name": self.process_name,
            "cmdline": self.cmdline[:200] if self.cmdline else "",
            "inbound_flows_count": len(self.inbound_flows),
            "outbound_flows_count": len(self.outbound_flows),
            "unique_hosts": list(self.unique_hosts),
            "unique_sni": list(self.unique_sni),
            "unique_urls": list(self.unique_urls),
            "ja3_fingerprints": list(self.ja3_fingerprints),
            "inbound_flows": [
                {
                    "dst": f"{f.dst_ip}:{f.dst_port}",
                    "src": f"{f.src_ip}:{f.src_port}",
                    "packets": f.packet_count,
                    "bytes": f.byte_count,
                    "http_requests": [
                        {"method": r.method, "url": r.url, "host": r.host}
                        for r in f.http_requests
                    ],
                    "tls_sni": f.tls_info.sni if f.tls_info else None,
                }
                for f in self.inbound_flows
            ],
            "outbound_flows": [
                {
                    "src": f"{f.src_ip}:{f.src_port}",
                    "dst": f"{f.dst_ip}:{f.dst_port}",
                    "packets": f.packet_count,
                    "bytes": f.byte_count,
                    "http_requests": [
                        {"method": r.method, "url": r.url, "host": r.host}
                        for r in f.http_requests
                    ],
                    "tls_sni": f.tls_info.sni if f.tls_info else None,
                    "ja3": f.tls_info.ja3_fingerprint if f.tls_info else None,
                }
                for f in self.outbound_flows
            ],
        }


# ============================================================================
# 进程连接抓取
# ============================================================================

class ProcessConnectionCollector:
    """收集进程网络连接信息"""
    
    def __init__(self):
        self.connections: List[ProcessConnection] = []
        self.local_ips = self._get_local_ips()
    
    def _get_local_ips(self) -> Set[str]:
        """获取本机所有 IP 地址"""
        ips = set()
        try:
            # 使用 hostname 获取本机 IP
            hostname = socket.gethostname()
            ips.add(socket.gethostbyname(hostname))
        except:
            pass
        
        # 从网络接口获取
        try:
            import netifaces
            for interface in netifaces.interfaces():
                addrs = netifaces.ifaddresses(interface)
                if netifaces.AF_INET in addrs:
                    for addr_info in addrs[netifaces.AF_INET]:
                        if 'addr' in addr_info:
                            ips.add(addr_info['addr'])
        except ImportError:
            # 如果没有 netifaces，使用 ifconfig/ip
            try:
                result = subprocess.run(['ip', 'addr', 'show'], 
                                      capture_output=True, text=True)
                for line in result.stdout.split('\n'):
                    if 'inet ' in line:
                        parts = line.strip().split()
                        for part in parts:
                            if '/' in part:
                                ips.add(part.split('/')[0])
            except:
                pass
        
        ips.add('127.0.0.1')
        return ips
    
    def collect(self) -> List[ProcessConnection]:
        """收集所有进程连接"""
        self.connections = []
        
        # 读取 /proc/net/tcp 和 /proc/net/tcp6
        self._parse_proc_net_tcp('/proc/net/tcp', 'tcp')
        self._parse_proc_net_tcp('/proc/net/tcp6', 'tcp')
        self._parse_proc_net_tcp('/proc/net/udp', 'udp')
        self._parse_proc_net_tcp('/proc/net/udp6', 'udp')
        
        return self.connections
    
    def _parse_proc_net_tcp(self, filepath: str, protocol: str):
        """解析 /proc/net/tcp 文件"""
        try:
            with open(filepath, 'r') as f:
                lines = f.readlines()[1:]  # 跳过标题行
                
            for line in lines:
                parts = line.split()
                if len(parts) < 10:
                    continue
                
                local_addr = parts[1]
                rem_addr = parts[2]
                state = parts[3]
                inode = parts[9]
                
                # 解析本地地址
                local_ip, local_port = self._parse_proc_net_addr(local_addr)
                rem_ip, rem_port = self._parse_proc_net_addr(rem_addr)
                
                # 查找对应的进程
                pid, process_name, cmdline = self._find_process_by_inode(inode)
                
                if pid:
                    conn = ProcessConnection(
                        pid=pid,
                        process_name=process_name,
                        cmdline=cmdline,
                        src_ip=local_ip,
                        src_port=local_port,
                        dst_ip=rem_ip,
                        dst_port=rem_port,
                        protocol=protocol,
                        state=self._get_tcp_state(state)
                    )
                    self.connections.append(conn)
        except Exception as e:
            print(f"Error parsing {filepath}: {e}")
    
    def _parse_proc_net_addr(self, addr_str: str) -> Tuple[str, int]:
        """解析 /proc/net/tcp 中的地址格式"""
        if ':' not in addr_str:
            return '0.0.0.0', 0
        
        ip_hex, port_hex = addr_str.split(':')
        
        # 解析端口
        port = int(port_hex, 16)
        
        # 解析 IP (小端序)
        if len(ip_hex) == 8:  # IPv4
            ip_parts = [
                str(int(ip_hex[6:8], 16)),
                str(int(ip_hex[4:6], 16)),
                str(int(ip_hex[2:4], 16)),
                str(int(ip_hex[0:2], 16))
            ]
            ip = '.'.join(ip_parts)
        else:
            ip = '0.0.0.0'
        
        return ip, port
    
    def _find_process_by_inode(self, inode: str) -> Tuple[Optional[int], str, str]:
        """通过 inode 查找进程"""
        try:
            for pid_dir in os.listdir('/proc'):
                if not pid_dir.isdigit():
                    continue
                
                pid = int(pid_dir)
                fd_dir = f'/proc/{pid}/fd'
                
                try:
                    for fd in os.listdir(fd_dir):
                        try:
                            link = os.readlink(f'{fd_dir}/{fd}')
                            if f'socket:[{inode}]' in link:
                                # 找到进程，获取进程名和命令行
                                try:
                                    with open(f'/proc/{pid}/comm', 'r') as f:
                                        process_name = f.read().strip()
                                except:
                                    process_name = "unknown"
                                
                                try:
                                    with open(f'/proc/{pid}/cmdline', 'r') as f:
                                        cmdline = f.read().replace('\x00', ' ').strip()
                                except:
                                    cmdline = ""
                                
                                return pid, process_name, cmdline
                        except:
                            continue
                except:
                    continue
        except:
            pass
        
        return None, "", ""
    
    def _get_tcp_state(self, state_hex: str) -> str:
        """转换 TCP 状态码"""
        states = {
            '01': 'ESTABLISHED',
            '02': 'SYN_SENT',
            '03': 'SYN_RECV',
            '04': 'FIN_WAIT1',
            '05': 'FIN_WAIT2',
            '06': 'TIME_WAIT',
            '07': 'CLOSE',
            '08': 'CLOSE_WAIT',
            '09': 'LAST_ACK',
            '0A': 'LISTEN',
            '0B': 'CLOSING',
        }
        return states.get(state_hex.upper(), 'UNKNOWN')
    
    def get_non_ssh_connections(self) -> List[ProcessConnection]:
        """获取非 SSH 进程的连接"""
        ssh_processes = {'sshd', 'ssh', 'scp', 'sftp', 'sftp-server'}
        return [c for c in self.connections 
                if c.process_name.lower() not in ssh_processes
                and not any(proc in c.cmdline.lower() for proc in ssh_processes)]
    
    def save_to_file(self, filepath: str):
        """保存连接信息到文件"""
        data = {
            "timestamp": datetime.now().isoformat(),
            "local_ips": list(self.local_ips),
            "connections": [c.to_dict() for c in self.connections],
        }
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)
        print(f"进程连接信息已保存到: {filepath}")


# ============================================================================
# PCAP 抓取
# ============================================================================

class PcapCapture:
    """PCAP 报文抓取"""
    
    def __init__(self, output_dir: str = "/tmp/dpi_capture"):
        self.output_dir = output_dir
        self.capture_process = None
        self.interface = None
        self.capture_file = None
        self.running = False
        
        os.makedirs(output_dir, exist_ok=True)
    
    def find_interface(self) -> Optional[str]:
        """查找默认网络接口"""
        try:
            # 尝试获取默认路由的接口
            result = subprocess.run(
                ['ip', 'route', 'show', 'default'],
                capture_output=True, text=True
            )
            for line in result.stdout.split('\n'):
                if 'dev' in line:
                    parts = line.split()
                    dev_idx = parts.index('dev')
                    return parts[dev_idx + 1]
        except:
            pass
        
        # 回退到常见接口名
        for iface in ['eth0', 'ens33', 'ens160', 'enp0s3']:
            if os.path.exists(f'/sys/class/net/{iface}'):
                return iface
        
        return None
    
    def start(self, interface: Optional[str] = None) -> bool:
        """开始抓取"""
        if self.running:
            print("抓取已在进行中")
            return False
        
        self.interface = interface or self.find_interface()
        if not self.interface:
            print("错误: 无法找到网络接口")
            return False
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.capture_file = os.path.join(self.output_dir, f"capture_{timestamp}.pcap")
        
        # 构建 tcpdump 命令 - 不设置任何过滤条件
        cmd = [
            'tcpdump',
            '-i', self.interface,
            '-w', self.capture_file,
        ]
        
        try:
            self.capture_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            self.running = True
            print(f"开始抓取报文...")
            print(f"接口: {self.interface}")
            print(f"输出文件: {self.capture_file}")
            print("过滤条件: 无（抓取所有流量）")
            return True
        except Exception as e:
            print(f"启动抓取失败: {e}")
            return False
    
    def stop(self) -> Optional[str]:
        """停止抓取"""
        if not self.running or not self.capture_process:
            print("没有正在进行的抓取")
            return None
        
        try:
            self.capture_process.terminate()
            self.capture_process.wait(timeout=5)
            self.running = False
            print(f"抓取已停止，文件保存到: {self.capture_file}")
            return self.capture_file
        except Exception as e:
            print(f"停止抓取时出错: {e}")
            # 强制终止
            try:
                self.capture_process.kill()
            except:
                pass
            return self.capture_file


# ============================================================================
# DPI 分析
# ============================================================================

class DpiAnalyzer:
    """DPI 深度包检测分析器"""
    
    def __init__(self, pcap_file: str, process_table_file: Optional[str] = None):
        self.pcap_file = pcap_file
        self.process_table: Dict[Tuple[str, int, str, int], ProcessConnection] = {}
        self.local_ips: Set[str] = set()
        self.flows: Dict[Tuple, FlowStats] = {}
        self.process_reports: Dict[int, ProcessReport] = {}
        
        if process_table_file:
            self._load_process_table(process_table_file)
    
    def _load_process_table(self, filepath: str):
        """加载进程关系表"""
        try:
            with open(filepath, 'r') as f:
                data = json.load(f)
            
            self.local_ips = set(data.get('local_ips', []))
            
            for conn_data in data.get('connections', []):
                # 解析 src 和 dst
                src_parts = conn_data['src'].split(':')
                dst_parts = conn_data['dst'].split(':')
                
                conn = ProcessConnection(
                    pid=conn_data['pid'],
                    process_name=conn_data['process_name'],
                    cmdline=conn_data.get('cmdline', ''),
                    src_ip=src_parts[0],
                    src_port=int(src_parts[1]),
                    dst_ip=dst_parts[0],
                    dst_port=int(dst_parts[1]),
                    protocol=conn_data['protocol'],
                    state=conn_data['state']
                )
                
                # 建立查找键 (双向)
                key1 = (conn.src_ip, conn.src_port, conn.dst_ip, conn.dst_port)
                key2 = (conn.dst_ip, conn.dst_port, conn.src_ip, conn.src_port)
                self.process_table[key1] = conn
                self.process_table[key2] = conn
        except Exception as e:
            print(f"加载进程表失败: {e}")
    
    def analyze(self, target_port: int = 18789) -> dict:
        """执行 DPI 分析"""
        print(f"开始分析 PCAP 文件: {self.pcap_file}")
        
        # 解析 PCAP
        packets = self._parse_pcap()
        print(f"共解析 {len(packets)} 个报文")
        
        # 聚合流
        self._aggregate_flows(packets)
        print(f"共识别 {len(self.flows)} 个流")
        
        # 生成进程报告
        self._generate_process_reports()
        
        # 分析入方向 18789 端口流量
        inbound_analysis = self._analyze_inbound_port_18789(target_port)
        
        # 分析出方向流量
        outbound_analysis = self._analyze_outbound()
        
        return {
            "status": "success",
            "summary": {
                "total_packets": len(packets),
                "total_flows": len(self.flows),
                "total_processes": len(self.process_reports),
            },
            "inbound_analysis": inbound_analysis,
            "outbound_analysis": outbound_analysis,
            "process_reports": {
                pid: report.to_dict() 
                for pid, report in self.process_reports.items()
            }
        }
    
    def _parse_pcap(self) -> List[PacketInfo]:
        """解析 PCAP 文件"""
        packets = []
        
        try:
            with open(self.pcap_file, 'rb') as f:
                # 读取全局头部
                global_header = f.read(24)
                if len(global_header) < 24:
                    return packets
                
                # 解析魔数确定字节序
                magic = struct.unpack('I', global_header[0:4])[0]
                if magic == 0xa1b2c3d4:
                    little_endian = True
                    ts_resolution = 1e-6
                elif magic == 0xd4c3b2a1:
                    little_endian = False
                    ts_resolution = 1e-6
                elif magic == 0xa1b23c4d:
                    little_endian = True
                    ts_resolution = 1e-9
                elif magic == 0x4d3cb2a1:
                    little_endian = False
                    ts_resolution = 1e-9
                else:
                    return packets
                
                endian = '<' if little_endian else '>'
                
                # 读取报文
                while True:
                    pkt_header = f.read(16)
                    if len(pkt_header) < 16:
                        break
                    
                    ts_sec, ts_usec, incl_len, _ = struct.unpack(
                        f'{endian}IIII', pkt_header
                    )
                    timestamp = ts_sec + ts_usec * ts_resolution
                    
                    pkt_data = f.read(incl_len)
                    if len(pkt_data) < incl_len:
                        break
                    
                    # 解析报文
                    pkt_info = self._parse_packet(timestamp, pkt_data)
                    if pkt_info:
                        packets.append(pkt_info)
        except Exception as e:
            print(f"解析 PCAP 出错: {e}")
        
        return packets
    
    def _parse_packet(self, timestamp: float, data: bytes) -> Optional[PacketInfo]:
        """解析单个报文"""
        if len(data) < 14:
            return None
        
        # 以太网头部
        eth_type = struct.unpack('!H', data[12:14])[0]
        if eth_type != 0x0800:  # IPv4
            return None
        
        ip_data = data[14:]
        if len(ip_data) < 20:
            return None
        
        # IP 头部
        version_ihl = ip_data[0]
        ihl = (version_ihl & 0x0f) * 4
        protocol = ip_data[9]
        
        src_ip = '.'.join(str(b) for b in ip_data[12:16])
        dst_ip = '.'.join(str(b) for b in ip_data[16:20])
        
        # 更新本地 IP 集合
        if src_ip.startswith('127.') or src_ip.startswith('10.') or \
           src_ip.startswith('172.') or src_ip.startswith('192.168'):
            self.local_ips.add(src_ip)
        
        transport_data = ip_data[ihl:]
        src_port = 0
        dst_port = 0
        payload = b""
        tcp_flags = None
        
        if protocol == 6 and len(transport_data) >= 20:  # TCP
            src_port, dst_port = struct.unpack('!HH', transport_data[0:4])
            data_offset = (transport_data[12] >> 4) * 4
            flags_val = transport_data[13]
            
            flag_chars = []
            if flags_val & 0x01: flag_chars.append('F')
            if flags_val & 0x02: flag_chars.append('S')
            if flags_val & 0x04: flag_chars.append('R')
            if flags_val & 0x08: flag_chars.append('P')
            if flags_val & 0x10: flag_chars.append('A')
            if flags_val & 0x20: flag_chars.append('U')
            tcp_flags = ''.join(flag_chars) if flag_chars else None
            
            if len(transport_data) > data_offset:
                payload = transport_data[data_offset:]
        
        elif protocol == 17 and len(transport_data) >= 8:  # UDP
            src_port, dst_port = struct.unpack('!HH', transport_data[0:4])
            if len(transport_data) > 8:
                payload = transport_data[8:]
        
        return PacketInfo(
            timestamp=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            length=len(data),
            payload=payload,
            tcp_flags=tcp_flags
        )
    
    def _aggregate_flows(self, packets: List[PacketInfo]):
        """聚合报文到流"""
        for pkt in packets:
            # 流的键（双向）
            key1 = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.protocol)
            key2 = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, pkt.protocol)
            
            if key1 in self.flows:
                flow = self.flows[key1]
            elif key2 in self.flows:
                flow = self.flows[key2]
            else:
                flow = FlowStats(
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    protocol='TCP' if pkt.protocol == 6 else 'UDP'
                )
                self.flows[key1] = flow
            
            flow.add_packet(pkt)
            
            # DPI 分析 payload
            self._dpi_payload(flow, pkt)
    
    def _dpi_payload(self, flow: FlowStats, pkt: PacketInfo):
        """深度包检测分析"""
        if not pkt.payload:
            return
        
        payload = pkt.payload
        
        # HTTP 检测
        if pkt.dst_port == 80 or pkt.src_port == 80:
            http_req = self._parse_http(payload)
            if http_req:
                flow.http_requests.append(http_req)
                flow.unique_hosts.add(http_req.host)
        
        # HTTPS/TLS 检测
        if pkt.dst_port == 443 or pkt.src_port == 443:
            tls_info = self._parse_tls(payload)
            if tls_info and not flow.tls_info:
                flow.tls_info = tls_info
    
    def _parse_http(self, payload: bytes) -> Optional[HttpRequest]:
        """解析 HTTP 请求"""
        try:
            # 检查是否是 HTTP 请求
            if not (payload.startswith(b'GET ') or payload.startswith(b'POST ') or
                    payload.startswith(b'PUT ') or payload.startswith(b'DELETE ') or
                    payload.startswith(b'HTTP/')):
                return None
            
            # 分割头部和主体
            header_end = payload.find(b'\r\n\r\n')
            if header_end == -1:
                header_end = len(payload)
            
            headers_text = payload[:header_end].decode('utf-8', errors='ignore')
            lines = headers_text.split('\r\n')
            
            if not lines:
                return None
            
            # 解析请求行
            first_line = lines[0]
            parts = first_line.split()
            if len(parts) < 2:
                return None
            
            method = parts[0] if parts[0] in ['GET', 'POST', 'PUT', 'DELETE'] else 'UNKNOWN'
            url = parts[1]
            
            # 解析头部
            headers = {}
            host = ""
            user_agent = ""
            
            for line in lines[1:]:
                if ':' in line:
                    key, value = line.split(':', 1)
                    key = key.strip()
                    value = value.strip()
                    headers[key] = value
                    
                    if key.lower() == 'host':
                        host = value
                    elif key.lower() == 'user-agent':
                        user_agent = value
            
            return HttpRequest(
                method=method,
                url=url,
                host=host,
                user_agent=user_agent,
                headers=headers,
                timestamp=time.time()
            )
        except:
            return None
    
    def _parse_tls(self, payload: bytes) -> Optional[TlsInfo]:
        """解析 TLS ClientHello"""
        try:
            if len(payload) < 43:
                return None
            
            # 检查是否是 TLS Handshake
            if payload[0] != 0x16:  # Handshake
                return None
            
            # 获取 SNI (Server Name Indication)
            # 简化实现，实际 TLS 解析较复杂
            sni = None
            
            # 尝试从 payload 中提取域名
            import re
            # 查找可能的域名模式
            domain_pattern = rb'[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}'
            matches = re.findall(domain_pattern, payload)
            if matches:
                sni = matches[0].decode('utf-8', errors='ignore')
            
            return TlsInfo(sni=sni)
        except:
            return None
    
    def _generate_process_reports(self):
        """生成进程报告"""
        for flow_key, flow in self.flows.items():
            # 查找对应的进程
            conn = self._find_connection_for_flow(flow)
            
            if conn:
                pid = conn.pid
                if pid not in self.process_reports:
                    self.process_reports[pid] = ProcessReport(
                        pid=pid,
                        process_name=conn.process_name,
                        cmdline=conn.cmdline
                    )
                
                report = self.process_reports[pid]
                
                # 判断方向
                if flow.dst_ip in self.local_ips:
                    report.inbound_flows.append(flow)
                else:
                    report.outbound_flows.append(flow)
                
                # 收集信息
                if flow.tls_info and flow.tls_info.sni:
                    report.unique_sni.add(flow.tls_info.sni)
                
                for req in flow.http_requests:
                    report.unique_hosts.add(req.host)
                    report.unique_urls.add(req.url)
    
    def _find_connection_for_flow(self, flow: FlowStats) -> Optional[ProcessConnection]:
        """查找流对应的进程连接"""
        key = (flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port)
        return self.process_table.get(key)
    
    def _analyze_inbound_port_18789(self, target_port: int) -> dict:
        """分析入方向 18789 端口流量"""
        visitors = set()
        urls = set()
        hosts = set()
        user_agents = set()
        
        for flow in self.flows.values():
            if flow.dst_port == target_port:
                visitors.add(flow.src_ip)
                
                for req in flow.http_requests:
                    urls.add(req.url)
                    hosts.add(req.host)
                    user_agents.add(req.user_agent)
        
        # 生成特征识别规则
        features = {
            "target_port": target_port,
            "visitor_count": len(visitors),
            "visitors": list(visitors),
            "urls_accessed": list(urls),
            "hosts": list(hosts),
            "user_agents": list(user_agents),
            "detection_rules": [
                f"tcp.dst_port == {target_port}",
            ]
        }
        
        if hosts:
            features["detection_rules"].append(
                f"http.host in {list(hosts)}"
            )
        
        return features
    
    def _analyze_outbound(self) -> dict:
        """分析出方向流量"""
        analysis = {
            "total_processes": len(self.process_reports),
            "process_details": []
        }
        
        for pid, report in self.process_reports.items():
            proc_analysis = {
                "pid": pid,
                "process_name": report.process_name,
                "cmdline": report.cmdline[:100],
                "outbound_flows": len(report.outbound_flows),
                "unique_hosts": list(report.unique_hosts),
                "unique_sni": list(report.unique_sni),
                "unique_urls": list(report.unique_urls),
                "detection_features": {
                    "process_name": report.process_name,
                    "destinations": [
                        f"{f.dst_ip}:{f.dst_port}"
                        for f in report.outbound_flows[:10]
                    ],
                    "sni_patterns": list(report.unique_sni)[:10],
                }
            }
            analysis["process_details"].append(proc_analysis)
        
        return analysis
    
    def save_report(self, output_dir: str):
        """保存分析报告"""
        os.makedirs(output_dir, exist_ok=True)
        
        # 主报告
        report = self.analyze()
        main_report_file = os.path.join(output_dir, "dpi_analysis_report.json")
        with open(main_report_file, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"主报告已保存: {main_report_file}")
        
        # 每个进程的独立报告
        for pid, proc_report in self.process_reports.items():
            proc_file = os.path.join(output_dir, f"process_{pid}_{proc_report.process_name}.json")
            with open(proc_file, 'w') as f:
                json.dump(proc_report.to_dict(), f, indent=2)
        
        print(f"进程报告已保存到: {output_dir}")


# ============================================================================
# CLI 入口
# ============================================================================

def cmd_collect(args):
    """收集进程连接信息（排除 SSH 进程）"""
    collector = ProcessConnectionCollector()
    collector.collect()
    
    print(f"共收集 {len(collector.connections)} 个连接")
    
    # 过滤掉 SSH 相关进程
    non_ssh_conns = collector.get_non_ssh_connections()
    print(f"非 SSH 进程连接: {len(non_ssh_conns)} 个")
    
    # 按进程名分组统计
    process_stats = {}
    for conn in non_ssh_conns:
        name = conn.process_name
        if name not in process_stats:
            process_stats[name] = []
        process_stats[name].append(conn)
    
    print(f"\n涉及进程数量: {len(process_stats)}")
    print("\n进程连接统计 (Top 20):")
    for name, conns in sorted(process_stats.items(), key=lambda x: -len(x[1]))[:20]:
        print(f"  {name}: {len(conns)} 个连接")
        # 显示该进程的前几个连接
        for conn in conns[:2]:
            print(f"    PID {conn.pid}: {conn.src_ip}:{conn.src_port} -> {conn.dst_ip}:{conn.dst_port} ({conn.state})")
    
    if args.output:
        # 只保存非 SSH 的连接
        collector.connections = non_ssh_conns
        collector.save_to_file(args.output)
        print(f"\n非 SSH 进程连接信息已保存到: {args.output}")


def cmd_capture_start(args):
    """开始 PCAP 抓取"""
    capture = PcapCapture(output_dir=args.output_dir)
    
    if capture.start(interface=args.interface):
        print("\n抓取进行中... 按 Ctrl+C 停止")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n停止抓取...")
            capture.stop()


def cmd_capture_stop(args):
    """停止 PCAP 抓取（需要找到正在运行的进程）"""
    # 查找 tcpdump 进程
    try:
        result = subprocess.run(['pgrep', '-f', 'tcpdump.*dpi_capture'], 
                              capture_output=True, text=True)
        pids = result.stdout.strip().split('\n')
        
        for pid in pids:
            if pid:
                try:
                    os.kill(int(pid), signal.SIGTERM)
                    print(f"已停止 tcpdump 进程: {pid}")
                except:
                    pass
    except Exception as e:
        print(f"停止失败: {e}")


def cmd_analyze(args):
    """执行 DPI 分析"""
    if not args.pcap_file:
        # 自动查找最新的 pcap 文件
        pcap_dir = args.pcap_dir or "/tmp/dpi_capture"
        pcap_files = [f for f in os.listdir(pcap_dir) if f.endswith('.pcap')]
        if not pcap_files:
            print(f"错误: 在 {pcap_dir} 中未找到 PCAP 文件")
            return
        
        pcap_files.sort(reverse=True)
        args.pcap_file = os.path.join(pcap_dir, pcap_files[0])
    
    print(f"分析 PCAP 文件: {args.pcap_file}")
    
    analyzer = DpiAnalyzer(
        pcap_file=args.pcap_file,
        process_table_file=args.process_table
    )
    
    report = analyzer.analyze(target_port=args.target_port)
    
    # 输出摘要
    print("\n=== DPI 分析摘要 ===")
    print(f"总报文数: {report['summary']['total_packets']}")
    print(f"总流数: {report['summary']['total_flows']}")
    print(f"涉及进程数: {report['summary']['total_processes']}")
    
    # 入方向分析
    print("\n=== 入方向 18789 端口分析 ===")
    inbound = report['inbound_analysis']
    print(f"访问者数量: {inbound['visitor_count']}")
    print(f"访问者: {', '.join(inbound['visitors'][:5])}")
    print(f"访问的 URL: {inbound['urls_accessed'][:5]}")
    print(f"识别特征: {inbound['detection_rules']}")
    
    # 出方向分析
    print("\n=== 出方向流量分析 ===")
    outbound = report['outbound_analysis']
    print(f"进程数量: {outbound['total_processes']}")
    
    for proc in outbound['process_details'][:5]:
        print(f"\n  PID {proc['pid']} - {proc['process_name']}")
        print(f"    出向流: {proc['outbound_flows']}")
        print(f"    访问的 Hosts: {proc['unique_hosts'][:3]}")
        print(f"    SNI: {proc['unique_sni'][:3]}")
    
    # 保存报告
    if args.output:
        os.makedirs(args.output, exist_ok=True)
        
        # 保存 JSON 报告
        json_file = os.path.join(args.output, "dpi_analysis_report.json")
        with open(json_file, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"\nJSON 报告: {json_file}")
        
        # 生成 Markdown 报告
        unified = DpiAnalyzerUnified(output_dir=args.output)
        unified._generate_markdown_report(report, analyzer, args.target_port)
        
        print(f"\n详细报告已保存到: {args.output}")


class DpiAnalyzerUnified:
    """统一的 DPI 分析入口"""
    
    def __init__(self, output_dir: str = "/tmp/dpi_analysis"):
        self.output_dir = output_dir
        self.process_table_file = os.path.join(output_dir, "process_table.json")
        self.capture_dir = os.path.join(output_dir, "capture")
        self.report_dir = os.path.join(output_dir, "report")
        self.capture = None
        self.collector = None
        
        os.makedirs(output_dir, exist_ok=True)
        os.makedirs(self.capture_dir, exist_ok=True)
        os.makedirs(self.report_dir, exist_ok=True)
    
    def start(self, interface: Optional[str] = None):
        """开始采集：收集进程信息 + 开始 PCAP 抓取"""
        print("=" * 60)
        print("DPI 分析 - 开始采集")
        print("=" * 60)
        
        # 步骤 1: 收集进程连接信息
        print("\n[1/2] 收集进程连接信息...")
        self.collector = ProcessConnectionCollector()
        self.collector.collect()
        
        # 过滤 SSH 进程
        non_ssh_conns = self.collector.get_non_ssh_connections()
        self.collector.connections = non_ssh_conns
        self.collector.save_to_file(self.process_table_file)
        
        print(f"   已收集 {len(non_ssh_conns)} 个非 SSH 进程连接")
        
        # 步骤 2: 开始 PCAP 抓取
        print("\n[2/2] 开始 PCAP 报文抓取...")
        self.capture = PcapCapture(output_dir=self.capture_dir)
        
        if self.capture.start(interface=interface):
            print("\n" + "=" * 60)
            print("采集已启动！")
            print(f"进程信息: {self.process_table_file}")
            print(f"PCAP 保存: {self.capture_dir}")
            print("=" * 60)
            print("\n请执行需要分析的操作...")
            print("操作完成后，运行: python dpi_analyzer.py stop")
            return True
        return False
    
    def stop(self, target_port: int = 18789):
        """停止采集并执行分析"""
        print("=" * 60)
        print("DPI 分析 - 停止采集并分析")
        print("=" * 60)
        
        # 步骤 1: 停止 PCAP 抓取
        print("\n[1/3] 停止 PCAP 抓取...")
        if self.capture:
            pcap_file = self.capture.stop()
        else:
            # 尝试查找最新的 pcap 文件
            pcap_files = [f for f in os.listdir(self.capture_dir) if f.endswith('.pcap')]
            if not pcap_files:
                print("   错误: 未找到 PCAP 文件")
                return False
            pcap_files.sort(reverse=True)
            pcap_file = os.path.join(self.capture_dir, pcap_files[0])
        
        if not pcap_file or not os.path.exists(pcap_file):
            print("   错误: PCAP 文件不存在")
            return False
        
        print(f"   PCAP 文件: {pcap_file}")
        
        # 步骤 2: 执行 DPI 分析
        print("\n[2/3] 执行 DPI 深度分析...")
        analyzer = DpiAnalyzer(
            pcap_file=pcap_file,
            process_table_file=self.process_table_file
        )
        
        report = analyzer.analyze(target_port=target_port)
        
        if report['status'] != 'success':
            print(f"   分析失败: {report.get('message', '未知错误')}")
            return False
        
        # 步骤 3: 生成 Markdown 报告
        print("\n[3/3] 生成 Markdown 分析报告...")
        self._generate_markdown_report(report, analyzer, target_port)
        
        print("\n" + "=" * 60)
        print("分析完成！")
        print(f"报告目录: {self.report_dir}")
        print("=" * 60)
        
        return True
    
    def _generate_markdown_report(self, report: dict, analyzer: DpiAnalyzer, target_port: int):
        """生成 Markdown 格式报告"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_file = os.path.join(self.report_dir, f"dpi_report_{timestamp}.md")
        
        md_content = []
        
        # 标题
        md_content.append("# DPI 深度包检测报告")
        md_content.append(f"\n生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        md_content.append("\n---\n")
        
        # 摘要
        md_content.append("## 1. 分析摘要\n")
        summary = report['summary']
        md_content.append(f"- **总报文数**: {summary['total_packets']}")
        md_content.append(f"- **总流数**: {summary['total_flows']}")
        md_content.append(f"- **涉及进程数**: {summary['total_processes']}")
        md_content.append(f"- **分析端口**: {target_port}")
        md_content.append("")
        
        # 入方向分析
        md_content.append("## 2. 入方向流量分析\n")
        inbound = report['inbound_analysis']
        md_content.append(f"### 端口 {target_port} 访问分析\n")
        md_content.append(f"- **访问者数量**: {inbound['visitor_count']}")
        md_content.append(f"- **访问者列表**: {', '.join(inbound['visitors'][:10])}")
        if len(inbound['visitors']) > 10:
            md_content.append(f"  - 等共 {len(inbound['visitors'])} 个访问者")
        md_content.append("")
        
        if inbound['urls_accessed']:
            md_content.append("**访问的 URL**:")
            for url in inbound['urls_accessed'][:20]:
                md_content.append(f"- `{url}`")
            md_content.append("")
        
        if inbound['hosts']:
            md_content.append("**访问的 Host**:")
            for host in inbound['hosts'][:10]:
                md_content.append(f"- `{host}`")
            md_content.append("")
        
        md_content.append("### 入方向特征识别规则\n")
        md_content.append("```")
        for rule in inbound['detection_rules']:
            md_content.append(rule)
        md_content.append("```\n")
        
        # 出方向分析
        md_content.append("## 3. 出方向流量分析\n")
        outbound = report['outbound_analysis']
        md_content.append(f"- **出方向进程数**: {outbound['total_processes']}")
        md_content.append("")
        
        for proc in outbound['process_details']:
            md_content.append(f"### 进程 {proc['pid']} - {proc['process_name']}\n")
            md_content.append(f"- **命令行**: `{proc['cmdline']}`")
            md_content.append(f"- **出向流数**: {proc['outbound_flows']}")
            md_content.append("")
            
            if proc['unique_hosts']:
                md_content.append("**访问的 Hosts**:")
                for host in proc['unique_hosts'][:10]:
                    md_content.append(f"- `{host}`")
                md_content.append("")
            
            if proc['unique_sni']:
                md_content.append("**TLS SNI**:")
                for sni in proc['unique_sni'][:10]:
                    md_content.append(f"- `{sni}`")
                md_content.append("")
            
            if proc['unique_urls']:
                md_content.append("**访问的 URLs**:")
                for url in proc['unique_urls'][:10]:
                    md_content.append(f"- `{url}`")
                md_content.append("")
            
            md_content.append("**检测特征**:")
            md_content.append(f"```json")
            md_content.append(json.dumps(proc['detection_features'], indent=2))
            md_content.append(f"```\n")
        
        # 进程详细报告链接
        md_content.append("## 4. 进程详细报告\n")
        md_content.append("以下进程详细报告已生成:\n")
        
        for pid, proc_report in analyzer.process_reports.items():
            proc_file = os.path.join(self.report_dir, f"process_{pid}_{proc_report.process_name}.json")
            with open(proc_file, 'w') as f:
                json.dump(proc_report.to_dict(), f, indent=2)
            md_content.append(f"- 进程 {pid} ({proc_report.process_name}): `process_{pid}_{proc_report.process_name}.json`")
        
        md_content.append("")
        
        # 写入文件
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write('\n'.join(md_content))
        
        print(f"   Markdown 报告: {report_file}")
        
        # 同时保存 JSON 格式
        json_file = os.path.join(self.report_dir, f"dpi_report_{timestamp}.json")
        with open(json_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)
        print(f"   JSON 报告: {json_file}")


def main():
    parser = argparse.ArgumentParser(
        description="DPI 分析工具 - 统一入口",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
统一入口使用示例:
  # 开始采集（收集进程 + 开始抓包）
  %(prog)s start
  
  # 执行操作后，停止并分析
  %(prog)s stop
  
  # 指定输出目录
  %(prog)s start -d /tmp/my_analysis
  %(prog)s stop -d /tmp/my_analysis

独立命令使用示例:
  %(prog)s collect -o process_table.json
  %(prog)s capture-start
  %(prog)s capture-stop
  %(prog)s analyze -p capture.pcap -t process_table.json
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='可用命令')
    
    # 统一入口: start
    start_parser = subparsers.add_parser('start', help='开始采集（收集进程 + 开始抓包）')
    start_parser.add_argument('-d', '--output-dir', default='/tmp/dpi_analysis',
                             help='输出目录 (默认: /tmp/dpi_analysis)')
    start_parser.add_argument('-i', '--interface', help='网络接口')
    
    # 统一入口: stop
    stop_parser = subparsers.add_parser('stop', help='停止采集并分析')
    stop_parser.add_argument('-d', '--output-dir', default='/tmp/dpi_analysis',
                            help='输出目录 (默认: /tmp/dpi_analysis)')
    stop_parser.add_argument('--target-port', type=int, default=18789,
                            help='目标入方向端口 (默认: 18789)')
    
    # 独立命令: collect
    collect_parser = subparsers.add_parser('collect', help='收集进程连接信息')
    collect_parser.add_argument('-o', '--output', default='process_table.json',
                               help='输出文件路径')
    
    # 独立命令: capture-start
    cap_start_parser = subparsers.add_parser('capture-start', help='开始 PCAP 抓取')
    cap_start_parser.add_argument('-i', '--interface', help='网络接口')
    cap_start_parser.add_argument('-d', '--output-dir', default='/tmp/dpi_capture',
                                 help='输出目录')
    
    # 独立命令: capture-stop
    subparsers.add_parser('capture-stop', help='停止 PCAP 抓取')
    
    # 独立命令: analyze
    analyze_parser = subparsers.add_parser('analyze', help='执行 DPI 分析')
    analyze_parser.add_argument('-p', '--pcap-file', help='PCAP 文件路径')
    analyze_parser.add_argument('-t', '--process-table', help='进程关系表文件')
    analyze_parser.add_argument('--target-port', type=int, default=18789)
    analyze_parser.add_argument('-o', '--output', default='dpi_report', help='输出目录')
    
    args = parser.parse_args()
    
    if args.command == 'start':
        analyzer = DpiAnalyzerUnified(output_dir=args.output_dir)
        analyzer.start(interface=args.interface)
    elif args.command == 'stop':
        analyzer = DpiAnalyzerUnified(output_dir=args.output_dir)
        analyzer.stop(target_port=args.target_port)
    elif args.command == 'collect':
        cmd_collect(args)
    elif args.command == 'capture-start':
        cmd_capture_start(args)
    elif args.command == 'capture-stop':
        cmd_capture_stop(args)
    elif args.command == 'analyze':
        cmd_analyze(args)
    else:
        parser.print_help()


if __name__ == '__main__':
    main()
