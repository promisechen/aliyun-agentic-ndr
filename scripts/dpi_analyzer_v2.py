#!/usr/bin/env python3
"""
DPI 特征分析工具 V2

功能：
1. 抓取进程连接信息（五元组、进程名、PID）
2. 抓取本地 PCAP 报文（支持开始/停止）
3. DPI 分析：
   - 输出1: 按五元组流聚合，请求响应对 payload（最多50个交易）
   - 输出2: 按 Host/SNI 聚合
   - 输出3: 按进程名聚合

作者：Qoder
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
from dataclasses import dataclass, field, asdict
from collections import defaultdict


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
    protocol: str
    
    def to_dict(self) -> dict:
        return {
            "pid": self.pid,
            "process_name": self.process_name,
            "cmdline": self.cmdline[:200] if self.cmdline else "",
            "five_tuple": {
                "src": f"{self.src_ip}:{self.src_port}",
                "dst": f"{self.dst_ip}:{self.dst_port}",
                "protocol": self.protocol,
            }
        }


@dataclass
class Transaction:
    """请求响应对"""
    timestamp: float
    request_payload: bytes
    response_payload: bytes
    request_flags: Optional[str] = None
    response_flags: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "timestamp": datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "request": self._payload_to_str(self.request_payload),
            "response": self._payload_to_str(self.response_payload),
            "request_flags": self.request_flags,
            "response_flags": self.response_flags,
        }
    
    def _payload_to_str(self, payload: bytes) -> str:
        if not payload:
            return ""
        # 尝试解码为文本
        try:
            text = payload.decode('utf-8', errors='ignore')
            # 过滤不可打印字符
            printable = ''.join(c if 32 <= ord(c) < 127 or c in '\n\r\t' else '.' for c in text[:500])
            return printable
        except:
            return payload[:200].hex()


@dataclass
class FlowInfo:
    """五元组流信息"""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    process_name: str = "unknown"
    pid: int = 0
    transactions: List[Transaction] = field(default_factory=list)
    host: str = ""
    sni: str = ""
    ja3: str = ""
    
    def to_dict(self) -> dict:
        return {
            "five_tuple": {
                "src": f"{self.src_ip}:{self.src_port}",
                "dst": f"{self.dst_ip}:{self.dst_port}",
                "protocol": self.protocol,
            },
            "process": {
                "name": self.process_name,
                "pid": self.pid,
            },
            "host": self.host,
            "sni": self.sni,
            "ja3": self.ja3,
            "transaction_count": len(self.transactions),
            "transactions": [t.to_dict() for t in self.transactions[:50]],  # 最多50个
        }


# ============================================================================
# 进程连接采集
# ============================================================================

class ProcessCollector:
    """采集进程连接信息"""
    
    def __init__(self):
        self.connections: List[ProcessConnection] = []
        self.local_ips = self._get_local_ips()
    
    def _get_local_ips(self) -> Set[str]:
        """获取本机 IP"""
        ips = {'127.0.0.1'}
        try:
            result = subprocess.run(['ip', 'addr', 'show'], capture_output=True, text=True)
            for line in result.stdout.split('\n'):
                if 'inet ' in line:
                    parts = line.strip().split()
                    for part in parts:
                        if '/' in part and part[0].isdigit():
                            ips.add(part.split('/')[0])
        except:
            pass
        return ips
    
    def collect(self) -> List[ProcessConnection]:
        """采集所有进程连接（排除 SSH）"""
        self.connections = []
        self._parse_proc_net('/proc/net/tcp', 'tcp')
        self._parse_proc_net('/proc/net/tcp6', 'tcp')
        self._parse_proc_net('/proc/net/udp', 'udp')
        self._parse_proc_net('/proc/net/udp6', 'udp')
        return self.connections
    
    def _parse_proc_net(self, filepath: str, protocol: str):
        """解析 /proc/net/tcp 等文件"""
        try:
            with open(filepath, 'r') as f:
                lines = f.readlines()[1:]
            
            for line in lines:
                parts = line.split()
                if len(parts) < 10:
                    continue
                
                local_addr = parts[1]
                rem_addr = parts[2]
                inode = parts[9]
                
                local_ip, local_port = self._parse_addr(local_addr)
                rem_ip, rem_port = self._parse_addr(rem_addr)
                
                # 查找进程
                pid, process_name, cmdline = self._find_process(inode)
                
                # 排除 SSH 进程
                if process_name.lower() in {'sshd', 'ssh', 'scp', 'sftp', 'sftp-server'}:
                    continue
                
                if pid:
                    self.connections.append(ProcessConnection(
                        pid=pid, process_name=process_name, cmdline=cmdline,
                        src_ip=local_ip, src_port=local_port,
                        dst_ip=rem_ip, dst_port=rem_port, protocol=protocol
                    ))
        except Exception as e:
            print(f"解析 {filepath} 失败: {e}")
    
    def _parse_addr(self, addr_str: str) -> Tuple[str, int]:
        """解析地址"""
        if ':' not in addr_str:
            return '0.0.0.0', 0
        ip_hex, port_hex = addr_str.split(':')
        port = int(port_hex, 16)
        # IPv4 小端序
        if len(ip_hex) == 8:
            ip = '.'.join([str(int(ip_hex[i:i+2], 16)) for i in [6, 4, 2, 0]])
        else:
            ip = '0.0.0.0'
        return ip, port
    
    def _find_process(self, inode: str) -> Tuple[Optional[int], str, str]:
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
                                # 获取进程信息
                                try:
                                    with open(f'/proc/{pid}/comm', 'r') as f:
                                        name = f.read().strip()
                                except:
                                    name = "unknown"
                                try:
                                    with open(f'/proc/{pid}/cmdline', 'r') as f:
                                        cmdline = f.read().replace('\x00', ' ').strip()
                                except:
                                    cmdline = ""
                                return pid, name, cmdline
                        except:
                            continue
                except:
                    continue
        except:
            pass
        return None, "", ""
    
    def save(self, filepath: str):
        """保存到文件"""
        data = {
            "timestamp": datetime.now().isoformat(),
            "local_ips": list(self.local_ips),
            "connections": [c.to_dict() for c in self.connections],
        }
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        print(f"进程连接信息已保存: {filepath}")


# ============================================================================
# PCAP 抓取
# ============================================================================

class PcapCapture:
    """PCAP 报文抓取"""
    
    def __init__(self, output_dir: str):
        self.output_dir = output_dir
        self.process = None
        self.capture_file = None
        os.makedirs(output_dir, exist_ok=True)
    
    def find_interface(self) -> Optional[str]:
        """查找默认接口"""
        try:
            result = subprocess.run(['ip', 'route', 'show', 'default'], capture_output=True, text=True)
            for line in result.stdout.split('\n'):
                if 'dev' in line:
                    parts = line.split()
                    return parts[parts.index('dev') + 1]
        except:
            pass
        for iface in ['eth0', 'ens33', 'ens160']:
            if os.path.exists(f'/sys/class/net/{iface}'):
                return iface
        return None
    
    def start(self, interface: Optional[str] = None) -> bool:
        """开始抓取"""
        iface = interface or self.find_interface()
        if not iface:
            print("错误: 无法找到网络接口")
            return False
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.capture_file = os.path.join(self.output_dir, f"capture_{timestamp}.pcap")
        
        cmd = ['tcpdump', '-i', iface, '-w', self.capture_file]
        
        try:
            self.process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            print(f"开始抓取: {self.capture_file}")
            print(f"接口: {iface}")
            return True
        except Exception as e:
            print(f"启动失败: {e}")
            return False
    
    def stop(self) -> Optional[str]:
        """停止抓取"""
        if self.process:
            try:
                self.process.terminate()
                self.process.wait(timeout=5)
                print(f"抓取已停止: {self.capture_file}")
                return self.capture_file
            except:
                self.process.kill()
                return self.capture_file
        return None


# ============================================================================
# DPI 分析
# ============================================================================

class DpiAnalyzer:
    """DPI 特征分析器"""
    
    def __init__(self, pcap_file: str, process_table_file: str):
        self.pcap_file = pcap_file
        self.process_table = self._load_process_table(process_table_file)
        self.flows: Dict[Tuple, FlowInfo] = {}
        self.packets: List[dict] = []
    
    def _load_process_table(self, filepath: str) -> Dict[Tuple, ProcessConnection]:
        """加载进程表"""
        table = {}
        try:
            with open(filepath, 'r') as f:
                data = json.load(f)
            
            for conn_data in data.get('connections', []):
                five = conn_data['five_tuple']
                src_ip, src_port = five['src'].rsplit(':', 1)
                dst_ip, dst_port = five['dst'].rsplit(':', 1)
                
                conn = ProcessConnection(
                    pid=conn_data['pid'],
                    process_name=conn_data['process_name'],
                    cmdline=conn_data.get('cmdline', ''),
                    src_ip=src_ip, src_port=int(src_port),
                    dst_ip=dst_ip, dst_port=int(dst_port),
                    protocol=five['protocol']
                )
                
                # 双向键
                key1 = (src_ip, int(src_port), dst_ip, int(dst_port))
                key2 = (dst_ip, int(dst_port), src_ip, int(src_port))
                table[key1] = conn
                table[key2] = conn
        except Exception as e:
            print(f"加载进程表失败: {e}")
        
        return table
    
    def analyze(self):
        """执行 DPI 分析"""
        print(f"分析 PCAP: {self.pcap_file}")
        
        # 解析 PCAP
        self._parse_pcap()
        print(f"解析完成: {len(self.packets)} 个报文")
        
        # 聚合流
        self._aggregate_flows()
        print(f"流聚合完成: {len(self.flows)} 个流")
        
        # DPI 解析 payload
        self._dpi_parse()
        
        # 生成三个输出
        output1 = self._output_by_flow()
        output2 = self._output_by_host_sni()
        output3 = self._output_by_process()
        
        return output1, output2, output3
    
    def _parse_pcap(self):
        """解析 PCAP 文件"""
        try:
            with open(self.pcap_file, 'rb') as f:
                # 全局头部
                global_header = f.read(24)
                if len(global_header) < 24:
                    return
                
                magic = struct.unpack('I', global_header[0:4])[0]
                little_endian = magic in [0xa1b2c3d4, 0xa1b23c4d]
                ts_resolution = 1e-9 if magic in [0xa1b23c4d, 0x4d3cb2a1] else 1e-6
                endian = '<' if little_endian else '>'
                
                while True:
                    pkt_header = f.read(16)
                    if len(pkt_header) < 16:
                        break
                    
                    ts_sec, ts_usec, incl_len, _ = struct.unpack(f'{endian}IIII', pkt_header)
                    timestamp = ts_sec + ts_usec * ts_resolution
                    
                    pkt_data = f.read(incl_len)
                    if len(pkt_data) < incl_len:
                        break
                    
                    # 解析报文
                    pkt_info = self._parse_packet(timestamp, pkt_data)
                    if pkt_info:
                        self.packets.append(pkt_info)
        except Exception as e:
            print(f"解析 PCAP 失败: {e}")
    
    def _parse_packet(self, timestamp: float, data: bytes) -> Optional[dict]:
        """解析单个报文"""
        if len(data) < 14:
            return None
        
        eth_type = struct.unpack('!H', data[12:14])[0]
        if eth_type != 0x0800:
            return None
        
        ip_data = data[14:]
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
        flags = None
        
        if protocol == 6 and len(transport) >= 20:  # TCP
            src_port, dst_port = struct.unpack('!HH', transport[0:4])
            data_offset = (transport[12] >> 4) * 4
            flags_val = transport[13]
            
            flag_chars = []
            if flags_val & 0x01: flag_chars.append('F')
            if flags_val & 0x02: flag_chars.append('S')
            if flags_val & 0x04: flag_chars.append('R')
            if flags_val & 0x08: flag_chars.append('P')
            if flags_val & 0x10: flag_chars.append('A')
            if flags_val & 0x20: flag_chars.append('U')
            flags = ''.join(flag_chars)
            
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
    
    def _aggregate_flows(self):
        """聚合流到五元组"""
        for pkt in self.packets:
            key1 = (pkt['src_ip'], pkt['src_port'], pkt['dst_ip'], pkt['dst_port'])
            key2 = (pkt['dst_ip'], pkt['dst_port'], pkt['src_ip'], pkt['src_port'])
            
            if key1 in self.flows:
                flow = self.flows[key1]
                direction = 'forward'
            elif key2 in self.flows:
                flow = self.flows[key2]
                direction = 'backward'
            else:
                # 查找进程信息
                conn = self.process_table.get(key1) or self.process_table.get(key2)
                
                flow = FlowInfo(
                    src_ip=pkt['src_ip'], dst_ip=pkt['dst_ip'],
                    src_port=pkt['src_port'], dst_port=pkt['dst_port'],
                    protocol=pkt['protocol'],
                    process_name=conn.process_name if conn else "unknown",
                    pid=conn.pid if conn else 0,
                )
                self.flows[key1] = flow
                direction = 'forward'
            
            # 存储报文用于后续交易配对
            pkt['direction'] = direction
            pkt['flow_key'] = key1 if direction == 'forward' else key2
    
    def _dpi_parse(self):
        """DPI 解析：提取 Host、SNI、JA3、配对交易"""
        # 按流分组报文
        flow_packets = defaultdict(list)
        for pkt in self.packets:
            flow_packets[pkt['flow_key']].append(pkt)
        
        for key, flow in self.flows.items():
            pkts = flow_packets.get(key, [])
            
            # 解析 Host 和 SNI
            for pkt in pkts:
                payload = pkt['payload']
                if not payload:
                    continue
                
                # HTTP Host
                if b'Host:' in payload:
                    try:
                        headers = payload.split(b'\r\n')
                        for h in headers:
                            if h.startswith(b'Host:'):
                                flow.host = h.split(b':', 1)[1].strip().decode('utf-8', errors='ignore')
                                break
                    except:
                        pass
                
                # TLS SNI (简化解析)
                if payload[0:1] == b'\x16' and len(payload) > 43:  # TLS Handshake
                    try:
                        # 简单提取可能的域名
                        import re
                        domains = re.findall(rb'[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}', payload)
                        if domains:
                            flow.sni = domains[0].decode('utf-8', errors='ignore')
                    except:
                        pass
            
            # 配对交易（请求-响应）
            self._pair_transactions(flow, pkts)
    
    def _pair_transactions(self, flow: FlowInfo, packets: List[dict]):
        """配对请求-响应交易"""
        # 简化的交易配对：PSH 标志的报文作为请求，后续的作为响应
        i = 0
        while i < len(packets) and len(flow.transactions) < 50:
            pkt = packets[i]
            
            # 查找请求（有 payload 的 PSH 或 SYN）
            if pkt['payload'] and ('P' in (pkt['flags'] or '') or i == 0):
                request = pkt
                # 查找对应的响应（同方向的下一个有 payload 的报文或反向的报文）
                response = None
                for j in range(i + 1, min(i + 10, len(packets))):
                    if packets[j]['payload']:
                        response = packets[j]
                        break
                
                if response:
                    flow.transactions.append(Transaction(
                        timestamp=request['timestamp'],
                        request_payload=request['payload'],
                        response_payload=response['payload'],
                        request_flags=request['flags'],
                        response_flags=response['flags'],
                    ))
                    i = j + 1
                else:
                    i += 1
            else:
                i += 1
    
    def _output_by_flow(self) -> dict:
        """输出1: 按五元组流聚合"""
        result = {}
        
        for key, flow in self.flows.items():
            proc_name = flow.process_name
            dst_ip = flow.dst_ip
            host_sni = flow.host or flow.sni or f"{flow.dst_ip}:{flow.dst_port}"
            
            if proc_name not in result:
                result[proc_name] = {}
            
            if dst_ip not in result[proc_name]:
                result[proc_name][dst_ip] = {}
            
            result[proc_name][dst_ip][host_sni] = flow.to_dict()
        
        return result
    
    def _output_by_host_sni(self) -> dict:
        """输出2: 按 Host/SNI 聚合"""
        result = {}
        
        for key, flow in self.flows.items():
            host_sni = flow.host or flow.sni or f"{flow.dst_ip}:{flow.dst_port}"
            
            if host_sni not in result:
                result[host_sni] = {
                    "host_sni": host_sni,
                    "flows": [],
                    "processes": set(),
                    "total_transactions": 0,
                }
            
            result[host_sni]["flows"].append(flow.to_dict())
            result[host_sni]["processes"].add(flow.process_name)
            result[host_sni]["total_transactions"] += len(flow.transactions)
        
        # 转换 set 为 list
        for host_sni in result:
            result[host_sni]["processes"] = list(result[host_sni]["processes"])
        
        return result
    
    def _output_by_process(self) -> dict:
        """输出3: 按进程名聚合"""
        result = {}
        
        for key, flow in self.flows.items():
            proc_name = flow.process_name
            
            if proc_name not in result:
                result[proc_name] = {
                    "process_name": proc_name,
                    "hosts_sni": set(),
                    "ips": set(),
                    "ja3_fingerprints": set(),
                    "flow_count": 0,
                    "total_transactions": 0,
                }
            
            if flow.host or flow.sni:
                result[proc_name]["hosts_sni"].add(flow.host or flow.sni)
            result[proc_name]["ips"].add(flow.dst_ip)
            if flow.ja3:
                result[proc_name]["ja3_fingerprints"].add(flow.ja3)
            result[proc_name]["flow_count"] += 1
            result[proc_name]["total_transactions"] += len(flow.transactions)
        
        # 转换 set 为 list
        for proc in result:
            result[proc]["hosts_sni"] = list(result[proc]["hosts_sni"])
            result[proc]["ips"] = list(result[proc]["ips"])
            result[proc]["ja3_fingerprints"] = list(result[proc]["ja3_fingerprints"])
        
        return result
    
    def save_outputs(self, output_dir: str, output1: dict, output2: dict, output3: dict):
        """保存三个输出"""
        os.makedirs(output_dir, exist_ok=True)
        
        # 输出1: 按五元组流
        with open(os.path.join(output_dir, "output_by_flow.json"), 'w') as f:
            json.dump(output1, f, indent=2, ensure_ascii=False)
        print(f"输出1 (按五元组流): {output_dir}/output_by_flow.json")
        
        # 输出2: 按 Host/SNI
        with open(os.path.join(output_dir, "output_by_host_sni.json"), 'w') as f:
            json.dump(output2, f, indent=2, ensure_ascii=False)
        print(f"输出2 (按 Host/SNI): {output_dir}/output_by_host_sni.json")
        
        # 输出3: 按进程
        with open(os.path.join(output_dir, "output_by_process.json"), 'w') as f:
            json.dump(output3, f, indent=2, ensure_ascii=False)
        print(f"输出3 (按进程): {output_dir}/output_by_process.json")


# ============================================================================
# CLI
# ============================================================================

def main():
    parser = argparse.ArgumentParser(description="DPI 特征分析工具 V2")
    subparsers = parser.add_subparsers(dest='command')
    
    # collect
    collect_p = subparsers.add_parser('collect', help='采集进程连接')
    collect_p.add_argument('-o', '--output', default='process_table.json', help='输出文件')
    
    # capture-start
    start_p = subparsers.add_parser('capture-start', help='开始抓包')
    start_p.add_argument('-d', '--output-dir', default='/tmp/dpi_capture', help='输出目录')
    start_p.add_argument('-i', '--interface', help='网络接口')
    
    # capture-stop
    subparsers.add_parser('capture-stop', help='停止抓包')
    
    # analyze
    analyze_p = subparsers.add_parser('analyze', help='DPI分析')
    analyze_p.add_argument('-p', '--pcap', required=True, help='PCAP文件路径')
    analyze_p.add_argument('-t', '--process-table', required=True, help='进程表文件')
    analyze_p.add_argument('-o', '--output-dir', default='dpi_output', help='输出目录')
    
    args = parser.parse_args()
    
    if args.command == 'collect':
        collector = ProcessCollector()
        collector.collect()
        print(f"采集到 {len(collector.connections)} 个非 SSH 进程连接")
        collector.save(args.output)
    
    elif args.command == 'capture-start':
        capture = PcapCapture(args.output_dir)
        if capture.start(args.interface):
            print("抓包进行中，按 Ctrl+C 停止...")
            try:
                while True:
                    import time
                    time.sleep(1)
            except KeyboardInterrupt:
                capture.stop()
    
    elif args.command == 'capture-stop':
        # 通过查找 tcpdump 进程来停止
        try:
            result = subprocess.run(['pgrep', '-f', 'tcpdump'], capture_output=True, text=True)
            for pid in result.stdout.strip().split('\n'):
                if pid:
                    os.kill(int(pid), 15)
                    print(f"已停止 tcpdump (PID: {pid})")
        except Exception as e:
            print(f"停止失败: {e}")
    
    elif args.command == 'analyze':
        analyzer = DpiAnalyzer(args.pcap, args.process_table)
        output1, output2, output3 = analyzer.analyze()
        analyzer.save_outputs(args.output_dir, output1, output2, output3)
        print(f"\n分析完成，结果保存到: {args.output_dir}")
    
    else:
        parser.print_help()


if __name__ == '__main__':
    main()
