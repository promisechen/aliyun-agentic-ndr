"""
PCAP 流分析工具（纯 Python 实现，无需 scapy）

基于五元组对 PCAP 文件进行流级别分析，提取：
- 五元组信息（源IP、目的IP、源端口、目的端口、协议）
- 流的时间范围（开始时间、结束时间）
- 报文统计（报文数、字节数）
- 协议识别
- Payload 提取（类似 Wireshark 流追踪）
"""

import json
import struct
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any, BinaryIO
from dataclasses import dataclass, field
from collections import defaultdict
import sys


# 协议号映射
PROTOCOL_MAP = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

# 常见端口映射
WELL_KNOWN_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Proxy",
    9200: "Elasticsearch",
}


@dataclass
class FiveTuple:
    """五元组"""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    
    def __hash__(self):
        return hash((self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol))
    
    def __eq__(self, other):
        return (self.src_ip == other.src_ip and 
                self.dst_ip == other.dst_ip and 
                self.src_port == other.src_port and 
                self.dst_port == other.dst_port and 
                self.protocol == other.protocol)
    
    def reverse(self) -> "FiveTuple":
        """获取反向流五元组"""
        return FiveTuple(
            src_ip=self.dst_ip,
            dst_ip=self.src_ip,
            src_port=self.dst_port,
            dst_port=self.src_port,
            protocol=self.protocol
        )
    
    def to_dict(self) -> dict:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": PROTOCOL_MAP.get(self.protocol, f"IP-{self.protocol}"),
            "protocol_num": self.protocol,
        }


@dataclass
class PacketInfo:
    """报文信息"""
    timestamp: float  # 秒级时间戳
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    length: int  # 报文长度
    payload: bytes  # 报文 payload
    flags: Optional[str] = None  # TCP flags
    seq: Optional[int] = None  # TCP sequence number
    ack: Optional[int] = None  # TCP ack number
    
    def to_dict(self, include_payload: bool = False) -> dict:
        result = {
            "timestamp": self.timestamp,
            "datetime": datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "src": f"{self.src_ip}:{self.src_port}",
            "dst": f"{self.dst_ip}:{self.dst_port}",
            "protocol": PROTOCOL_MAP.get(self.protocol, f"IP-{self.protocol}"),
            "length": self.length,
        }
        if self.flags:
            result["flags"] = self.flags
        if include_payload and self.payload:
            result["payload_preview"] = self._bytes_to_text(self.payload[:200])
        return result
    
    def _bytes_to_text(self, data: bytes) -> str:
        """将字节转换为可打印文本"""
        try:
            text = data.decode('utf-8', errors='ignore')
            return ''.join(c if 32 <= ord(c) < 127 or c in '\n\r\t' else '.' for c in text)
        except:
            return data.hex()


@dataclass
class StreamInfo:
    """流信息"""
    five_tuple: FiveTuple
    packets: List[PacketInfo] = field(default_factory=list)
    
    # 统计信息
    packet_count: int = 0
    total_bytes: int = 0
    start_time: Optional[float] = None
    end_time: Optional[float] = None
    
    # 应用层协议识别
    app_protocol: Optional[str] = None
    
    def add_packet(self, packet: PacketInfo):
        """添加报文到流"""
        self.packets.append(packet)
        self.packet_count += 1
        self.total_bytes += packet.length
        
        if self.start_time is None or packet.timestamp < self.start_time:
            self.start_time = packet.timestamp
        if self.end_time is None or packet.timestamp > self.end_time:
            self.end_time = packet.timestamp
    
    def detect_protocol(self) -> str:
        """检测应用层协议"""
        src_port = self.five_tuple.src_port
        dst_port = self.five_tuple.dst_port
        
        # 基于端口识别
        if dst_port in WELL_KNOWN_PORTS:
            return WELL_KNOWN_PORTS[dst_port]
        if src_port in WELL_KNOWN_PORTS:
            return WELL_KNOWN_PORTS[src_port]
        
        # 基于 payload 内容识别
        for pkt in self.packets[:5]:
            payload = pkt.payload
            if not payload:
                continue
            
            # HTTP 检测
            if payload.startswith(b'GET ') or payload.startswith(b'POST ') or \
               payload.startswith(b'HTTP/'):
                return "HTTP"
            
            # HTTPS/SSL 检测
            if payload[0:1] == b'\x16':
                return "TLS/SSL"
            
            # SSH 检测
            if b'SSH-' in payload[:10]:
                return "SSH"
            
            # DNS 检测
            if self.five_tuple.protocol == 17 and (dst_port == 53 or src_port == 53):
                return "DNS"
        
        return "Unknown"
    
    def get_payload_reassembly(self, direction: str = "both") -> List[dict]:
        """重组流 payload（类似 Wireshark 流追踪）"""
        result = []
        
        for pkt in sorted(self.packets, key=lambda p: p.timestamp):
            if pkt.src_ip == self.five_tuple.src_ip:
                pkt_direction = "->"
            else:
                pkt_direction = "<-"
            
            if direction == "forward" and pkt_direction != "->":
                continue
            if direction == "backward" and pkt_direction != "<-":
                continue
            
            if pkt.payload:
                result.append({
                    "timestamp": pkt.timestamp,
                    "datetime": datetime.fromtimestamp(pkt.timestamp).strftime("%H:%M:%S.%f")[:-3],
                    "direction": pkt_direction,
                    "src": f"{pkt.src_ip}:{pkt.src_port}",
                    "dst": f"{pkt.dst_ip}:{pkt.dst_port}",
                    "length": len(pkt.payload),
                    "flags": pkt.flags,
                    "payload_hex": pkt.payload[:200].hex(),
                    "payload_text": self._bytes_to_text(pkt.payload[:200]),
                })
        
        return result
    
    def _bytes_to_text(self, data: bytes) -> str:
        """将字节转换为可打印文本"""
        try:
            text = data.decode('utf-8', errors='ignore')
            return ''.join(c if 32 <= ord(c) < 127 or c in '\n\r\t' else '.' for c in text)
        except:
            return data.hex()
    
    def to_dict(self, include_packets: bool = False, include_payload: bool = False) -> dict:
        """转换为字典"""
        result = {
            "five_tuple": self.five_tuple.to_dict(),
            "statistics": {
                "packet_count": self.packet_count,
                "total_bytes": self.total_bytes,
                "start_time": datetime.fromtimestamp(self.start_time).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if self.start_time else None,
                "end_time": datetime.fromtimestamp(self.end_time).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if self.end_time else None,
                "duration_ms": round((self.end_time - self.start_time) * 1000, 3) if self.start_time and self.end_time else 0,
            },
            "application_protocol": self.app_protocol or self.detect_protocol(),
        }
        
        if include_packets:
            result["packets"] = [p.to_dict(include_payload) for p in self.packets]
        
        return result


class PcapParser:
    """PCAP 文件解析器（纯 Python）"""
    
    def __init__(self, filename: str):
        self.filename = filename
        self.little_endian = True
        self.timestamp_resolution = 1e-6  # 微秒
    
    def parse(self):
        """解析 PCAP 文件，生成报文迭代器"""
        with open(self.filename, 'rb') as f:
            # 读取全局头部
            global_header = f.read(24)
            if len(global_header) < 24:
                raise ValueError("Invalid PCAP file: too short")
            
            # 解析魔数以确定字节序
            magic = struct.unpack('I', global_header[0:4])[0]
            if magic == 0xa1b2c3d4:
                self.little_endian = True
                self.timestamp_resolution = 1e-6  # 微秒
            elif magic == 0xd4c3b2a1:
                self.little_endian = False
                self.timestamp_resolution = 1e-6
            elif magic == 0xa1b23c4d:
                self.little_endian = True
                self.timestamp_resolution = 1e-9  # 纳秒
            elif magic == 0x4d3cb2a1:
                self.little_endian = False
                self.timestamp_resolution = 1e-9
            else:
                raise ValueError(f"Unknown PCAP magic: {hex(magic)}")
            
            endian = '<' if self.little_endian else '>'
            
            # 跳过后续头部字段 (version, timezone, sigfigs, snaplen, network)
            # 读取报文记录
            while True:
                # 读取报文头部 (16 bytes)
                pkt_header = f.read(16)
                if len(pkt_header) < 16:
                    break
                
                ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
                    f'{endian}IIII', pkt_header
                )
                
                timestamp = ts_sec + ts_usec * self.timestamp_resolution
                
                # 读取报文数据
                pkt_data = f.read(incl_len)
                if len(pkt_data) < incl_len:
                    break
                
                yield timestamp, pkt_data
    
    def parse_ip_packet(self, data: bytes) -> Optional[dict]:
        """解析 IP 报文"""
        if len(data) < 14:
            return None
        
        # 解析以太网头部
        eth_type = struct.unpack('!H', data[12:14])[0]
        
        # 0x0800 = IPv4
        if eth_type != 0x0800:
            return None
        
        ip_data = data[14:]
        if len(ip_data) < 20:
            return None
        
        # 解析 IP 头部
        version_ihl = ip_data[0]
        ihl = (version_ihl & 0x0f) * 4
        
        protocol = ip_data[9]
        src_ip = '.'.join(str(b) for b in ip_data[12:16])
        dst_ip = '.'.join(str(b) for b in ip_data[16:20])
        
        transport_data = ip_data[ihl:]
        
        src_port = 0
        dst_port = 0
        payload = b""
        flags = None
        seq = None
        ack = None
        
        # TCP
        if protocol == 6 and len(transport_data) >= 20:
            src_port, dst_port = struct.unpack('!HH', transport_data[0:4])
            seq = struct.unpack('!I', transport_data[4:8])[0]
            ack = struct.unpack('!I', transport_data[8:12])[0]
            data_offset = (transport_data[12] >> 4) * 4
            tcp_flags = transport_data[13]
            
            # 解析 flags
            flag_chars = []
            if tcp_flags & 0x01: flag_chars.append('F')  # FIN
            if tcp_flags & 0x02: flag_chars.append('S')  # SYN
            if tcp_flags & 0x04: flag_chars.append('R')  # RST
            if tcp_flags & 0x08: flag_chars.append('P')  # PSH
            if tcp_flags & 0x10: flag_chars.append('A')  # ACK
            if tcp_flags & 0x20: flag_chars.append('U')  # URG
            flags = ''.join(flag_chars) if flag_chars else None
            
            if len(transport_data) > data_offset:
                payload = transport_data[data_offset:]
        
        # UDP
        elif protocol == 17 and len(transport_data) >= 8:
            src_port, dst_port = struct.unpack('!HH', transport_data[0:4])
            udp_len = struct.unpack('!H', transport_data[4:6])[0]
            if len(transport_data) > 8:
                payload = transport_data[8:]
        
        # ICMP
        elif protocol == 1:
            if len(transport_data) > 8:
                payload = transport_data[8:]
        
        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "src_port": src_port,
            "dst_port": dst_port,
            "payload": payload,
            "flags": flags,
            "seq": seq,
            "ack": ack,
        }


class PcapStreamAnalyzer:
    """PCAP 流分析器"""
    
    def __init__(self, pcap_file: str):
        self.pcap_file = pcap_file
        self.streams: Dict[FiveTuple, StreamInfo] = {}
        self.global_start_time: Optional[float] = None
        self.global_end_time: Optional[float] = None
        self.total_packets: int = 0
        self.total_bytes: int = 0
    
    def analyze(self) -> dict:
        """分析 PCAP 文件"""
        try:
            parser = PcapParser(self.pcap_file)
            
            for timestamp, pkt_data in parser.parse():
                self.total_packets += 1
                
                # 更新全局时间范围
                if self.global_start_time is None or timestamp < self.global_start_time:
                    self.global_start_time = timestamp
                if self.global_end_time is None or timestamp > self.global_end_time:
                    self.global_end_time = timestamp
                
                # 解析 IP 报文
                ip_info = parser.parse_ip_packet(pkt_data)
                if not ip_info:
                    continue
                
                # 创建五元组
                five_tuple = FiveTuple(
                    src_ip=ip_info["src_ip"],
                    dst_ip=ip_info["dst_ip"],
                    src_port=ip_info["src_port"],
                    dst_port=ip_info["dst_port"],
                    protocol=ip_info["protocol"]
                )
                
                # 创建报文信息
                packet_info = PacketInfo(
                    timestamp=timestamp,
                    src_ip=ip_info["src_ip"],
                    dst_ip=ip_info["dst_ip"],
                    src_port=ip_info["src_port"],
                    dst_port=ip_info["dst_port"],
                    protocol=ip_info["protocol"],
                    length=len(pkt_data),
                    payload=ip_info["payload"],
                    flags=ip_info["flags"],
                    seq=ip_info["seq"],
                    ack=ip_info["ack"]
                )
                
                # 添加到流（考虑双向流）
                reverse_tuple = five_tuple.reverse()
                
                if five_tuple in self.streams:
                    self.streams[five_tuple].add_packet(packet_info)
                elif reverse_tuple in self.streams:
                    self.streams[reverse_tuple].add_packet(packet_info)
                else:
                    stream = StreamInfo(five_tuple=five_tuple)
                    stream.add_packet(packet_info)
                    self.streams[five_tuple] = stream
                
                self.total_bytes += len(pkt_data)
            
            # 检测应用层协议
            for stream in self.streams.values():
                stream.app_protocol = stream.detect_protocol()
            
            return {
                "status": "success",
                "data": self._build_summary()
            }
            
        except Exception as e:
            return {
                "status": "error",
                "message": str(e)
            }
    
    def _build_summary(self) -> dict:
        """构建分析摘要"""
        return {
            "file": self.pcap_file,
            "global_statistics": {
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "total_streams": len(self.streams),
                "start_time": datetime.fromtimestamp(self.global_start_time).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if self.global_start_time else None,
                "end_time": datetime.fromtimestamp(self.global_end_time).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if self.global_end_time else None,
                "duration_seconds": round(self.global_end_time - self.global_start_time, 3) if self.global_start_time and self.global_end_time else 0,
            },
            "streams": [s.to_dict() for s in sorted(self.streams.values(), key=lambda x: x.start_time or 0)],
        }
    
    def get_stream_details(self, index: int, include_payload: bool = False) -> Optional[dict]:
        """获取指定流的详细信息"""
        streams = list(self.streams.values())
        if 0 <= index < len(streams):
            return streams[index].to_dict(include_packets=True, include_payload=include_payload)
        return None
    
    def get_stream_payload(self, index: int, direction: str = "both") -> List[dict]:
        """获取指定流的 payload 重组"""
        streams = list(self.streams.values())
        if 0 <= index < len(streams):
            return streams[index].get_payload_reassembly(direction)
        return []


def analyze_pcap_file(pcap_file: str, output_file: Optional[str] = None) -> dict:
    """分析 PCAP 文件的入口函数"""
    analyzer = PcapStreamAnalyzer(pcap_file)
    result = analyzer.analyze()
    
    if result["status"] == "success" and output_file:
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
    
    return result


def main():
    """CLI 入口"""
    import argparse
    
    parser = argparse.ArgumentParser(description="PCAP 流分析工具（纯 Python）")
    parser.add_argument("pcap_file", help="PCAP 文件路径")
    parser.add_argument("-o", "--output", help="输出 JSON 文件路径")
    parser.add_argument("-s", "--stream", type=int, help="查看指定流的详细信息")
    parser.add_argument("-p", "--payload", action="store_true", help="包含 payload 内容")
    parser.add_argument("-d", "--direction", choices=["forward", "backward", "both"], default="both",
                        help="payload 方向（仅与 --stream 一起使用）")
    
    args = parser.parse_args()
    
    analyzer = PcapStreamAnalyzer(args.pcap_file)
    result = analyzer.analyze()
    
    if result["status"] != "success":
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    
    # 如果指定了流索引，显示流详情
    if args.stream is not None:
        stream_detail = analyzer.get_stream_details(args.stream, include_payload=args.payload)
        if stream_detail:
            if args.payload:
                stream_detail["payload_reassembly"] = analyzer.get_stream_payload(args.stream, args.direction)
            print(json.dumps(stream_detail, indent=2, ensure_ascii=False))
        else:
            print(f"错误: 流索引 {args.stream} 不存在", file=sys.stderr)
        return
    
    # 否则显示摘要
    summary = result["data"]
    print(f"=== PCAP 文件分析结果 ===")
    print(f"文件: {summary['file']}")
    print(f"总报文数: {summary['global_statistics']['total_packets']}")
    print(f"总字节数: {summary['global_statistics']['total_bytes']}")
    print(f"总流数: {summary['global_statistics']['total_streams']}")
    print(f"时间范围: {summary['global_statistics']['start_time']} ~ {summary['global_statistics']['end_time']}")
    print(f"持续时间: {summary['global_statistics']['duration_seconds']} 秒")
    print()
    
    print("=== 流列表 ===")
    for i, stream in enumerate(summary['streams']):
        ft = stream['five_tuple']
        stats = stream['statistics']
        print(f"[{i}] {ft['src_ip']}:{ft['src_port']} -> {ft['dst_ip']}:{ft['dst_port']} "
              f"({ft['protocol']}) | "
              f"报文: {stats['packet_count']}, 字节: {stats['total_bytes']}, "
              f"应用: {stream['application_protocol']}")
    
    print()
    print("提示: 使用 -s <索引号> 查看流详情，-p 包含 payload")
    
    # 保存到文件
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"分析结果已保存到: {args.output}")


if __name__ == "__main__":
    main()
