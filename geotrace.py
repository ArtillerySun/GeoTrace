"""
CS3103 Assignment 3 - Part B: Real-Time GeoTracer
Usage: sudo python3 geotrace.py <hostname>
Requires: GeoLite2-City.mmdb and GeoLite2-ASN.mmdb in current directory
"""

import socket
import select
import struct
import sys
import time

import geoip2.database
import geoip2.errors

import ipaddress

def is_private_ip(ip_address):
    try:
        ip_obj = ipaddress.ip_address(ip_address)
        return ip_obj.is_private
    except ValueError:
        return False

GEOLITE2_CITY_DB_PATH = "./GeoLite2-City.mmdb"
GEOLITE2_ASN_DB_PATH = "./GeoLite2-ASN.mmdb"

GEO_CITY_READER = None  # for city and country
GEO_ASN_READER = None   # for ASN and ISP

def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80)) 
        ip_address = s.getsockname()[0]
    except:
        ip_address = '127.0.0.1'
    finally:
        s.close()
    return ip_address

# checksum functions needed for calculation checksum
def checksum(msg):
    s = 0
    
    if len(msg) % 2 != 0:
        msg += b'\x00'

    for i in range(0, len(msg), 2):
        w = struct.unpack('!H', msg[i:i+2])[0]
        s = s + w
    
    # Handle overflow and carry
    s = (s>>16) + (s & 0xffff)
    s = ~s & 0xffff
     
    return s

# function to create a TCP SYN packet
def create_tcp_syn_packet(source_ip, dest_ip, source_port, dest_port, ttl):
    # IP Header fields
    ip_ihl = 5
    ip_ver = 4
    ip_tos = 0
    ip_tot_len = 20 + 20
    ip_id = 54321
    ip_frag_off = 0
    ip_ttl = ttl
    ip_proto = socket.IPPROTO_TCP
    ip_check = 0
    ip_saddr = socket.inet_aton(source_ip)
    ip_daddr = socket.inet_aton(dest_ip)

    ip_ihl_ver = (ip_ver << 4) + ip_ihl

    ip_header_no_check = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, ip_tos, ip_tot_len, ip_id, 
                                     ip_frag_off, ip_ttl,ip_proto, ip_check, ip_saddr, ip_daddr)
    
    ip_check = checksum(ip_header_no_check)
    
    # Pack the IP header
    ip_header = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, ip_tos, ip_tot_len, ip_id, ip_frag_off, ip_ttl,
    ip_proto, ip_check, ip_saddr, ip_daddr)
    
    # TCP Header fields
    tcp_seq = 0
    tcp_ack_seq = 0
    tcp_doff = 5
    
    # Set SYN flag (0b000010)
    tcp_flags = 0b000010
    tcp_window = socket.htons(5840)
    tcp_check = 0
    tcp_urg_ptr = 0
    
    offset_res = (tcp_doff << 4) + 0
    
    tcp_header = struct.pack('!HHLLBBHHH' , source_port, dest_port, tcp_seq, tcp_ack_seq, offset_res,
    tcp_flags, tcp_window, tcp_check, tcp_urg_ptr)

    pseudo_header = struct.pack('!4s4sBBH', ip_saddr, ip_daddr, 0, socket.IPPROTO_TCP,
    len(tcp_header))
    psh = pseudo_header + tcp_header
    
    tcp_check = checksum(psh)
    
    # Final TCP Header packing with the calculated checksum
    tcp_header = struct.pack('!HHLLBBHHH', source_port, dest_port, tcp_seq, tcp_ack_seq, tcp_doff << 4,
    tcp_flags, tcp_window, tcp_check, tcp_urg_ptr)
    return ip_header + tcp_header

def geo_lookup(ip_address):

    global GEO_CITY_READER, GEO_ASN_READER

    if is_private_ip(ip_address):
        if ip_address.startswith('192.168.'):
            return "(Local Router)"
        elif ip_address.startswith('10.'):
             return "(Private Enterprise Network)"
        elif ip_address == '127.0.0.1':
            return "(Localhost)"
        else:
            return "(Private Network)"
    
    location_parts = []
    asn_info = ""

    # look up city and country
    try:
        if GEO_CITY_READER:
            city_response = GEO_CITY_READER.city(ip_address)

            if city_response.city.name:
                location_parts.append(city_response.city.name)
            if city_response.country.name:
                location_parts.append(city_response.country.name)
                
    except geoip2.errors.AddressNotFoundError:
        pass 
    except Exception:
        pass

    # look up ASN and ISP
    try:
        if GEO_ASN_READER:
            asn_response = GEO_ASN_READER.asn(ip_address)

            asn_info = f"AS{asn_response.autonomous_system_number} {asn_response.autonomous_system_organization}"
            location_parts.append(asn_info)

    except geoip2.errors.AddressNotFoundError:
        pass
    except Exception:
        pass

    if not location_parts and not asn_info:
        return "(Unknown Location)"
    
    return "(" + ", ".join(location_parts) + ")"

def parse_icmp_response(raw_data, sent_source_port):
    
    # ICMP message structure: External IP Header (20) + ICMP Header (8) + ICMP Body
    
    # resolve IP header
    ip_header = raw_data[0:20]

    icmp_source_ip = socket.inet_ntoa(ip_header[12:16])
    
    # resolve ICMP header
    icmp_header = raw_data[20:28]

    icmp_type, icmp_code = struct.unpack('!BB', icmp_header[:2])

    if icmp_type == 11 and icmp_code == 0: # Time Exceeded (TTL in transit)
        
        # ICMP Body starts at offset 28 (contains original IP header + first 8 bytes of TCP header)
        icmp_body = raw_data[28:]
  
        # Verification Step: Get Source Port from the embedded TCP header
        original_tcp_partial_header = icmp_body[20:28]
        original_source_port = struct.unpack('!H', original_tcp_partial_header[0:2])[0]
        
        # Validate: Check if the ICMP error corresponds to our sent probe
        if original_source_port == sent_source_port:
            return "TTL_EXCEEDED", icmp_source_ip
            
    elif icmp_type == 3:
        # Port Unreachable
        return "DEST_UNREACHABLE", icmp_source_ip
    
    return "OTHER", None

def parse_tcp_response(raw_data, sent_dest_ip):

    # check IP source address
    ip_header = raw_data[0:20]
    source_ip = socket.inet_ntoa(ip_header[12:16])
    
    if source_ip != sent_dest_ip:
        return "UNRELATED", None

    # resolve TCP
    # get TCP flags (on 14th bit)
    tcp_flags = raw_data[20 + 13]

    RST_FLAG = 0b000100 # RST: 4
    ACK_FLAG = 0b010000 # ACK: 16
    SYN_FLAG = 0b000010 # SYN: 2

    if (tcp_flags & RST_FLAG) or ((tcp_flags & ACK_FLAG) and (tcp_flags & SYN_FLAG)):
        # destination is reached
        return "DESTINATION_REACHED", source_ip
        
    return "OTHER_TCP", None

MAX_HOPS = 30
DEST_PORT = 80
TIMEOUT_SEC = 1.0

def main(host):

    global GEO_CITY_READER, GEO_ASN_READER

    try:
        GEO_CITY_READER = geoip2.database.Reader(GEOLITE2_CITY_DB_PATH)
        GEO_ASN_READER = geoip2.database.Reader(GEOLITE2_ASN_DB_PATH)
    except FileNotFoundError:
        print("Error: One or both GeoLite2 databases not found.")
        print("Need GeoLite2-City.mmdb and GeoLite2-ASN.mmdb.")
        return
    except Exception as e:
        print(f"Error loading GeoLite2 database: {e}")
        return

    try:
        destination_ip = socket.gethostbyname(host)
        source_ip = get_local_ip()
    except socket.gaierror:
        print(f"Error: Could not resolve hostname {host}")
        return
    
    try:
        send_tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        send_tcp_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        
        # receive ICMP info
        recv_icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        # receive TCP info
        recv_tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except socket.error as e:
        print(f"Socket Error: {e}. You likely need root privileges (sudo).")
        return

    print(f"[Destination - {destination_ip}]")

    total_hops_counted = 0
    is_reached = False

    for ttl in range(1, MAX_HOPS + 1):
        rtts = []
        responding_ip = "*"

        for probe in range(3):
            source_port = 10000 + ttl * 3 + probe
            packet = create_tcp_syn_packet(source_ip, destination_ip, source_port, DEST_PORT, ttl)
            
            start_time = time.time()
            send_tcp_sock.sendto(packet, (destination_ip, 0))

            readable_sockets = [recv_icmp_sock, recv_tcp_sock]

            # select.select() handles waiting for responses from multiple sockets up to TIMEOUT_SEC
            rlist, _, _ = select.select(readable_sockets, [], [], TIMEOUT_SEC)
            end_time = time.time()

            if rlist:
                rtt_ms = (end_time - start_time) * 1000

                for sock in rlist:
                    raw_data, _ = sock.recvfrom(65535)

                    # Check for TCP (Destination Reached: RST or SYN/ACK)
                    if sock is recv_tcp_sock:
                        response_type, r_ip = parse_tcp_response(raw_data, destination_ip)

                        if response_type == 'DESTINATION_REACHED':
                            responding_ip = r_ip
                            rtts.append(rtt_ms)
                            total_hops_counted = ttl
                            is_reached = True
                            break
                        
                    # Check for ICMP (Router/Path Info: TTL Exceeded or Path Terminated)
                    elif sock is recv_icmp_sock:
                        response_type, r_ip = parse_icmp_response(raw_data, source_port)

                        if response_type == "TTL_EXCEEDED":
                            responding_ip = r_ip
                            rtts.append(rtt_ms)
                            total_hops_counted = ttl
                        elif response_type == "DEST_UNREACHABLE":
                            responding_ip = r_ip
                            rtts.append(rtt_ms)
                            total_hops_counted = ttl
                            is_reached = True
                            break
                    
                
                if is_reached:
                    break
            else:
                rtts.append(None)
        
        if responding_ip != '*':
            valid_rtts = [r for r in rtts if r is not None]

            if valid_rtts:
                min_rtt = min(valid_rtts)
                max_rtt = max(valid_rtts)
                avg_rtt = sum(valid_rtts) / len(valid_rtts)

                geo_location = geo_lookup(responding_ip)

                print(f"Hop {ttl}: {responding_ip} {geo_location} - min/avg/max RTT = {min_rtt:.1f} / {avg_rtt:.1f} / {max_rtt:.1f} ms")

            if is_reached:
                print(f"Destination {destination_ip} reached.")
                break
            
        else:
            print(f"Hop {ttl}: *")

    print(f"\nTotal hops: {total_hops_counted}")

    if GEO_CITY_READER: 
        GEO_CITY_READER.close()
    if GEO_ASN_READER: 
        GEO_ASN_READER.close() 
            
if __name__ == "__main__":
    if len(sys.argv) > 1:
        main(sys.argv[1])
    else:
        print('Usage: sudo python3 geotrace.py [hostname]')