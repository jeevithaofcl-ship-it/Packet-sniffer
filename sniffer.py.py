import socket
import struct

# Ethernet Frame
def ethernet_frame(data):
    dest_mac, src_mac, proto = struct.unpack('!6s6sH', data[:14])
    return get_mac(dest_mac), get_mac(src_mac), socket.htons(proto), data[14:]

def get_mac(bytes_addr):
    return ':'.join(map('{:02x}'.format, bytes_addr)).upper()

# IPv4 Packet
def ipv4_packet(data):
    version_header_length = data[0]
    header_length = (version_header_length & 15) * 4

    ttl, proto, src, target = struct.unpack('!8xBB2x4s4s', data[:20])

    return ttl, proto, ipv4(src), ipv4(target), data[header_length:]

def ipv4(addr):
    return '.'.join(map(str, addr))

def main():
    print("Packet Sniffer Started...")

    # Create raw socket
    conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))

    while True:
        raw_data, addr = conn.recvfrom(65535)

        dest_mac, src_mac, eth_proto, data = ethernet_frame(raw_data)

        # Only IPv4
        if eth_proto == 8:
            ttl, proto, src, target, data = ipv4_packet(data)

            print("\n📦 Packet Captured")
            print(f"Source: {src}")
            print(f"Destination: {target}")
            print(f"Protocol: {proto}")
            print(f"Length: {len(raw_data)}")

            # Filter
            if proto == 6:
                print("→ TCP Packet")
            elif proto == 17:
                print("→ UDP Packet")

if __name__ == "__main__":
    main()