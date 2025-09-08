import socket
import struct
import binascii

def main():
    sock = socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_IP)
    host = socket.gethostbyname(socket.gethostname())
    print("This is the Host addresse : ",host)
    sock.bind((host,0))
    sock.setsockopt(socket.IPPROTO_IP,socket.IP_HDRINCL,True)
    sock.ioctl(socket.SIO_RCVALL,socket.RCVALL_ON)
    print("Packet sniffer is running (In Windows for Linux Check my Github repo)... Press Ctrl+C to stop.")
    try:
        while True:
            packet = sock.recvfrom(65775)
            packet = packet[0]
            # This is for etherenet packet (socket.AF_PACKET) but unfortunatley i'm using windows The packet I receive begins with the IP header at byte 0
            #14 bytes for ethernet layer
            # ethernet_header = packet[0:14]
            # #extract data to be in a humain readable format
            # ethernet_data = struct.unpack("!6s6sH",ethernet_header)
            # #print("ethernet data header : ",ethernet_data)
            # print("\n*******************Ethernet Header Info*********************\n")
            # dest_mac = binascii.hexlify(ethernet_data[0]).decode("utf-8")
            # send_mac = binascii.hexlify(ethernet_data[1]).decode("utf-8")
            # protocole = socket.ntohs(ethernet_data[2])
            # print("Destination MAC ADDR : ",dest_mac)
            # print("\n Sender MAC ADDR : ",send_mac)
            # print("\n PROTOCOLE : ",protocole)
            ip_header = packet[0:20]
            ip_data = struct.unpack("!BBHHHBBH4s4s",ip_header)
            version_ihl = ip_data[0]
            #To isolate the version numbe(4 bits) 
            version = version_ihl >> 4 
            ihl = (version_ihl & 0xf) * 4 # To return it in bytes
            totallength = ip_data[2]
            src_ip = socket.inet_ntoa(ip_data[8])
            dest_ip = socket.inet_ntoa(ip_data[9])
            ttl = ip_data[5]
            protocole = ip_data[6]
            print("\n*******************Internet Header Info*********************\n")
            print("Version : ",version)
            print("\nIHL : ",ihl)
            print("\nsource : ",src_ip)
            print("\nDestination : ",dest_ip)
            print("\nTotal length : ",totallength," bytes")
            print("\nttl : ",ttl)
            print("\nProtocole : ",protocole)
            next_header_start = ihl
            if(protocole == 6):
                tcp_header = packet[next_header_start:next_header_start+20]
                tcp_data = struct.unpack("!HHLLBBHHH",tcp_header)
                src_port = tcp_data[0]
                dest_port = tcp_data[1]
                windowsize = tcp_data[6]
                print("\n*******************TCP Header Info*********************\n")
                print("source Port : ",src_port)
                print("\nDestination Port : ",dest_port)
                print("\n window Size : ",windowsize)
            elif(protocole == 17):
                udp_header = packet[next_header_start:next_header_start+8]
                udp_data = struct.unpack("!HHHH",udp_header)
                src_port = udp_data[0]
                dest_port = udp_data[1]
                length = udp_data[2]
                print("\n*******************UDP Header Info*********************\n")
                print("source Port : ",src_port)
                print("\nDestination Port : ",dest_port)
                print("\nlength : ",length)

    except KeyboardInterrupt:
        print("\n Stopping packet Sniffer se you soon...")
    finally :
        sock.ioctl(socket.SIO_RCVALL,socket.RCVALL_OFF)
        sock.close()

if __name__ == "__main__":
    main()