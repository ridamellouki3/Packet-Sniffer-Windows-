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
            print("\n",packet[0])
            packet = packet[0]
            #14 bytes for ethernet layer
            ethernet_header = packet[0:14]
            #extract data to be in a humain readable format
            ethernet_data = struct.unpack("!6s6sH",ethernet_header)
            #print("ethernet data header : ",ethernet_data)
            
            print("\n*******************Ethernet Header Info*********************\n")
            dest_mac = binascii.hexlify(ethernet_data[0]).decode("utf-8")
            send_mac = binascii.hexlify(ethernet_data[1]).decode("utf-8")
            protocole = socket.ntohs(ethernet_data[2])
            print("Destination MAC ADDR : ",dest_mac)
            print("\n Sender MAC ADDR : ",send_mac)
            print("\n PROTOCOLE : ",protocole)

            #20 bytes for IP Header 20+14 = 32
            ip_header = packet[14:32]

    except KeyboardInterrupt:
        print("\n Stopping packet Sniffer se you soon...")
    finally :
        sock.close()



if __name__ == "__main__":
    main()


