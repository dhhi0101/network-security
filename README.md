# PCAP Packet Sniffer

libpcap 기반 네트워크 패킷 스니퍼 (WHS 과제) 

## 기능
- Ethernet / IP / TCP 헤더 파싱
- HTTP Message 출력


## 빌드 및 실행
``` gcc -o sniff sniff.c -lpcap ```   
``` sudo ./sniff ```
