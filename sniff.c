#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pcap.h>
#include <arpa/inet.h>

#define SNAP_LEN 1518

/* Ethernet Header */
struct ethheader {
    u_char ether_dhost[6];
    u_char ether_shost[6];
    u_short ether_type;
};

/* IP Header */
struct ipheader {
    unsigned char iph_ihl:4,
                  iph_ver:4;

    unsigned char iph_tos;
    unsigned short int iph_len;
    unsigned short int iph_ident;

    unsigned short int iph_offset:13,
                       iph_flag:3;

    unsigned char iph_ttl;
    unsigned char iph_protocol;
    unsigned short int iph_chksum;

    struct in_addr iph_sourceip;
    struct in_addr iph_destip;
};

/* TCP Header */
typedef u_int tcp_seq;

struct tcpheader {
    u_short th_sport;
    u_short th_dport;

    tcp_seq th_seq;
    tcp_seq th_ack;

    u_char th_x2:4,
           th_off:4;

    u_char th_flags;

    u_short th_win;
    u_short th_sum;
    u_short th_urp;
};

/* MAC 주소 출력 함수 */
void print_mac(const u_char *mac)
{
    printf("%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2],
           mac[3], mac[4], mac[5]);
}

/* 패킷 캡처 콜백 함수 */
void got_packet(u_char *args,
                const struct pcap_pkthdr *header,
                const u_char *packet)
{  
    printf("\n----------------------------------\n");

    /* 1. Ethernet Header 파싱 */
    struct ethheader *eth = (struct ethheader *)packet;

    // IPv4(0x0800) 패킷이 아닌 경우 제외
    if (ntohs(eth->ether_type) != 0x0800)
        return;

    printf("[Ethernet Header]\n");
    printf("Src MAC : ");
    print_mac(eth->ether_shost);
    printf("\n");

    printf("Dst MAC : ");
    print_mac(eth->ether_dhost);
    printf("\n");

    /* 2. IP Header 파싱 */
    struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));
    int ip_header_len = ip->iph_ihl * 4;

    printf("\n[IP Header]\n");
    printf("Src IP : %s\n", inet_ntoa(ip->iph_sourceip));
    printf("Dst IP : %s\n", inet_ntoa(ip->iph_destip));

    // TCP 프로토콜이 아닌 경우 제외
    if (ip->iph_protocol != IPPROTO_TCP)
        return;

    /* 3. TCP Header 파싱 */
    struct tcpheader *tcp = (struct tcpheader *)(packet + sizeof(struct ethheader) + ip_header_len);
    int tcp_header_len = tcp->th_off * 4;

    printf("\n[TCP Header]\n");
    printf("Src Port : %d\n", ntohs(tcp->th_sport));
    printf("Dst Port : %d\n", ntohs(tcp->th_dport));

    /* 4. HTTP Payload 계산 (과제 핵심 요구사항 반영) */
    const u_char *payload = packet + sizeof(struct ethheader) + ip_header_len + tcp_header_len;

    // 패딩(Padding) 오류 방지를 위해 caplen 대신 IP 헤더의 실제 전체 길이(iph_len) 정보 활용
    int ip_total_len = ntohs(ip->iph_len);
    int payload_len = ip_total_len - ip_header_len - tcp_header_len;

    // 페이로드가 없는 패킷(SYN, ACK 등)은 출력하지 않고 종료
    if (payload_len <= 0)
        return;

    /* 5. Application Layer Data (HTTP Message) 출력 */
    printf("\n[HTTP Message]\n");

    // 최대 512바이트까지만 출력하도록 제한
    int print_len = payload_len > 512 ? 512 : payload_len;

    for (int i = 0; i < print_len; i++)
    {
        char c = payload[i];

        if (c >= 32 && c <= 126)
            putchar(c);
        else if (c == '\r' || c == '\n')
            putchar('\n');
        else
            putchar('.'); // 출력 불가능한 제어 문자는 마침표로 대체
    }

    printf("\n");
} 

int main()
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "tcp";
    bpf_u_int32 net = 0;

    // 네트워크 인터페이스 환경에 맞게 "ens33" 또는 실제 이름 확인 필요
    handle = pcap_open_live("ens33", SNAP_LEN, 1, 1000, errbuf);

    if (handle == NULL) {
        printf("pcap_open_live error : %s\n", errbuf);
        return -1;
    }

    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1)
    {
        printf("pcap_compile error\n");
        return -1;
    }

    if (pcap_setfilter(handle, &fp) == -1)
    {
        printf("pcap_setfilter error\n");
        return -1;
    }

    printf("Start sniffing...\n");

    // 무한 루프 돌며 패킷 수집
    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);
    return 0;
}