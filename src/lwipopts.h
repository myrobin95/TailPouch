#pragma once

/* Only the network worker may call lwIP or the WireGuard interface. */
#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define LWIP_IPV6 0
#define LWIP_ARP 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_NUM_NETIF_CLIENT_DATA 1
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_DNS 0
#define LWIP_RAW 0
#define LWIP_ICMP 0
#define IP_REASSEMBLY 0
#define IP_FRAG 0
#define LWIP_TIMERS 1
#define LWIP_TCP 1
#define LWIP_UDP 1
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#define MEM_ALIGNMENT 8
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 1
#define TCP_MSS 1240
#define TCP_WND (16 * TCP_MSS)
#define TCP_SND_BUF (16 * TCP_MSS)
#define LWIP_WND_SCALE 0
