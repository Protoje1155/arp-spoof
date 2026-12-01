# pragma once

#include <stdbool.h>
#include <stdio.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <dirent.h>

#include <sys/socket.h>
#include <arpa/inet.h>				// ntohs() | htons() -> Host To Network Short
#include <net/if_arp.h>				// struct arphdr | ARPOP_REQUEST | ARPOP_REPLY | ARPHRD_ETHER
#include <net/ethernet.h>			// ETH_P_ARP | ETH_ALEN | ETH_P_IP | struct ethhdr
#include <net/if.h>					// IFF_UP | IFF_LOOPBACK | if_nametoindex(char *)
#include <string.h>					// strerror(errno)
#include <ifaddrs.h>				// getifaddrs(struct ifaddrs *) | freeifaddrs(struct ifaddrs *) | struct ifaddrs
#include <linux/if_packet.h>		// struct sockaddr_ll
#include <netdb.h>					// getaddrinfo() | freeaddrinfo()

#define DEFAULT_SLEEP_TIME 500000

typedef struct	s_data
{
	int			socket_fd;
	char		*target_iname;
	char		*gate_iname;

	struct sockaddr_ll target_addr;
	struct sockaddr_ll gate_addr;

	uint8_t		target_payload[42];
	uint8_t		target_restore_payload[42];
	uint8_t		gateway_payload[42];
	uint8_t		gateway_restore_payload[42];

	uint8_t		gate_mac[6];
	uint8_t		gate_ip[4];

	uint8_t		target_ip[4];
	uint8_t		target_mac[6];

	uint8_t		attacker_mac[6];

	bool v;	//verbose
	bool p;	//poison
	bool w;	//wait
	int sleep_time;

	uint8_t		broadcast_ref[6];
} t_data;

/*
Both sendto and recvfrom use a 42 bytes buffer [eth_hdr + (arp_hdr + arp_body) = 42]


--14 bytes--

struct ethhdr
{
	unsigned char	h_dest[ETH_ALEN];	    destination eth addr (specific target: mac or broadcast: FF:FF:FF:FF:FF:FF)
	unsigned char	h_source[ETH_ALEN];	    source ether addr (sender mac)
	__be16		h_proto;		            Specifies the payload protocol in the Ethernet frame, e.g., 0x0800 IPv4, 0x0806 ARP, 0x86DD IPv6, 0x8100 VLAN.
} __attribute__((packed));                  prevents the compiler from adding padding between struct members..


--8 bytes--

struct arphdr
{
	unsigned short int ar_hrd;              Hardware type (Ethernet = 1)
	unsigned short int ar_pro;              Protocol type (IPv4 = 0x0800)
	unsigned char ar_hln;	                Hardware address length (6 for MAC)
	unsigned char ar_pln;	                Protocol address length (4 for IPv4)
	unsigned short int ar_op;               ARP operation (request = 1, reply = 2)
};

== Since no arp_body structure exists, i declared it manually ==

*/

// --28 bytes--

typedef struct	s_arp_ip4v
{
	struct arphdr arphdr;		
	uint8_t		sender_mac[6];		// Source MAC 
	uint8_t		sender_ip[4];		// Source IP
	uint8_t		target_mac[6];		// Destination MAC
	uint8_t		target_ip[4];		// Destination IP
} t_arp_ip4v;

// utils
int		isxdigit(int c);
void	error_exit(t_data *data, char *msg, bool use_strerror);
void	success_exit(t_data *data);
void	print_arp_packet(const t_arp_ip4v *arp);
void	print_ip(const uint8_t ip[4]);
void	print_mac(const uint8_t mac[6]);
void	print_setup(t_data *data);
void	set_forward_policy(t_data *data, int enable);
void	handle_forward(bool enable);

// args
void	parse_args(t_data *data, int argc, char **argv);

// init
void	init_spoof(t_data *data);