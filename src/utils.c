# include "arp_spoof.h"

int isxdigit(int c)
{
	if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
		return (1);
	return (0);
}

void error_exit(t_data *data, char *msg, bool use_strerror)
{
	if (data->socket_fd > 0)
		close(data->socket_fd);
	if (data->target_iname)
		free(data->target_iname);
	if (data->gate_iname)
		free(data->gate_iname);
	if (use_strerror)
	{
		char buf[256];
		snprintf(buf, sizeof(buf), "arp-spoof: %s: %s", msg, strerror(errno));
		fprintf(stderr, "%s\n", buf);
	}
	else if (msg != NULL)
		fprintf(stderr, "arp-spoof: %s\n", msg);
	handle_forward(false);
	set_forward_policy(data, false);
	exit(EXIT_FAILURE);
}

void success_exit(t_data *data)
{
	if (data->socket_fd > 0)
		close(data->socket_fd);
	if (data->target_iname)
		free(data->target_iname);
	if (data->gate_iname)
		free(data->gate_iname);
	handle_forward(false);
	set_forward_policy(data, false);
	printf("Exiting program...\n");
	exit(EXIT_SUCCESS);
}

void print_mac(const uint8_t mac[6])
{
	printf("%02X:%02X:%02X:%02X:%02X:%02X\n",
			mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void print_ip(const uint8_t ip[4])
{
	printf("%u.%u.%u.%u\n", ip[0], ip[1], ip[2], ip[3]);
}

void print_arp_packet(const t_arp_ip4v *arp)
{
	if (!arp)
		return;
	
	printf("\n[ ARP Packet ]\n");
	printf("------------------------\n");
	printf("Hardware type : 0x%04X\n", ntohs(arp->arphdr.ar_hrd));
	printf("Protocol type : 0x%04X\n", ntohs(arp->arphdr.ar_pro));
	printf("Hardware size : %u\n", arp->arphdr.ar_hln);
	printf("Protocol size : %u\n", arp->arphdr.ar_pln);
	unsigned short op = ntohs(arp->arphdr.ar_op);
	char *msg;
	if (op == 1)
		msg = "Request";
	else if (op == 2)
		msg = "Reply";
	else
		msg = "Unknown";
	printf("Opcode        : %u (%s)\n", ntohs(arp->arphdr.ar_op), msg);
	printf("\nSender\n");
	printf("  MAC         : ");
	print_mac(arp->sender_mac);
	printf("  IP          : ");
	print_ip(arp->sender_ip);
	printf("\nTarget\n");
	printf("  MAC         : ");
	print_mac(arp->target_mac);
	printf("  IP          : ");
	print_ip(arp->target_ip);
	printf("------------------------\n");
}


void	print_setup(t_data *data)
{
	printf("========== PROGRAM SETUP ==========\n");
	printf("Poison  : %s\n", data->p ? "ON" : "OFF");
	printf("Wait    : %s\n", data->w ? "ON" : "OFF");
	printf("Verbose : %s\n", data->v ? "ON" : "OFF");
	printf("Sleep time : %d\n", data->sleep_time);
	printf("===================================\n");
}

void set_forward_policy(t_data *data, int enable)
{
    pid_t pid = fork();

    if (pid == -1)
        error_exit(data, "fork failed", false);

    if (pid == 0)
    {
        if (enable)
        {
            execlp("nft", "nft", "chain", "ip", "filter",
                   "FORWARD", "{", "policy", "accept;", "}", NULL);
        }
        else if (!enable)
        {
            execlp("nft", "nft", "chain", "ip", "filter",
                   "FORWARD", "{", "policy", "drop;", "}", NULL);
        }

        perror("execlp");
        _exit(EXIT_FAILURE);
    }

    int status;
    waitpid(pid, &status, 0);

    if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		printf("IPv4 forwarding firewall policy -> %s\n", enable ? "ACCEPT" : "DROP");
    else
		printf("Warning: Failed to change FORWARD policy, continuing anyway...\n");
}

void handle_forward(bool enable)
{
	int fd = open("/proc/sys/net/ipv4/ip_forward", O_WRONLY);
	if (fd == -1)
	{
		printf("Warning: Failed to change ip_forward sysctl, continuing anyway...\n");
		return;
	}
	if (enable)
	{
		printf("Enabling IPv4 forwarding -> 1\n");
		write(fd, "1\n", 2);
	}
	else if (!enable)
	{
		printf("Disabling IPv4 forwarding -> 0\n");
		write(fd, "0\n", 2);
	}
	close(fd);
}
