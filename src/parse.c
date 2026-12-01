#include "arp_spoof.h"

static bool is_valid_ipv4_dec(const char *str_ip, uint8_t *ip)
{
	struct in_addr	addr;

	if (!str_ip)
		return false;

	if (inet_pton(AF_INET, str_ip, &addr) != 1)
		return false;
	
    memcpy(ip, &addr.s_addr, 4);
	return true;
}

static bool is_valid_ipv4_hex(const char *str_ip, uint8_t *ip)
{
	unsigned long	val;
	char			*endptr;
	uint32_t		nbyte_ip;

	if (!str_ip || strlen(str_ip) < 3 || str_ip[0] != '0' || str_ip[1] != 'x')
		return false;

	val = strtoul(str_ip, &endptr, 16);
	if (*endptr != '\0' || val > UINT32_MAX)
		return false;

	nbyte_ip = htonl((uint32_t)val);
	memcpy(ip, &nbyte_ip, 4);
	return true;
}

static bool is_valid_ipv4_int(const char *str_ip, uint8_t *ip)
{
	unsigned long	val;
	char			*endptr;
	uint32_t		nbyte_ip;

	if (!str_ip || str_ip[0] == '-')
		return false;
	
	val = strtoul(str_ip, &endptr, 10);
	if (*endptr != '\0' || val > UINT32_MAX)
		return false;
	
	nbyte_ip = htonl((uint32_t)val);
	memcpy(ip, &nbyte_ip, 4);
	return true;
}

bool is_valid_hostname(char *hostname, uint8_t *ip)
{
	struct addrinfo		hints;
	struct addrinfo		*res;
	struct sockaddr_in	*addr;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	int err = getaddrinfo(hostname, NULL, &hints, &res);
	if (err != 0)
		return false;
	
	addr = (struct sockaddr_in *)res->ai_addr;
	memcpy(ip, &addr->sin_addr.s_addr, 4);
	freeaddrinfo(res);
	return (true);
}

static int hex_char_to_int(char c)
{
	if (c >= '0' && c <= '9')
		return (c - '0');
	if (c >= 'a' && c <= 'f')
		return (c - 'a' + 10);
	if (c >= 'A' && c <= 'F')
		return (c - 'A' + 10);
	return (-1);
}

static void str_to_mac(char *str, uint8_t *mac)
{
	for (int i = 0; i < 6; i++)
	{
		int hi = hex_char_to_int(*str++);
		int lo = hex_char_to_int(*str++);
		mac[i] = (hi << 4) | lo;
		str++;
	}
}

static bool is_valid_mac(char *mac)
{
	int	i, count_sep;

	i = -1;
	count_sep = 0;

	if (!mac)
		return (false);
	if (strlen(mac) != 17)
		return (false);
	while (mac[++i])
	{
		if ((i + 1) % 3 == 0)
		{
			if (mac[i] != ':')
				return (false);
			count_sep++;
		}
		else
		{
			if (!isxdigit(mac[i]))
				return (false);
		}
	}
	if (count_sep != 5)
		return (false);
	return true;
}

static void check_ip_store(t_data *data, char *str_ip, uint8_t *ip)
{
	if (!is_valid_ipv4_dec(str_ip, ip) && !is_valid_ipv4_hex(str_ip, ip)
		&& !is_valid_ipv4_int(str_ip, ip) && !is_valid_hostname(str_ip, ip))
	{
		char buf[256];
		snprintf(buf, sizeof(buf), "unknown host or invalid IP address: (%s).", str_ip);
		error_exit(data, buf, false);
	}
}

static void check_mac_store(t_data *data, char *str_mac, uint8_t *mac)
{
	if (!is_valid_mac(str_mac))
	{
		char buf[256];
		snprintf(buf, sizeof(buf), "invalid mac address: (%s).", str_mac);
		error_exit(data, buf, false);
	}
	str_to_mac(str_mac, mac);
}

static void check_sleep_store(t_data *data, char *sleep_time)
{
	char			*endptr;
	unsigned long	value;

	if (!sleep_time || !*sleep_time || *sleep_time == '-')
		error_exit(data, "invalid sleep time.", false);

	value = strtoul(sleep_time, &endptr, 10);
	if (*endptr != '\0' || value > 1000000)
		error_exit(data, "invalid sleep time.", false);
	data->sleep_time = (int)value;
}

void parse_args(t_data *data, int argc, char **argv)
{
	int i = 1;

	data->sleep_time = -1;
	while (i < argc)
	{
		if (!strcmp(argv[i], "--verbose") || !strcmp(argv[i], "-v"))
			data->v = true;
		else if (!strcmp(argv[i], "--poison") || !strcmp(argv[i], "-p"))
			data->p = true;
		else if (!strcmp(argv[i], "--wait") || !strcmp(argv[i], "-w"))
			data->w = true;
		else if (!strcmp(argv[i], "--gatemac"))
			check_mac_store(data, argv[++i], data->gate_mac);
		else if (!strcmp(argv[i], "--gateip"))
			check_ip_store(data, argv[++i], data->gate_ip);
		else if (!strcmp(argv[i], "--targetmac"))
			check_mac_store(data, argv[++i], data->target_mac);
		else if (!strcmp(argv[i], "--targetip"))
			check_ip_store(data, argv[++i], data->target_ip);
		else if (!strcmp(argv[i], "--attackermac"))
			check_mac_store(data, argv[++i], data->attacker_mac);
		else if (!strcmp(argv[i], "-s") || !strcmp(argv[i], "--sleep"))
			check_sleep_store(data, argv[++i]);
		else
			error_exit(data, "unknown flag", false);
		i++;
	}
	str_to_mac("FF:FF:FF:FF:FF:FF", data->broadcast_ref);
	if (data->sleep_time == -1)
		data->sleep_time = DEFAULT_SLEEP_TIME;
}
