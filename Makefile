CC = cc
CFLAGS = -Wall -Wextra -Werror
SRCS = src/arp_spoof.c src/utils.c src/parse.c src/init.c
OBJS = $(SRCS:.c=.o)
TARGET = arp-spoof

all: $(TARGET)

$(TARGET): $(OBJS) $(LIBFT)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS)

fclean: clean
	rm -f $(TARGET)

re: fclean all

.PHONY: all clean fclean re