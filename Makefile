CFLAGS=-std=c99 -Wall -Wextra -Werror -fPIC -pthread

libqipcrtr4msmipc.so: main.c
	gcc $(CFLAGS) -shared $< -o $@
