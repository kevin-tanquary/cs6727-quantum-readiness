/* CS6727 - environment setup step 3 smoke test target.
 *
 * A djb2-style hash loop plus a printf. The loop multiplies by 33 (0x21),
 * which survives optimization in a recognizable form: the decompiled main
 * should show either `h * 0x21` or equivalent `(h << 5) + h`.
 *
 * Build: gcc -O2 -o hello hello.c
 */

#include <stdio.h>

static unsigned long djb2(const char *s)
{
	unsigned long h = 5381;
	int c;
	while ((c = (unsigned char)*s++) != 0)
		h = h * 33 + (unsigned long)c;
	return h;
}

int main(void)
{
	const char *msg = "cs6727 step 3 smoke test";
	printf("%s -> %lu\n", msg, djb2(msg));
	return 0;
}
