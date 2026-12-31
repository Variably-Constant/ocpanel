/*
 * Connects to a TLS server with libopenconnect in a program that has loaded
 * the release's GnuTLS first, as NetworkManager's sign-in window has, and
 * prints what libopenconnect reports. build.sh deb-smoke compiles it and
 * reads the output.
 *
 *   beside-gnutls https://<address>:<port>/
 */
#include <gnutls/gnutls.h>
#include <openconnect.h>
#include <stdarg.h>
#include <stdio.h>

static int accept_certificate(void *data, const char *reason)
{
	(void)data;
	(void)reason;
	return 0;
}

static void report(void *data, int level, const char *format, ...)
{
	va_list values;

	(void)data;
	(void)level;
	va_start(values, format);
	vprintf(format, values);
	va_end(values);
}

int main(int count, char **given)
{
	struct openconnect_info *vpn;

	if (count != 2) {
		fprintf(stderr, "usage: beside-gnutls https://<address>:<port>/\n");
		return 2;
	}
	/* The log has every line, even if a time limit ends the program. */
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("the program itself uses GnuTLS %s\n", gnutls_check_version(NULL));
	if (openconnect_init_ssl()) {
		fprintf(stderr, "libopenconnect cannot start its GnuTLS\n");
		return 1;
	}
	vpn = openconnect_vpninfo_new("beside-gnutls", accept_certificate, NULL, NULL, report, NULL);
	if (!vpn || openconnect_parse_url(vpn, given[1])) {
		fprintf(stderr, "libopenconnect does not accept %s\n", given[1]);
		return 1;
	}
	openconnect_set_loglevel(vpn, PRG_INFO);
	printf("the server's answer: %d\n", openconnect_obtain_cookie(vpn));
	openconnect_vpninfo_free(vpn);
	return 0;
}
