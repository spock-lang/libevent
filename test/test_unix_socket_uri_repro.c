/*
 * Standalone regression test for evhttp_uri_parse_with_flags(..., EVHTTP_URI_UNIX_SOCKET)
 * corrupting path/query/fragment when the unix socket path contains '/'.
 *
 * end_of_authority() stops at the first '/' inside "unix:/tmp/app.sock:/api?a=1#f",
 * and parse_authority() finds the closing ':' via strchr(cp+5, ':') and writes '\0'
 * there, but evhttp_uri_parse_with_flags() never advances readp past that ':'.
 * Consequently path is set to the socket path itself ("/tmp/app.sock"), query and
 * fragment are silently dropped, and evhttp_uri_join() duplicates the socket path.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <event2/http.h>

/* Stubs for RNG/WS symbols unrelated to URI parsing so this builds with plain cc */
struct evws_connection;
void evws_connection_free(struct evws_connection *evws) { (void)evws; }
void evutil_secure_rng_get_bytes(void *buf, size_t n) { memset(buf, 0, n); }
int evutil_secure_rng_init(void) { return 0; }
int evutil_secure_rng_set_urandom_device_file(char *fname) { (void)fname; return 0; }
void evutil_secure_rng_add_bytes(const char *dat, size_t datlen) { (void)dat; (void)datlen; }
void evutil_free_secure_rng_globals_(void) {}

static int check_uri(const char *raw, const char *want_user, const char *want_sock,
                     const char *want_path, const char *want_query, const char *want_frag) {
    struct evhttp_uri *u = evhttp_uri_parse_with_flags(raw, EVHTTP_URI_UNIX_SOCKET);
    if (!u) {
        fprintf(stderr, "FAIL parse NULL for %s\n", raw);
        return 1;
    }
    int err = 0;
    const char *got_user = evhttp_uri_get_userinfo(u);
    const char *got_sock = evhttp_uri_get_unixsocket(u);
    const char *got_path = evhttp_uri_get_path(u);
    const char *got_query = evhttp_uri_get_query(u);
    const char *got_frag = evhttp_uri_get_fragment(u);

    if ((want_user && (!got_user || strcmp(got_user, want_user) != 0)) || (!want_user && got_user)) {
        fprintf(stderr, "FAIL userinfo for %s: got=%s want=%s\n", raw, got_user ? got_user : "(null)", want_user ? want_user : "(null)");
        err++;
    }
    if (!got_sock || strcmp(got_sock, want_sock) != 0) {
        fprintf(stderr, "FAIL unixsocket for %s: got=%s want=%s\n", raw, got_sock ? got_sock : "(null)", want_sock);
        err++;
    }
    if (!got_path || strcmp(got_path, want_path) != 0) {
        fprintf(stderr, "FAIL path for %s: got=%s want=%s\n", raw, got_path ? got_path : "(null)", want_path);
        err++;
    }
    if ((want_query && (!got_query || strcmp(got_query, want_query) != 0)) || (!want_query && got_query)) {
        fprintf(stderr, "FAIL query for %s: got=%s want=%s\n", raw, got_query ? got_query : "(null)", want_query ? want_query : "(null)");
        err++;
    }
    if ((want_frag && (!got_frag || strcmp(got_frag, want_frag) != 0)) || (!want_frag && got_frag)) {
        fprintf(stderr, "FAIL fragment for %s: got=%s want=%s\n", raw, got_frag ? got_frag : "(null)", want_frag ? want_frag : "(null)");
        err++;
    }

    char joined[512];
    char *j = evhttp_uri_join(u, joined, sizeof(joined));
    if (!j || strcmp(j, raw) != 0) {
        fprintf(stderr, "FAIL join for %s: got=%s\n", raw, j ? j : "(null)");
        err++;
    }
    evhttp_uri_free(u);
    return err;
}

int main(void) {
    int failures = 0;

    failures += check_uri("http://unix:/tmp/app.sock:/api/v1?x=1&y=2#sec",
                          NULL, "/tmp/app.sock", "/api/v1", "x=1&y=2", "sec");
    failures += check_uri("http://user:pass@unix:/var/run/svc.sock:/foo?k=v",
                          "user:pass", "/var/run/svc.sock", "/foo", "k=v", NULL);
    failures += check_uri("http://unix:/tmp/foobar/:/foo",
                          NULL, "/tmp/foobar/", "/foo", NULL, NULL);
    failures += check_uri("http://unix:/tmp/app.sock:",
                          NULL, "/tmp/app.sock", "", NULL, NULL);
    failures += check_uri("http://unix:rel.sock:/health?ok=1",
                          NULL, "rel.sock", "/health", "ok=1", NULL);
    failures += check_uri("http://unix:a:",
                          NULL, "a", "", NULL, NULL);

    /* Invalid path after unix socket authority (no leading '/') must be rejected */
    struct evhttp_uri *bad = evhttp_uri_parse_with_flags("http://unix:/tmp/app.sock:badpath", EVHTTP_URI_UNIX_SOCKET);
    if (bad != NULL) {
        fprintf(stderr, "FAIL expected NULL for invalid path after unix socket authority\n");
        evhttp_uri_free(bad);
        failures++;
    }

    if (failures != 0) {
        fprintf(stderr, "TOTAL FAILURES: %d\n", failures);
        return 1;
    }
    printf("PASS: evhttp_uri_parse_with_flags(EVHTTP_URI_UNIX_SOCKET) preserves path/query/fragment\n");
    return 0;
}
