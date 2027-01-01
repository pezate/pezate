/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright The pezate Authors
 *
 * setup-ai-standin: a test-only stand-in for the setup AI part
 * (/usr/libexec/pezate/pezate-setup-ai), for the VM scenarios only. It
 * is never packaged. A scenario places it with mount --bind over the
 * packaged file for one run and removes the mount afterwards.
 *
 * The real AI part connects only to public addresses on port 443, so
 * inside a test VM it can never reach a model and never answers with a
 * proposal. This program speaks the same pezate-setup-ai/1 protocol to
 * the front (crate pezate-setup-ai, pipe.rs) and answers with the frame
 * the scenario chose, so the setup can be driven through the proposal,
 * the approval and the root write.
 *
 * Written from pezate's own code and documentation only: crates
 * pezate-setup-ai (lib.rs, main.rs, pipe.rs), pezate-setup-front
 * (frame.rs, flow.rs) and pezate-setup-root (lower.rs, real.rs).
 *
 * What it does, in this order:
 *
 *  1. prctl(PR_SET_DUMPABLE, 0) and RLIMIT_CORE 0, first of all, as the
 *     real part does (the launcher waits for /proc to show it not
 *     dumpable);
 *  2. checks that fd 0 and fd 1 are the same socket (fstat only), that
 *     there is no argument and no environment variable but PATH (the
 *     launcher gives exactly that);
 *  3. reads the request: AEND, AMOD, ALNG, AKEY, AFCT in this order,
 *     each a 4-byte tag, a 4-byte big-endian length and the payload,
 *     1 byte to the real part's limit for that tag, then end of file.
 *     The length is checked before any of the payload is read, and the
 *     whole request against the sum of the limits. Short reads and
 *     EINTR are handled. The AKEY payload is overwritten with zeros
 *     right after it was read; it is never written anywhere. The key
 *     is accepted and refused exactly as the real part does (pipe.rs
 *     and pezate-ai-client ai_key.rs): 1 to KEY_MAX bytes, each from
 *     0x21 to 0x7e, nothing trimmed (a space, a tab or a newline
 *     anywhere, even at the end, refuses it). Every other payload is
 *     read and dropped. The first byte must come within the real part's
 *     FIRST_BYTE_WAIT (60 minutes), the rest within its REQUEST_TIMEOUT
 *     (600 seconds), by alarm(2); SIGALRM is unblocked and set to its
 *     default action first, so an inherited mask or disposition cannot
 *     turn these off;
 *  4. reads the reply file (REPLY_PATH, fixed at build time, since the
 *     launcher gives the AI part no argument and no variable but PATH):
 *     a regular file, opened without following a link, whose first line
 *     is PROP, RFSD or RAW and whose rest is the payload. PROP and RFSD
 *     are written as one frame (PROP up to 65536 bytes; RFSD up to 128
 *     bytes in the real part's refusal form); RAW is written as it is,
 *     so that a scenario can send a malformed frame;
 *  5. exits 0 after PROP or RAW, 1 after RFSD (the real part's statuses).
 *
 * Any malformed request, a missing or bad reply file, or a failed write
 * ends the program with status 3 to 6 and nothing written to the front
 * (a write that failed half way may have left part of a frame). SIGPIPE
 * is left as inherited: with the default action, a write after the
 * front closed its side ends the program by that signal; when it is
 * ignored, the write fails with EPIPE and the status is 6. Either way
 * nothing more is written.
 *
 * It does not do what the real part checks on the content of the
 * request (the endpoint, model, language and facts rules) or on the
 * model's answer (the strict proposal reader, an answer that holds the
 * key): those are covered by the unit tests of pezate-setup-ai. The
 * front reads a PROP again with the same strict reader, so the proposal
 * the scenario chooses is checked there.
 *
 * No network code: no socket, connect or name lookup. Nothing is
 * logged; stderr is not used.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef REPLY_PATH
#define REPLY_PATH "/var/lib/pzt-standin/reply"
#endif

/* The real part's limits (pipe.rs). */
#define ENDPOINT_MAX 2048u
#define MODEL_MAX 128u              /* pezate_config::ai::MODEL_MAX_BYTES */
#define LANGUAGE_MAX (6u + 4u * 32u) /* "other " and 32 chars of 4 bytes */
#define KEY_MAX 512u
#define FACTS_MAX (256u * 1024u)
#define PROPOSAL_MAX (64u * 1024u) /* pezate_setup_proposal::MAX_BYTES */
#define REFUSED_MAX 128u
#define REQUEST_MAX (5u * 8u + ENDPOINT_MAX + MODEL_MAX + LANGUAGE_MAX + KEY_MAX + FACTS_MAX)
/* The reply file: the word line and a payload of at most a header and
 * the largest proposal. */
#define REPLY_MAX (8u + 8u + PROPOSAL_MAX)

/* The real part's waits. Only the host tests of the stand-in build it
 * with shorter ones. */
#ifndef FIRST_BYTE_WAIT_SECS
#define FIRST_BYTE_WAIT_SECS 3600u
#endif
#ifndef REQUEST_TIMEOUT_SECS
#define REQUEST_TIMEOUT_SECS 600u
#endif

/* Exit statuses. */
#define ST_PROPOSED 0
#define ST_REFUSED 1
#define ST_SETUP 3   /* hardening, descriptors, argv or environment */
#define ST_REQUEST 4 /* malformed request */
#define ST_REPLY 5   /* missing or bad reply file */
#define ST_WRITE 6   /* the answer could not be written */

extern char **environ;

static size_t request_total;
static int first_byte_seen;

static void wipe(unsigned char *p, size_t n)
{
    volatile unsigned char *v = p;
    while (n > 0) {
        *v++ = 0;
        n--;
    }
}

/* Read exactly n bytes of the request, or fail. */
static int read_full(int fd, unsigned char *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return -1;
        if (!first_byte_seen) {
            first_byte_seen = 1;
            alarm(REQUEST_TIMEOUT_SECS);
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const unsigned char *buf, size_t n)
{
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(fd, buf + done, n - done);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0)
            return -1;
        done += (size_t)w;
    }
    return 0;
}

/* One request frame of the given tag: the header, the length checked
 * against max (and the request's total), then the payload into buf (or
 * dropped when buf is NULL). Returns the payload length, 0 on error. */
static size_t read_frame(const char *tag, size_t max, unsigned char *buf)
{
    unsigned char h[8];
    unsigned char sink[4096];
    size_t len;
    size_t left;

    if (read_full(0, h, sizeof h) != 0)
        return 0;
    if (memcmp(h, tag, 4) != 0)
        return 0;
    len = ((size_t)h[4] << 24) | ((size_t)h[5] << 16) | ((size_t)h[6] << 8) | (size_t)h[7];
    if (len == 0 || len > max)
        return 0;
    request_total += sizeof h + len;
    if (request_total > REQUEST_MAX)
        return 0;
    if (buf != NULL)
        return read_full(0, buf, len) == 0 ? len : 0;
    left = len;
    while (left > 0) {
        size_t n = left < sizeof sink ? left : sizeof sink;
        if (read_full(0, sink, n) != 0)
            return 0;
        left -= n;
    }
    return len;
}

/* The request: five frames in order, then end of file. */
static int read_request(void)
{
    static unsigned char key[KEY_MAX];
    size_t n;
    size_t i;
    int ok = 1;
    unsigned char one;
    ssize_t r;

    if (read_frame("AEND", ENDPOINT_MAX, NULL) == 0)
        return -1;
    if (read_frame("AMOD", MODEL_MAX, NULL) == 0)
        return -1;
    if (read_frame("ALNG", LANGUAGE_MAX, NULL) == 0)
        return -1;
    /* read_frame refuses a length of 0 or over KEY_MAX, as the real
     * part's frame reader does. */
    n = read_frame("AKEY", KEY_MAX, key);
    /* Only the form is looked at, then the bytes are gone: every byte
     * printable ASCII without spaces (the real part's check, then its
     * key rule, which adds nothing for such bytes up to KEY_MAX). */
    for (i = 0; i < n; i++) {
        if (key[i] < 0x21 || key[i] > 0x7e)
            ok = 0;
    }
    wipe(key, sizeof key);
    if (n == 0 || !ok)
        return -1;
    if (read_frame("AFCT", FACTS_MAX, NULL) == 0)
        return -1;
    for (;;) {
        r = read(0, &one, 1);
        if (r < 0 && errno == EINTR)
            continue;
        return r == 0 ? 0 : -1;
    }
}

/* The real part's refusal form: code [a-z0-9_]{1,64}, then any of
 * " field=<[a-z0-9_.-]+>", " item=<digits>" and " status=<3 digits>"
 * (an HTTP status other than 200, as the real part reports it). */
static int refusal_ok(const unsigned char *p, size_t n)
{
    size_t i = 0;
    size_t start;

    if (n == 0 || n > REFUSED_MAX)
        return 0;
    while (i < n && p[i] != ' ') {
        unsigned char c = p[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
            return 0;
        i++;
    }
    if (i == 0 || i > 64)
        return 0;
    while (i < n) {
        int field;
        i++; /* the space */
        if (n - i > 6 && memcmp(p + i, "field=", 6) == 0) {
            field = 1;
            i += 6;
        } else if (n - i > 5 && memcmp(p + i, "item=", 5) == 0) {
            field = 0;
            i += 5;
        } else if (n - i >= 10 && memcmp(p + i, "status=", 7) == 0) {
            i += 7;
            if (p[i] < '0' || p[i] > '9' || p[i + 1] < '0' || p[i + 1] > '9' ||
                p[i + 2] < '0' || p[i + 2] > '9' || (n - i > 3 && p[i + 3] != ' '))
                return 0;
            i += 3;
            continue;
        } else {
            return 0;
        }
        start = i;
        while (i < n && p[i] != ' ') {
            unsigned char c = p[i];
            int good = (c >= '0' && c <= '9');
            if (field)
                good = good || (c >= 'a' && c <= 'z') || c == '_' || c == '.' || c == '-';
            if (!good)
                return 0;
            i++;
        }
        if (i == start)
            return 0;
    }
    return 1;
}

static int harden(void)
{
    struct rlimit no_core = { 0, 0 };
    struct stat a;
    struct stat b;

    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
        return -1;
    if (setrlimit(RLIMIT_CORE, &no_core) != 0)
        return -1;
    if (fstat(0, &a) != 0 || fstat(1, &b) != 0)
        return -1;
    if (!S_ISSOCK(a.st_mode) || !S_ISSOCK(b.st_mode) || a.st_dev != b.st_dev ||
        a.st_ino != b.st_ino)
        return -1;
    return 0;
}

static int env_ok(void)
{
    char **e;
    for (e = environ; e != NULL && *e != NULL; e++) {
        if (strncmp(*e, "PATH=", 5) != 0)
            return 0;
    }
    return 1;
}

int main(int argc, char **argv)
{
    static unsigned char reply[REPLY_MAX + 1];
    static unsigned char out[8 + PROPOSAL_MAX];
    struct sigaction sa;
    sigset_t alrm;
    struct stat st;
    size_t n = 0;
    size_t word;
    size_t len;
    const unsigned char *payload;
    int fd;
    int status;
    const char *tag;

    /* First, before anything is read. */
    if (harden() != 0)
        return ST_SETUP;
    (void)argv;
    if (argc != 1 || !env_ok())
        return ST_SETUP;

    /* SIGALRM ends the program (the default action), whatever mask or
     * disposition was inherited: unblocked, then set to the default.
     * SIGPIPE is left as inherited (see the top). */
    if (sigemptyset(&alrm) != 0 || sigaddset(&alrm, SIGALRM) != 0 ||
        sigprocmask(SIG_UNBLOCK, &alrm, NULL) != 0)
        return ST_SETUP;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = SIG_DFL;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGALRM, &sa, NULL) != 0)
        return ST_SETUP;
    alarm(FIRST_BYTE_WAIT_SECS);

    if (read_request() != 0)
        return ST_REQUEST;
    alarm(0);

    fd = open(REPLY_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY);
    if (fd < 0)
        return ST_REPLY;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (unsigned long long)st.st_size > REPLY_MAX) {
        close(fd);
        return ST_REPLY;
    }
    for (;;) {
        ssize_t r = read(fd, reply + n, sizeof reply - n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0) {
            close(fd);
            return ST_REPLY;
        }
        if (r == 0)
            break;
        n += (size_t)r;
        if (n > REPLY_MAX) {
            close(fd);
            return ST_REPLY;
        }
    }
    close(fd);

    for (word = 0; word < n && reply[word] != '\n'; word++)
        ;
    if (word == n)
        return ST_REPLY;
    payload = reply + word + 1;
    len = n - word - 1;

    if (word == 3 && memcmp(reply, "RAW", 3) == 0) {
        if (len == 0)
            return ST_REPLY;
        return write_full(1, payload, len) == 0 ? ST_PROPOSED : ST_WRITE;
    }
    if (word == 4 && memcmp(reply, "PROP", 4) == 0) {
        if (len == 0 || len > PROPOSAL_MAX)
            return ST_REPLY;
        tag = "PROP";
        status = ST_PROPOSED;
    } else if (word == 4 && memcmp(reply, "RFSD", 4) == 0) {
        /* One trailing newline of the file is not part of the code. */
        if (len > 0 && payload[len - 1] == '\n')
            len--;
        if (!refusal_ok(payload, len))
            return ST_REPLY;
        tag = "RFSD";
        status = ST_REFUSED;
    } else {
        return ST_REPLY;
    }
    memcpy(out, tag, 4);
    out[4] = (unsigned char)(len >> 24);
    out[5] = (unsigned char)(len >> 16);
    out[6] = (unsigned char)(len >> 8);
    out[7] = (unsigned char)len;
    memcpy(out + 8, payload, len);
    return write_full(1, out, 8 + len) == 0 ? status : ST_WRITE;
}
