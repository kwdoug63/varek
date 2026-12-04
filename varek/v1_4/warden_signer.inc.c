/* SPDX-License-Identifier: MIT
 *
 * warden_signer.inc.c — v1.49 step 2 (docs/security/v1.49-hardware-roots.md,
 * A5 and A6): a device key's checkpoints signed off the decision path.
 *
 * A key in a token or a TPM signs in a millisecond (SoftHSM2, swtpm) to tens
 * of milliseconds (a discrete TPM, a network HSM). Signed inline, as through
 * v1.48, every checkpoint would hold the next decision that long. With a
 * device key, supervise() starts one signing thread:
 *
 *   - A checkpoint is written with its chain value, as always, and handed
 *     to the thread (sg_queue). Nothing waits on the device.
 *   - The thread signs "VAREK-LOG-SIG-2" || the checkpoint's chain value,
 *     with the same key, through the same provider (vfips_sign), and wakes
 *     the main loop (an eventfd in its poll set).
 *   - The main loop writes the signature in a record of its own, between
 *     notifications, as every checkpoint was written:
 *       {"event":"checkpoint_sig","run":...,"of_records":N,"of_chain":"<hex>",
 *        "signature":"<hex>","timestamp_ns":...}
 *     chained like any record, and appends the signed checkpoint to the
 *     anchor then (the anchor only ever holds signed lines). The thread
 *     signs in order, and the main loop writes them in order.
 *   - run_start says "checkpoint_sig":"separate", so the audit and the
 *     exporters pair each checkpoint with its signature
 *     (tools/varek_cyclonedx.py, _chain_step).
 *
 * run_start is signed inline before the thread starts, and run_end after it
 * has stopped (sg_stop: every queued signature written first), so the key
 * is only ever used by one thread at a time. Only the Warden's own records
 * are written, and only by the main thread.
 *
 * A key file signs inline, as through v1.48 (under a millisecond; its
 * streams and every earlier test unchanged); so does a device key if the
 * thread cannot be started (said on stderr).
 *
 * The queue holds SG_QMAX checkpoints. A device slower than the run makes
 * checkpoints fills it; the next checkpoint then waits for one signature
 * (counted in g_sg_waits, and said once on stderr).
 *
 * A6: a signature the device cannot make (a token removed, an HSM or a TPM
 * unreachable) stops the Warden, as a failed signature always has (the
 * agent must not run on unrecorded). First it writes an unsigned, chained
 * sign_error record, so the stream says why it ends (of_chain: the chain
 * value the signature was to seal; for run_end, which is then left out, as
 * nothing may follow it, the chain value the stream ends on):
 *   {"event":"sign_error","run":...,"signing":"checkpoint","of_records":N,
 *    "of_chain":"<hex>","store":"tpm2","error":"<the provider's reason>",
 *    "timestamp_ns":...}
 */
#include <pthread.h>
#include <sys/eventfd.h>

#define SG_QMAX 256

struct sg_job {
    unsigned char chain[VFIPS_CHAIN_LEN];
    uint64_t      records;
    char          sig[VFIPS_SIG_HEX_MAX];
    char          err[200];
    int           rc;
};
static struct sg_job   g_sgq[SG_QMAX];
/* counters, each job at [n % SG_QMAX]: queued, signed, written */
static uint64_t        g_sg_in, g_sg_done, g_sg_out;
static pthread_mutex_t g_sg_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_sg_work = PTHREAD_COND_INITIALIZER;   /* to the thread: a job, or quit */
static pthread_cond_t  g_sg_ready = PTHREAD_COND_INITIALIZER;  /* to the main loop: a job signed */
static bool            g_sg_quit;
static pthread_t       g_sg_thread;
static int             g_sg_efd = -1;
static uint64_t        g_sg_waits;      /* checkpoints that waited for room in the queue */

static const char *sg_store_name(void) {
    static const char *const stores[] = { "file", "pkcs11", "tpm2" };
    int s = g_key_where.store;
    return stores[s >= 0 && s <= 2 ? s : 0];
}

static void *sg_main(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_sg_mu);
    for (;;) {
        while (g_sg_done == g_sg_in && !g_sg_quit) pthread_cond_wait(&g_sg_work, &g_sg_mu);
        if (g_sg_done == g_sg_in) break;                 /* told to quit, and nothing left */
        struct sg_job *j = &g_sgq[g_sg_done % SG_QMAX];
        unsigned char msg[sizeof LOG_SIG_DOMAIN - 1 + VFIPS_CHAIN_LEN];
        memcpy(msg, LOG_SIG_DOMAIN, sizeof LOG_SIG_DOMAIN - 1);
        memcpy(msg + sizeof LOG_SIG_DOMAIN - 1, j->chain, VFIPS_CHAIN_LEN);
        pthread_mutex_unlock(&g_sg_mu);
        char sig[VFIPS_SIG_HEX_MAX], err[sizeof j->err] = "";
        int rc = vfips_sign(g_key, msg, sizeof msg, sig, sizeof sig);
        if (rc < 0) vfips_err_text(err, sizeof err);    /* this thread's error queue */
        pthread_mutex_lock(&g_sg_mu);
        j->rc = rc;
        memcpy(j->sig, sig, sizeof sig);
        memcpy(j->err, err, sizeof err);
        g_sg_done++;
        pthread_cond_broadcast(&g_sg_ready);
        uint64_t one = 1;
        if (write(g_sg_efd, &one, sizeof one) < 0) { /* the counter is full: the loop is already woken */ }
        if (rc < 0) break;              /* the main loop stops the Warden on this one */
    }
    pthread_mutex_unlock(&g_sg_mu);
    return NULL;
}

/* The poll set's descriptor (-1: no thread). */
static int sg_fd(void) { return g_sg_on ? g_sg_efd : -1; }

/* supervise(): with a device key, start the thread. Every signal stays with
 * the main thread. */
static void sg_start(void) {
    if (g_sg_on || !g_signing || !g_key || g_key_where.store == VFIPS_STORE_FILE) return;
    g_sg_efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (g_sg_efd < 0) {
        log_line_start();
        fprintf(g_log, "[warden] cannot start the signing thread (eventfd: %s); checkpoints are signed inline\n",
                strerror(errno));
        fflush(g_log);
        return;
    }
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &old);
    int e = pthread_create(&g_sg_thread, NULL, sg_main, NULL);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (e != 0) {
        close(g_sg_efd);
        g_sg_efd = -1;
        log_line_start();
        fprintf(g_log, "[warden] cannot start the signing thread (%s); checkpoints are signed inline\n", strerror(e));
        fflush(g_log);
        return;
    }
    g_sg_on = true;
}

/* A6: the record that says why the stream ends here, then the stop. */
static void sign_error_stop(const char *signing, uint64_t records, const char *chain_hex, const char *err) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    FILE *f = rec_begin();
    fprintf(f, "{\"event\":\"sign_error\",\"run\":\"%s\",\"signing\":\"%s\",\"of_records\":%" PRIu64 ","
               "\"of_chain\":\"%s\",\"store\":\"%s\",\"error\":\"",
            g_run_id, signing, records, chain_hex, sg_store_name());
    json_escape(f, err && *err ? err : "the provider gave no reason");
    fprintf(f, "\",\"timestamp_ns\":%lld}\n", (long long)(ts.tv_sec * 1000000000LL + ts.tv_nsec));
    rec_end(NULL);                      /* chained; nothing signs it */
    log_line_start();
    fprintf(g_log, "[warden] verdict stream: the signing key (%s) could not sign the %s after %" PRIu64
                   " decision records (%s); stopping: the agent must not run on unrecorded\n",
            sg_store_name(), signing, records, err && *err ? err : "no reason given");
    fflush(g_log);
    abort();
}

/* Write the signatures the thread has made, in order. how: 0, those ready;
 * 1, at least one (the queue is full); 2, every one queued (sg_stop). The
 * main thread only, between records. */
static void sg_drain(int how) {
    if (!g_sg_on) return;
    uint64_t junk;
    if (read(g_sg_efd, &junk, sizeof junk) < 0) { /* EAGAIN: nothing new */ }
    bool wrote = false, rot = g_rotating;
    g_rotating = true;                  /* a segment is not begun between these records */
    for (;;) {
        pthread_mutex_lock(&g_sg_mu);
        while (g_sg_out == g_sg_done && g_sg_out != g_sg_in && (how == 2 || (how == 1 && !wrote)))
            pthread_cond_wait(&g_sg_ready, &g_sg_mu);
        if (g_sg_out == g_sg_done) {
            pthread_mutex_unlock(&g_sg_mu);
            break;
        }
        struct sg_job j = g_sgq[g_sg_out % SG_QMAX];
        pthread_mutex_unlock(&g_sg_mu);
        wrote = true;                   /* (how 1) one is written: no more waiting */
        char chain_hex[2 * VFIPS_CHAIN_LEN + 1];
        vfips_bin2hex(chain_hex, sizeof chain_hex, j.chain, sizeof j.chain);
        if (j.rc < 0) sign_error_stop("checkpoint", j.records, chain_hex, j.err);
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        FILE *f = rec_begin();
        fprintf(f, "{\"event\":\"checkpoint_sig\",\"run\":\"%s\",\"of_records\":%" PRIu64 ",\"of_chain\":\"%s\","
                   "\"signature\":\"%s\",\"timestamp_ns\":%lld}\n",
                g_run_id, j.records, chain_hex, j.sig, (long long)(ts.tv_sec * 1000000000LL + ts.tv_nsec));
        rec_end(NULL);
        anchor_write("checkpoint", j.records, chain_hex, j.sig);
        pthread_mutex_lock(&g_sg_mu);
        g_sg_out++;
        pthread_mutex_unlock(&g_sg_mu);
    }
    g_rotating = rot;
}

/* rec_end: a checkpoint just written, its signature to follow. chain is
 * g_chain itself: it is copied first, as with the queue full the
 * checkpoint_sig records written below move g_chain on (before v1.49.0's
 * tag, a checkpoint queued then was signed over the chain value after them,
 * which the audit refused: test_v1490, "a device slower than the run"). */
static void sg_queue(const unsigned char *chain_now, uint64_t records) {
    unsigned char chain[VFIPS_CHAIN_LEN];
    memcpy(chain, chain_now, sizeof chain);
    pthread_mutex_lock(&g_sg_mu);
    while (g_sg_in - g_sg_out >= SG_QMAX) {
        pthread_mutex_unlock(&g_sg_mu);
        if (g_sg_waits++ == 0) {
            log_line_start();
            fprintf(g_log, "[warden] the signing key's device is slower than this run's checkpoints: %d wait to be "
                           "signed; a checkpoint now waits for one (said once)\n", SG_QMAX);
            fflush(g_log);
        }
        sg_drain(1);
        pthread_mutex_lock(&g_sg_mu);
    }
    struct sg_job *j = &g_sgq[g_sg_in % SG_QMAX];
    memcpy(j->chain, chain, VFIPS_CHAIN_LEN);
    j->records = records;
    j->rc = 0;
    g_sg_in++;
    pthread_cond_signal(&g_sg_work);
    pthread_mutex_unlock(&g_sg_mu);
}

/* emit_run_end: every queued signature written, the thread stopped; run_end
 * is then signed inline. */
static void sg_stop(void) {
    if (!g_sg_on) return;
    sg_drain(2);
    pthread_mutex_lock(&g_sg_mu);
    g_sg_quit = true;
    pthread_cond_signal(&g_sg_work);
    pthread_mutex_unlock(&g_sg_mu);
    pthread_join(g_sg_thread, NULL);
    close(g_sg_efd);
    g_sg_efd = -1;
    g_sg_on = false;
    if (g_sg_waits) {
        log_line_start();
        fprintf(g_log, "[warden] %" PRIu64 " checkpoint(s) waited for the signing key's device\n", g_sg_waits);
        fflush(g_log);
    }
}
