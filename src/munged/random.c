/******************************************************************************
 *  Copyright (C) 2007-2026 Lawrence Livermore National Security, LLC.
 *  Copyright (C) 2002-2007 The Regents of the University of California.
 *  UCRL-CODE-155910.
 *
 *  This file is part of the MUNGE Uid 'N' Gid Emporium (MUNGE).
 *  For details, see <https://github.com/dun/munge>.
 *
 *  MUNGE is free software: you can redistribute it and/or modify it under
 *  the terms of the GNU General Public License as published by the Free
 *  Software Foundation, either version 3 of the License, or (at your option)
 *  any later version.  Additionally for the MUNGE library (libmunge), you
 *  can redistribute it and/or modify it under the terms of the GNU Lesser
 *  General Public License as published by the Free Software Foundation,
 *  either version 3 of the License, or (at your option) any later version.
 *
 *  MUNGE is distributed in the hope that it will be useful, but WITHOUT
 *  ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 *  FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 *  and GNU Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  and GNU Lesser General Public License along with MUNGE.  If not, see
 *  <https://www.gnu.org/licenses/>.
 *****************************************************************************/


#if HAVE_CONFIG_H
#include <config.h>
#endif /* HAVE_CONFIG_H */

#include "random.h"

#include "conf.h"
#include "entropy.h"
#include "fd.h"
#include "log.h"
#include "memwipe.h"
#include "path.h"
#include "timer.h"

#include <munge.h>

#include <assert.h>
#include <errno.h>
#include <fcntl.h>                      /* open, O_* */
#include <limits.h>                     /* INT_MAX */
#include <stddef.h>                     /* size_t */
#include <string.h>                     /* strerror */
#include <sys/stat.h>                   /* stat, fstat, lstat, S_* */
#include <unistd.h>                     /* close, geteuid, unlink */


/******************************************************************************
 *  Constants
 *****************************************************************************/

/*  Integer for the number of bytes to read from the kernel's CSPRNG.
 */
#define RANDOM_CSPRNG_BYTES             ENTROPY_CSPRNG_GUARANTEED_SIZE

/*  Integer for the number of bytes to read from (and write to) the seed file.
 */
#define RANDOM_SEED_BYTES               1024

/*  Integer for the number of bytes of weak entropy read from sources related
 *  to the process.
 */
#define RANDOM_WEAK_BYTES               ENTROPY_WEAK_MAX_SIZE

/*  Integer for the minimum number of bytes needed to adequately seed the PRNG
 *  entropy pool.  Below this, munged fails to start unless --force is given.
 */
#define RANDOM_ENTROPY_MIN_BYTES        256

/*  Integer for the maximum number of seconds between stirrings of the PRNG
 *  entropy pool.  A value of 0 disables stirring.
 */
#define RANDOM_STIR_MAX_SECS            131072

/*  Integer for the exclusive upper bound of the stir jitter in milliseconds.
 *  A jitter of 0 to (RANDOM_STIR_JITTER_MSECS - 1) milliseconds delays
 *  each stir of the PRNG entropy pool after the first.  The jitter comes
 *  from two bytes of weak entropy, so the bound must not exceed 65536.
 */
#define RANDOM_STIR_JITTER_MSECS        1024


/******************************************************************************
 *  Private Data
 *****************************************************************************/

static const char *_random_seed_path;   /* seed file to write at shutdown    */

/*  The main thread writes the ID in random_init(), and the timer thread
 *  writes it in _random_stir_entropy().  No lock guards it.  random_init()
 *  must therefore run before timer_init() creates the timer thread, and
 *  random_fini() must run after timer_fini() joins it.
 */
static long _random_timer_id = 0;       /* timer ID for entropy pool stir    */

static int _random_stir_secs;           /* secs between entropy pool stirs   */


/******************************************************************************
 *  Private Prototypes
 *****************************************************************************/

static int _random_read_entropy_from_kernel (unsigned char *dst,
        size_t dstlen);
static int _random_read_entropy_from_file (const char *path,
        unsigned char *dst, size_t dstlen);
static int _random_read_entropy_from_process (unsigned char *dst,
        size_t dstlen);
static int _random_read_seed (const char *path, unsigned char *dst,
        size_t dstlen);
static int _random_write_seed (const char *path, size_t num_bytes);
static void _random_stir_entropy (void *arg);
static void _random_stir_schedule (long jitter_msecs);

static void _random_cleanup (void);
static void _random_add (const void *buf, size_t n);
static void _random_bytes (void *buf, size_t n);
static void _random_pseudo_bytes (void *buf, size_t n);


/******************************************************************************
 *  Public Functions
 *****************************************************************************/

/**
 *  Initialize the PRNG from the kernel's CSPRNG, the seed file at [seed_path],
 *  and weak entropy from the process.
 *
 *  Exit if the PRNG gets fewer than RANDOM_ENTROPY_MIN_BYTES, unless --force
 *  is given.
 *
 *  Record [seed_path] for random_fini() only if the seed dir is secure.
 *  [seed_path] must remain valid until random_fini() is called.
 *
 *  Schedule the first stir of the entropy pool unless stirring is disabled.
 *
 *  Note: random_init() should be called before timer_init(), since no lock
 *  guards the stir timer ID.
 */
void
random_init (const char *seed_path)
{
    unsigned char buf[RANDOM_CSPRNG_BYTES + RANDOM_SEED_BYTES
            + RANDOM_WEAK_BYTES];
    int num_bytes_entropy = 0;
    int n;

    /*  Add all sources with one _random_add().  As of OpenSSL 3.0, each call
     *  reseeds the PRNG, which draws fresh entropy from its seed source,
     *  and each reseed can be costly.
     */
    n = _random_read_entropy_from_kernel (buf + num_bytes_entropy,
            sizeof buf - (size_t) num_bytes_entropy);
    if (n > 0) {
        num_bytes_entropy += n;
    }
    if (seed_path) {
        n = _random_read_entropy_from_file (seed_path, buf + num_bytes_entropy,
                sizeof buf - (size_t) num_bytes_entropy);
        if (n >= 0) {
            _random_seed_path = seed_path;
            num_bytes_entropy += n;
        }
    }
    n = _random_read_entropy_from_process (buf + num_bytes_entropy,
            sizeof buf - (size_t) num_bytes_entropy);
    if (n > 0) {
        num_bytes_entropy += n;
    }
    if (num_bytes_entropy > 0) {
        _random_add (buf, (size_t) num_bytes_entropy);
        log_msg (LOG_INFO, "Seeded PRNG with %d byte%s",
                num_bytes_entropy, (num_bytes_entropy == 1 ? "" : "s"));
    }
    memwipe (buf, sizeof buf);

    if (num_bytes_entropy < RANDOM_ENTROPY_MIN_BYTES) {
        log_err_or_warn (conf->got_force,
                "Failed to seed PRNG with sufficient entropy");
    }
    /*  Compute the initial time interval for stirring the entropy pool.
     *  With --force, startup can continue below the minimum amount of entropy.
     *  In that case, start the interval at 1 second for "enhanced stirring".
     *  Otherwise, stir at the max interval.
     */
    if (conf->got_benchmark || (RANDOM_STIR_MAX_SECS <= 0)) {
        _random_stir_secs = 0;
        log_msg (LOG_INFO, "Disabled PRNG entropy pool stirring");
    }
    else if (num_bytes_entropy < RANDOM_ENTROPY_MIN_BYTES) {
        _random_stir_secs = 1;
        log_msg (LOG_INFO, "Enabled PRNG entropy pool enhanced stirring");
    }
    else {
        _random_stir_secs = RANDOM_STIR_MAX_SECS;
    }

    /*  Schedule the first stir of the entropy pool.
     */
    if (_random_stir_secs > 0) {
        _random_stir_schedule (0);
    }
}


/**
 *  Shut down the PRNG.
 *
 *  Cancel the stir timer.  Write RANDOM_SEED_BYTES of PRNG output to the seed
 *  file recorded by random_init(), if any.
 *
 *  Note: random_fini() should be called after timer_fini(), since no lock
 *  guards the stir timer ID.
 */
void
random_fini (void)
{
    if (_random_timer_id > 0) {
        timer_cancel (_random_timer_id);
    }
    if (_random_seed_path != NULL) {
        (void) _random_write_seed (_random_seed_path, RANDOM_SEED_BYTES);
        _random_seed_path = NULL;
    }
    _random_cleanup ();
}


/**
 *  Write [n] bytes of cryptographically-strong pseudo-random data into [buf].
 */
void
random_bytes (void *buf, size_t n)
{
    if (!buf || (n == 0)) {
        return;
    }
    _random_bytes (buf, n);
}


/**
 *  Write [n] bytes of pseudo-random data into [buf].
 *
 *  Note: Use random_pseudo_bytes() for values such as salts, IVs, and nonces.
 *  Use random_bytes() for keys.
 */
void
random_pseudo_bytes (void *buf, size_t n)
{
    if (!buf || (n == 0)) {
        return;
    }
    _random_pseudo_bytes (buf, n);
}


/******************************************************************************
 *  Private Functions (Common)
 *****************************************************************************/

/**
 *  Read up to RANDOM_CSPRNG_BYTES of entropy from the kernel's CSPRNG into
 *  [dst], bounded by [dstlen].
 *
 *  Return the number of bytes read, or -1 on error.
 */
static int
_random_read_entropy_from_kernel (unsigned char *dst, size_t dstlen)
{
    size_t len;

    assert (dst != NULL);

    len = (dstlen < RANDOM_CSPRNG_BYTES) ? dstlen : RANDOM_CSPRNG_BYTES;
    if (len == 0) {
        return 0;
    }
    return entropy_read_csprng (dst, len);
}


/**
 *  Read up to RANDOM_SEED_BYTES of entropy from the seed file at [path] into
 *  [dst], bounded by [dstlen].
 *
 *  Remove the seed file if _random_read_seed() cannot open it or rejects it.
 *  If the seed dir is not secure, remove the seed file without reading it.
 *
 *  Return the number of bytes read, or -1 if [path] is invalid or the seed
 *  dir is not secure.
 */
static int
_random_read_entropy_from_file (const char *path, unsigned char *dst,
        size_t dstlen)
{
    int is_path_secure = 0;
    size_t len;
    int n;
    char dir[PATH_MAX];
    char ebuf[1024];
    int rv_secure;
    int rv_unlink;

    assert (dst != NULL);

    if ((path == NULL) || (path[0] == '\0')) {
        errno = EINVAL;
        return -1;
    }

    if (path_dirname (path, dir, sizeof dir) < 0) {
        log_msg (LOG_WARNING,
                "Failed to determine dirname of PRNG seed \"%s\"", path);
        return -1;
    }

    rv_secure = path_is_secure (dir, ebuf, sizeof ebuf,
            PATH_SECURITY_NO_FLAGS);
    if (rv_secure < 0) {
        log_msg (LOG_WARNING,
                "Failed to check PRNG seed dir \"%s\": %s", dir, ebuf);
    }
    else if (rv_secure == 0) {
        log_msg (LOG_WARNING, "PRNG seed dir is insecure: %s", ebuf);
    }
    else {
        is_path_secure = 1;
    }

    len = (dstlen < RANDOM_SEED_BYTES) ? dstlen : RANDOM_SEED_BYTES;
    n = is_path_secure ? _random_read_seed (path, dst, len) : -1;
    if (n < 0) {
        do {
            rv_unlink = unlink (path);
        } while ((rv_unlink < 0) && (errno == EINTR));

        if ((rv_unlink < 0) && (errno != ENOENT)) {
            log_msg (LOG_WARNING,
                    "Failed to remove insecure PRNG seed \"%s\": %s",
                    path, strerror (errno));
        }
        else if (rv_unlink == 0) {
            log_msg (LOG_INFO, "Removed insecure PRNG seed \"%s\"", path);
        }
        n = 0;
    }
    return is_path_secure ? n : -1;
}


/**
 *  Read up to RANDOM_WEAK_BYTES of weak entropy from sources related to the
 *  process into [dst], bounded by [dstlen].
 *
 *  Return the number of bytes read, or -1 on error.
 */
static int
_random_read_entropy_from_process (unsigned char *dst, size_t dstlen)
{
    size_t len;

    assert (dst != NULL);

    len = (dstlen < RANDOM_WEAK_BYTES) ? dstlen : RANDOM_WEAK_BYTES;
    if (len == 0) {
        return 0;
    }
    return entropy_read_weak (dst, len);
}


/**
 *  Read up to [dstlen] bytes from the seed file at [path] into [dst].
 *
 *  Accept the seed file only if it is a regular file, not a symbolic link,
 *  owned by the effective UID, and not readable or writable by group or other.
 *
 *  Return the number of bytes read, or 0 if the seed file is missing or on a
 *  read error.  Return -1 if the seed file cannot be opened or is not
 *  accepted.
 */
static int
_random_read_seed (const char *path, unsigned char *dst, size_t dstlen)
{
    int fd;
    int is_symlink;
    int is_valid = 0;
    int n = 0;
    struct stat st;

    assert (path != NULL);
    assert (dst != NULL);

    if (dstlen == 0) {
        return 0;
    }

    /*  Do not allow symbolic links in [path] since the parent directories in
     *  the path of the actual file have not been checked to ensure they are
     *  secure.
     */
    is_symlink = (lstat (path, &st) == 0) ? S_ISLNK (st.st_mode) : 0;
    if (is_symlink) {
        log_msg (LOG_WARNING,
                "Ignoring PRNG seed \"%s\": must not be a symbolic link",
                path);
        return -1;
    }
    do {
        fd = open (path, O_RDONLY);
    } while ((fd < 0) && (errno == EINTR));

    if (fd < 0) {
        if (errno == ENOENT) {
            return 0;
        }
        log_msg (LOG_WARNING, "Failed to open PRNG seed \"%s\": %s",
                path, strerror (errno));
        return -1;
    }
    /*  File is now open.  Do not prematurely return until it has been closed.
     */
    if (fstat (fd, &st) < 0) {
        log_msg (LOG_WARNING, "Failed to stat PRNG seed \"%s\": %s",
                path, strerror (errno));
    }
    else if (!S_ISREG (st.st_mode)) {
        log_msg (LOG_WARNING,
                "Ignoring PRNG seed \"%s\": must be a regular file "
                "(type=%07o)", path, (unsigned) (st.st_mode & S_IFMT));
    }
    else if (st.st_uid != geteuid ()) {
        log_msg (LOG_WARNING, "Ignoring PRNG seed \"%s\": must be owned by "
                "UID %u instead of UID %u", path, (unsigned) geteuid (),
                (unsigned) st.st_uid);
    }
    else if (st.st_mode & (S_IRGRP | S_IWGRP)) {
        log_msg (LOG_WARNING,
                "Ignoring PRNG seed \"%s\": must not be readable or writable "
                "by group (perms=%04o)",
                path, (unsigned) (st.st_mode & ~S_IFMT));
    }
    else if (st.st_mode & (S_IROTH | S_IWOTH)) {
        log_msg (LOG_WARNING,
                "Ignoring PRNG seed \"%s\": must not be readable or writable "
                "by other (perms=%04o)",
                path, (unsigned) (st.st_mode & ~S_IFMT));
    }
    else {
        is_valid = 1;
        n = (int) fd_read_n (fd, dst, dstlen);
        if (n < 0) {
            log_msg (LOG_WARNING, "Failed to read from PRNG seed \"%s\": %s",
                    path, strerror (errno));
            n = 0;
        }
    }
    if (close (fd) < 0) {
        log_msg (LOG_WARNING, "Failed to close PRNG seed \"%s\": %s",
                path, strerror (errno));
    }
    return is_valid ? n : -1;
}


/**
 *  Write [num_bytes] of PRNG output to the seed file at [path].
 *
 *  Return the number of bytes written, or -1 if the seed file cannot be opened
 *  for writing.
 */
static int
_random_write_seed (const char *path, size_t num_bytes)
{
    int rv;
    int fd;
    size_t num_left;
    size_t num_want;
    int n;
    unsigned char buf[RANDOM_SEED_BYTES];

    assert (path != NULL);
    assert (num_bytes > 0);
    assert (num_bytes <= INT_MAX);

    do {
        rv = unlink (path);
    } while ((rv < 0) && (errno == EINTR));

    if ((rv < 0) && (errno != ENOENT)) {
        log_msg (LOG_WARNING, "Failed to unlink old PRNG seed \"%s\": %s",
                path, strerror (errno));
    }
    do {
        fd = open (path, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    } while ((fd < 0) && (errno == EINTR));

    if (fd < 0) {
        log_msg (LOG_WARNING, "Failed to create PRNG seed \"%s\": %s",
                path, strerror (errno));
        return -1;
    }
    num_left = num_bytes;
    while (num_left > 0) {
        num_want = (num_left < sizeof buf) ? num_left : sizeof buf;
        _random_bytes (buf, num_want);
        n = fd_write_n (fd, buf, num_want);
        if (n < 0) {
            log_msg (LOG_WARNING, "Failed to write to PRNG seed \"%s\": %s",
                    path, strerror (errno));
            break;
        }
        num_left -= (size_t) n;
    }
    if (close (fd) < 0) {
        log_msg (LOG_WARNING, "Failed to close PRNG seed \"%s\": %s",
                path, strerror (errno));
    }
    n = (int) (num_bytes - num_left);
    if (n > 0) {
        log_msg (LOG_INFO, "Wrote %d byte%s to PRNG seed \"%s\"",
                n, (n == 1 ? "" : "s"), path);
    }
    return n;
}


/**
 *  Stir the entropy pool by mixing in weak entropy.  Schedule the next stir.
 */
static void
_random_stir_entropy (void *arg)
{
    unsigned char buf[RANDOM_WEAK_BYTES] = {0};
    int num_bytes;
    long jitter_msecs;

    (void) arg;                         /* unused; required by callback_f */

    _random_timer_id = 0;

    log_msg (LOG_DEBUG, "Stirring PRNG entropy pool");

    num_bytes = entropy_read_weak (buf, sizeof buf);
    if (num_bytes > 0) {
        _random_add (buf, (size_t) num_bytes);
    }
    /*  Use two bytes of the weak entropy to jitter the next stir by less than
     *  RANDOM_STIR_JITTER_MSECS milliseconds.
     */
    assert (RANDOM_WEAK_BYTES >= 2);
    assert (RANDOM_STIR_JITTER_MSECS <= (1L << 16));
    jitter_msecs = (buf[0] | (buf[1] << 8)) % RANDOM_STIR_JITTER_MSECS;
    _random_stir_schedule (jitter_msecs);
}


/**
 *  Schedule a stir of the entropy pool in "_random_stir_secs" seconds plus
 *  [jitter_msecs] milliseconds.
 *
 *  Each stir mixes the current time into the entropy pool as part of its weak
 *  entropy.  [jitter_msecs] makes the time of each later stir harder to
 *  predict.
 *
 *  Perform an exponential backoff (up to RANDOM_STIR_MAX_SECS) for the next
 *  stir, allowing for vigorous stirring of the entropy pool if the initial
 *  entropy is low.
 */
static void
_random_stir_schedule (long jitter_msecs)
{
    long msecs;

    assert (RANDOM_STIR_MAX_SECS > 0);
    assert (_random_stir_secs > 0);

    msecs = (_random_stir_secs * 1000) + jitter_msecs;

    if (_random_stir_secs < RANDOM_STIR_MAX_SECS) {
        int backoff_secs = _random_stir_secs * 2;
        _random_stir_secs = (backoff_secs < RANDOM_STIR_MAX_SECS)
            ? backoff_secs
            : RANDOM_STIR_MAX_SECS;
    }
    _random_timer_id = timer_set_relative (
            (callback_f) _random_stir_entropy, NULL, msecs);

    if (_random_timer_id < 0) {
        log_errno (EMUNGE_SNAFU, LOG_ERR, "Failed to set PRNG stir timer");
    }
}


/******************************************************************************
 *  Private Functions (Libgcrypt)
 *****************************************************************************/

#if HAVE_LIBGCRYPT

#include <gcrypt.h>

static void
_random_cleanup (void)
{
    /* no-op */
}


static void
_random_add (const void *buf, size_t n)
{
    gcry_error_t e;

    assert (buf != NULL);
    assert (n > 0);

    e = gcry_random_add_bytes (buf, n, -1);
    if (e) {
        log_msg (LOG_WARNING, "Failed to add %zu byte%s to entropy pool: %s",
                n, (n == 1 ? "" : "s"), gcry_strerror (e));
    }
    gcry_fast_random_poll ();
}


static void
_random_bytes (void *buf, size_t n)
{
    assert (buf != NULL);
    assert (n > 0);

    gcry_randomize (buf, n, GCRY_STRONG_RANDOM);
}


static void
_random_pseudo_bytes (void *buf, size_t n)
{
    assert (buf != NULL);
    assert (n > 0);

    gcry_create_nonce (buf, n);
}

#endif /* HAVE_LIBGCRYPT */


/******************************************************************************
 *  Private Functions (OpenSSL)
 *****************************************************************************/

#if HAVE_OPENSSL

#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>

static void
_random_cleanup (void)
{
#if HAVE_RAND_CLEANUP
    /*  OpenSSL < 1.1.0  */
    RAND_cleanup ();
#endif /* HAVE_RAND_CLEANUP */
}


static void
_random_add (const void *buf, size_t n)
{
    assert (buf != NULL);
    assert (n > 0);
    assert (n <= INT_MAX);

    RAND_seed (buf, (int) n);
}


static void
_random_bytes (void *buf, size_t n)
{
    int rv;

    assert (buf != NULL);
    assert (n > 0);
    assert (n <= INT_MAX);

    rv = RAND_bytes (buf, (int) n);
    if (rv == -1) {
        log_msg (LOG_ERR,
                "RAND_bytes failed: not supported by OpenSSL RAND method");
    }
    else if (rv == 0) {
        unsigned long e = ERR_get_error ();
        log_msg (LOG_WARNING,
                "RAND_bytes failed: %s", ERR_reason_error_string (e));
    }
}


static void
_random_pseudo_bytes (void *buf, size_t n)
{
    int rv;

    assert (buf != NULL);
    assert (n > 0);
    assert (n <= INT_MAX);

    /*  OpenSSL 1.1.0 deprecates RAND_pseudo_bytes() but keeps the function, so
     *  configure still sets HAVE_RAND_PSEUDO_BYTES.  Against OpenSSL 1.1.0 or
     *  later, the compiler warns about a call to RAND_pseudo_bytes() with
     *  "-Wdeprecated-declarations", and "-Werror" turns that warning into an
     *  error.  Call RAND_pseudo_bytes() only before OpenSSL 1.1.0, and
     *  _random_bytes() otherwise.
     */
#if HAVE_RAND_PSEUDO_BYTES && (OPENSSL_VERSION_NUMBER < 0x10100000L)
    /*  OpenSSL >= 0.9.5, < 1.1.0  */
    rv = RAND_pseudo_bytes (buf, (int) n);
    if (rv == -1) {
        log_msg (LOG_ERR, "RAND_pseudo_bytes failed: "
                "not supported by OpenSSL RAND method");
    }
    else if (rv == 0) {
        unsigned long e = ERR_get_error ();
        log_msg (LOG_WARNING, "RAND_pseudo_bytes failed: %s",
                ERR_reason_error_string (e));
    }
#else
    _random_bytes (buf, n);
    (void) rv;                          /* suppress unused-variable warning */
#endif /* HAVE_RAND_PSEUDO_BYTES && (OPENSSL_VERSION_NUMBER < 0x10100000L) */
}

#endif /* HAVE_OPENSSL */
