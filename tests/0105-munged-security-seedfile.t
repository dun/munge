#!/bin/sh

test_description='Check munged security of seedfile'

: "${SHARNESS_TEST_OUTDIR:=$(pwd)}"
: "${SHARNESS_TEST_SRCDIR:=$(cd "$(dirname "$0")" && pwd)}"
. "${SHARNESS_TEST_SRCDIR}/sharness.sh"

# Set up the environment.
#
test_expect_success 'setup' '
    munged_setup
'

# Create a key.
#
test_expect_success 'create key' '
    munged_create_key
'

# Verify the daemon can start, or bail out.
#
test_expect_success 'check munged startup' '
    munged_start &&
    munged_stop
'
test "${MUNGED_START_STATUS}" = 0 || bail_out "Failed to start munged"

# Check that the seedfile is written when munged stops.
#
test_expect_success 'seedfile written on exit' '
    rm -f "${MUNGE_SEEDFILE}" &&
    munged_start &&
    munged_stop &&
    test -s "${MUNGE_SEEDFILE}" &&
    grep "Info:.* Wrote .* to PRNG seed" "${MUNGE_LOGFILE}"
'

# Check that the seedfile is not written when munged stops if the seedfile dir
#   is writable by other without the sticky bit set.
#
test_expect_success 'seedfile not written to dir writable by other' '
    rm -f "${MUNGE_SEEDFILE}" &&
    chmod 0707 "${MUNGE_SEEDDIR}" &&
    munged_start &&
    munged_stop &&
    chmod 0755 "${MUNGE_SEEDDIR}" &&
    grep "Warning:.* PRNG seed dir is insecure" "${MUNGE_LOGFILE}" &&
    test ! -f "${MUNGE_SEEDFILE}" &&
    ! grep "Wrote .* to PRNG seed" "${MUNGE_LOGFILE}"
'

# Check that a seedfile in a seedfile dir writable by other without the sticky
#   bit set is removed without being read.
# The seeded byte count stays below 1024 unless the 1024-byte seedfile is added
#   to the PRNG.
#
test_expect_success 'seedfile in dir writable by other removed unread' '
    local n &&
    dd if=/dev/zero of="${MUNGE_SEEDFILE}" bs=1024 count=1 2>/dev/null &&
    chmod 0600 "${MUNGE_SEEDFILE}" &&
    chmod 0707 "${MUNGE_SEEDDIR}" &&
    munged_start &&
    munged_stop &&
    chmod 0755 "${MUNGE_SEEDDIR}" &&
    grep "Info:.* Removed insecure PRNG seed" "${MUNGE_LOGFILE}" &&
    n=$(sed -n "s/.*Seeded PRNG with \([0-9]*\) byte.*/\1/p" \
            "${MUNGE_LOGFILE}") &&
    test "${n}" -lt 1024 &&
    test ! -f "${MUNGE_SEEDFILE}"
'

# Check that the seedfile is not written when munged stops if the seedfile dir
#   is missing when munged starts, even if the dir has been created by then.
#
test_expect_success 'seedfile not written to dir missing at start' '
    rm -rf "${MUNGE_SEEDDIR}/missing" &&
    munged_start --seed-file="${MUNGE_SEEDDIR}/missing/seed" &&
    mkdir -m 0755 "${MUNGE_SEEDDIR}/missing" &&
    munged_stop &&
    grep "Warning:.* Failed to check PRNG seed dir" "${MUNGE_LOGFILE}" &&
    test ! -f "${MUNGE_SEEDDIR}/missing/seed" &&
    ! grep "Wrote .* to PRNG seed" "${MUNGE_LOGFILE}" &&
    rmdir "${MUNGE_SEEDDIR}/missing"
'

# Check that the seedfile is written when the seedfile dir is writable by other
#   with the sticky bit set.
#
test_expect_success 'seedfile written to sticky dir writable by other' '
    rm -f "${MUNGE_SEEDFILE}" &&
    chmod 1707 "${MUNGE_SEEDDIR}" &&
    munged_start &&
    munged_stop &&
    chmod 0755 "${MUNGE_SEEDDIR}" &&
    test -s "${MUNGE_SEEDFILE}" &&
    grep "Info:.* Wrote .* to PRNG seed" "${MUNGE_LOGFILE}"
'

##
# FIXME
# random.c:_random_read_entropy_from_file,_random_read_seed
# Is an absolute path required?
##
# seedfile regular file
# seedfile missing
# seedfile ignored when symlink
# seedfile ignored when open fails
# seedfile ignored when not a file
# seedfile ignored when not owned by euid
# seedfile readable by trusted group
# seedfile ignored when readable by untrusted group
# seedfile writable by trusted group
# seedfile ignored when writable by untrusted group
# seedfile ignored when readable by group
# seedfile ignored when writable by group
# seedfile ignored when readable by other
# seedfile ignored when writable by other
# seedfile dir owned by root
# seedfile dir owned by euid
# seedfile not written to dir owned by other
# seedfile dir writable by trusted group
# seedfile not written to dir writable by untrusted group
# seedfile not written to dir writable by group
# seedfile dir writable by group with sticky bit
# seedfile 0600 perms (without trusted group) (test w/ 0 umask)
# seedfile 0660 perms with trusted group (test w/ 0 umask)
##

test_expect_failure 'finish writing tests' '
    false
'

test_done
