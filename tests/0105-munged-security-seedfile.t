#!/bin/sh

test_description='Check munged security of seedfile'

: "${SHARNESS_TEST_OUTDIR:=$(pwd)}"
: "${SHARNESS_TEST_SRCDIR:=$(cd "$(dirname "$0")" && pwd)}"
. "${SHARNESS_TEST_SRCDIR}/sharness.sh"

# Define the seedfile size so a seeded byte count of at least this size
#   shows the seedfile was read.  munged seeds the PRNG with at most
#   RANDOM_SEED_BYTES from the seedfile, plus at most RANDOM_CSPRNG_BYTES from
#   the kernel and RANDOM_WEAK_BYTES from the process (src/munged/random.c).
# Choose a value that satisfies both:
#   SEEDFILE_BYTES > RANDOM_CSPRNG_BYTES + RANDOM_WEAK_BYTES
#   SEEDFILE_BYTES <= RANDOM_SEED_BYTES
#
SEEDFILE_BYTES=1024

# Define an alternate unprivileged UID for file ownership testing.
#
test "$(id -u)" -ne 1 && ALT_UID=1 || ALT_UID=2

# Output the number of bytes the PRNG was seeded with at the last start.
# Fail if the logfile has no such count.
#
seeded_bytes()
{
    sed -n "s/.*Seeded PRNG with \([0-9]*\) byte.*/\1/p" "${MUNGE_LOGFILE}" \
            | tail -n 1 | grep .
}

# Create a seedfile with permissions MODE at PATH.
# MODE defaults to owner-only (0600) if unspecified.
# PATH defaults to [MUNGE_SEEDFILE] if unspecified.
# Usage: create_seedfile [MODE [PATH]]
#
create_seedfile()
{
    local mode="${1:-0600}" path="${2:-${MUNGE_SEEDFILE}}" &&
    rm -f "${path}" &&
    dd if=/dev/zero of="${path}" bs="${SEEDFILE_BYTES}" count=1 2>/dev/null &&
    chmod "${mode}" "${path}"
}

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

# Check that a secure seedfile is read.
#
test_expect_success 'seedfile read when secure' '
    local n &&
    create_seedfile &&
    munged_start &&
    munged_stop &&
    n=$(seeded_bytes) &&
    test "${n}" -ge "${SEEDFILE_BYTES}"
'

# Check that a seedfile that is a symlink is ignored, and that the symlink is
#   removed without removing its target.
#
test_expect_success 'seedfile ignored when symlink' '
    local n is_removed &&
    create_seedfile &&
    mv "${MUNGE_SEEDFILE}" "${MUNGE_SEEDFILE}.target" &&
    ln -s "${MUNGE_SEEDFILE}.target" "${MUNGE_SEEDFILE}" &&
    munged_start &&
    if test -h "${MUNGE_SEEDFILE}"; then is_removed=0; else is_removed=1; fi &&
    munged_stop &&
    test "${is_removed}" = 1 &&
    grep "Warning:.* Ignoring PRNG seed .*: must not be a symbolic link" \
            "${MUNGE_LOGFILE}" &&
    n=$(seeded_bytes) &&
    test "${n}" -lt "${SEEDFILE_BYTES}" &&
    test -f "${MUNGE_SEEDFILE}.target" &&
    rm -f "${MUNGE_SEEDFILE}.target"
'

# Check that a seedfile that is not a regular file is ignored.
# A directory is the only non-regular file an unprivileged test can use to
#   reach the type check: a FIFO blocks open(), a socket fails open(), and a
#   device node needs root.  unlink() cannot remove a directory, so munged
#   leaves it in place.
# A separate path keeps a directory left by a failed test from breaking
#   later tests.
#
test_expect_success 'seedfile ignored when a directory' '
    local seedfile="${MUNGE_SEEDFILE}.non-regular-file" n &&
    rm -r -f "${seedfile}" &&
    mkdir -m 0700 "${seedfile}" &&
    munged_start --seed-file="${seedfile}" &&
    munged_stop &&
    grep "Warning:.* Ignoring PRNG seed .*: must be a regular file" \
            "${MUNGE_LOGFILE}" &&
    n=$(seeded_bytes) &&
    test "${n}" -lt "${SEEDFILE_BYTES}" &&
    rmdir "${seedfile}"
'

# Check that a seedfile that cannot be opened is ignored and removed.
# Root can open the seedfile regardless of its permissions.
#
test_expect_success !ROOT 'seedfile ignored when open fails' '
    local n is_removed &&
    create_seedfile 0000 &&
    munged_start &&
    if test -e "${MUNGE_SEEDFILE}"; then is_removed=0; else is_removed=1; fi &&
    munged_stop &&
    test "${is_removed}" = 1 &&
    grep "Warning:.* Failed to open PRNG seed" "${MUNGE_LOGFILE}" &&
    n=$(seeded_bytes) &&
    test "${n}" -lt "${SEEDFILE_BYTES}"
'

# Check that a seedfile readable by group is ignored and removed.
#
test_expect_success 'seedfile ignored when readable by group' '
    local n is_removed &&
    create_seedfile 0640 &&
    munged_start &&
    if test -e "${MUNGE_SEEDFILE}"; then is_removed=0; else is_removed=1; fi &&
    munged_stop &&
    test "${is_removed}" = 1 &&
    grep "Warning:.* Ignoring PRNG seed .* by group (perms=0640)" \
            "${MUNGE_LOGFILE}" &&
    n=$(seeded_bytes) &&
    test "${n}" -lt "${SEEDFILE_BYTES}"
'

# Check that a seedfile writable by group is ignored and removed.
#
test_expect_success 'seedfile ignored when writable by group' '
    local n is_removed &&
    create_seedfile 0620 &&
    munged_start &&
    if test -e "${MUNGE_SEEDFILE}"; then is_removed=0; else is_removed=1; fi &&
    munged_stop &&
    test "${is_removed}" = 1 &&
    grep "Warning:.* Ignoring PRNG seed .* by group (perms=0620)" \
            "${MUNGE_LOGFILE}" &&
    n=$(seeded_bytes) &&
    test "${n}" -lt "${SEEDFILE_BYTES}"
'

# Check that a seedfile readable by other is ignored and removed.
#
test_expect_success 'seedfile ignored when readable by other' '
    local n is_removed &&
    create_seedfile 0604 &&
    munged_start &&
    if test -e "${MUNGE_SEEDFILE}"; then is_removed=0; else is_removed=1; fi &&
    munged_stop &&
    test "${is_removed}" = 1 &&
    grep "Warning:.* Ignoring PRNG seed .* by other (perms=0604)" \
            "${MUNGE_LOGFILE}" &&
    n=$(seeded_bytes) &&
    test "${n}" -lt "${SEEDFILE_BYTES}"
'

# Check that a seedfile writable by other is ignored and removed.
#
test_expect_success 'seedfile ignored when writable by other' '
    local n is_removed &&
    create_seedfile 0602 &&
    munged_start &&
    if test -e "${MUNGE_SEEDFILE}"; then is_removed=0; else is_removed=1; fi &&
    munged_stop &&
    test "${is_removed}" = 1 &&
    grep "Warning:.* Ignoring PRNG seed .* by other (perms=0602)" \
            "${MUNGE_LOGFILE}" &&
    n=$(seeded_bytes) &&
    test "${n}" -lt "${SEEDFILE_BYTES}"
'

# Check that an insecure seedfile that cannot be removed is ignored and left
#   in place.  A seedfile dir without write permission keeps unlink() from
#   removing the seedfile.  A separate dir keeps its permissions from affecting
#   later tests.
# Root can remove the seedfile regardless of the dir permissions.
#
test_expect_success !ROOT 'seedfile ignored when removal fails' '
    local seeddir="${MUNGE_SEEDDIR}/unremovable" seedfile n &&
    seedfile="${seeddir}/munged.seed" &&
    if test -d "${seeddir}"; then chmod 0700 "${seeddir}"; fi &&
    rm -r -f "${seeddir}" &&
    mkdir -m 0700 "${seeddir}" &&
    create_seedfile 0644 "${seedfile}" &&
    chmod 0500 "${seeddir}" &&
    munged_start --seed-file="${seedfile}" &&
    munged_stop &&
    chmod 0700 "${seeddir}" &&
    grep "Warning:.* Failed to remove insecure PRNG seed" \
            "${MUNGE_LOGFILE}" &&
    test -f "${seedfile}" &&
    n=$(seeded_bytes) &&
    test "${n}" -lt "${SEEDFILE_BYTES}" &&
    rm -r -f "${seeddir}"
'

# Check that the seedfile is written when munged stops.
#
test_expect_success 'seedfile written on exit' '
    rm -f "${MUNGE_SEEDFILE}" &&
    munged_start &&
    munged_stop &&
    test -s "${MUNGE_SEEDFILE}" &&
    grep "Info:.* Wrote .* to PRNG seed" "${MUNGE_LOGFILE}"
'

# Check that the seedfile is written with read and write permissions for the
#   owner only.  munged clears its umask when it daemonizes, so the
#   permissions come from the mode passed to open().
#
test_expect_success 'seedfile written with owner-only perms' '
    rm -f "${MUNGE_SEEDFILE}" &&
    munged_start &&
    munged_stop &&
    ls -l "${MUNGE_SEEDFILE}" | grep "^-rw-------"
'

# Check that a seedfile created while munged runs is replaced by a new file
#   with owner-only permissions when munged stops.  Truncating the existing
#   file would keep its permissions.
# The hard link ensures the inode number inode0 is kept in use and cannot be
#   immediately reused when the seedfile is created.
#
test_expect_success 'seedfile replaced with owner-only perms on exit' '
    local inode0 inode1 &&
    rm -f "${MUNGE_SEEDFILE}" &&
    munged_start &&
    touch "${MUNGE_SEEDFILE}" &&
    chmod 0644 "${MUNGE_SEEDFILE}" &&
    ln -f "${MUNGE_SEEDFILE}" "${MUNGE_SEEDFILE}.link" &&
    inode0=$(ls -i "${MUNGE_SEEDFILE}" | awk "{ print \$1 }") &&
    munged_stop &&
    inode1=$(ls -i "${MUNGE_SEEDFILE}" | awk "{ print \$1 }") &&
    test "${inode0}" -ne "${inode1}" &&
    ls -l "${MUNGE_SEEDFILE}" | grep "^-rw-------" &&
    rm -f "${MUNGE_SEEDFILE}.link"
'

# Check that the seedfile is not written when munged stops if the seedfile dir
#   is writable by group without the sticky bit set.
#
test_expect_success 'seedfile not written to dir writable by group' '
    rm -f "${MUNGE_SEEDFILE}" &&
    chmod 0770 "${MUNGE_SEEDDIR}" &&
    munged_start &&
    munged_stop &&
    chmod 0755 "${MUNGE_SEEDDIR}" &&
    grep "Warning:.* PRNG seed dir is insecure: group-writable" \
            "${MUNGE_LOGFILE}" &&
    test ! -f "${MUNGE_SEEDFILE}" &&
    ! grep "Wrote .* to PRNG seed" "${MUNGE_LOGFILE}"
'

# Check that the seedfile is written when the seedfile dir is writable by group
#   with the sticky bit set.
#
test_expect_success 'seedfile written to sticky dir writable by group' '
    rm -f "${MUNGE_SEEDFILE}" &&
    chmod 1770 "${MUNGE_SEEDDIR}" &&
    munged_start &&
    munged_stop &&
    chmod 0755 "${MUNGE_SEEDDIR}" &&
    test -s "${MUNGE_SEEDFILE}" &&
    grep "Info:.* Wrote .* to PRNG seed" "${MUNGE_LOGFILE}"
'

# Check that a seedfile in a seedfile dir writable by group without the sticky
#   bit set is removed without being read.
#
test_expect_success 'seedfile in dir writable by group removed unread' '
    local n &&
    create_seedfile &&
    chmod 0770 "${MUNGE_SEEDDIR}" &&
    munged_start &&
    munged_stop &&
    chmod 0755 "${MUNGE_SEEDDIR}" &&
    grep "Warning:.* PRNG seed dir is insecure: group-writable" \
            "${MUNGE_LOGFILE}" &&
    grep "Info:.* Removed insecure PRNG seed" "${MUNGE_LOGFILE}" &&
    n=$(seeded_bytes) &&
    test "${n}" -lt "${SEEDFILE_BYTES}" &&
    test ! -f "${MUNGE_SEEDFILE}"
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
    grep "Warning:.* PRNG seed dir is insecure: world-writable" \
            "${MUNGE_LOGFILE}" &&
    test ! -f "${MUNGE_SEEDFILE}" &&
    ! grep "Wrote .* to PRNG seed" "${MUNGE_LOGFILE}"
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

# Check that a seedfile in a seedfile dir writable by other without the sticky
#   bit set is removed without being read.
#
test_expect_success 'seedfile in dir writable by other removed unread' '
    local n &&
    create_seedfile &&
    chmod 0707 "${MUNGE_SEEDDIR}" &&
    munged_start &&
    munged_stop &&
    chmod 0755 "${MUNGE_SEEDDIR}" &&
    grep "Warning:.* PRNG seed dir is insecure: world-writable" \
            "${MUNGE_LOGFILE}" &&
    grep "Info:.* Removed insecure PRNG seed" "${MUNGE_LOGFILE}" &&
    n=$(seeded_bytes) &&
    test "${n}" -lt "${SEEDFILE_BYTES}" &&
    test ! -f "${MUNGE_SEEDFILE}"
'

# Check that the seedfile is not written when munged stops if the seedfile dir
#   is missing when munged starts, even if the dir has been created by then.
#
test_expect_success 'seedfile not written to dir missing at start' '
    rm -r -f "${MUNGE_SEEDDIR}/missing" &&
    munged_start --seed-file="${MUNGE_SEEDDIR}/missing/seed" &&
    mkdir -m 0755 "${MUNGE_SEEDDIR}/missing" &&
    munged_stop &&
    grep "Warning:.* Failed to check PRNG seed dir" "${MUNGE_LOGFILE}" &&
    test ! -f "${MUNGE_SEEDDIR}/missing/seed" &&
    ! grep "Wrote .* to PRNG seed" "${MUNGE_LOGFILE}" &&
    rmdir "${MUNGE_SEEDDIR}/missing"
'

# Create an alternate seedfile dir that can be chown'd.
# This dir is placed in a subdir of [TMPDIR] since chowning something as root
#   can fail if NFS is configured for squashed access.
# Provide [ALT_SEEDDIR] and [ALT_SEEDFILE] for later tests.
#
test_expect_success SUDO 'alt seedfile dir setup' '
    ALT_SEEDDIR="${TMPDIR:-"/tmp"}/munge-$$/alt-seed-$$" &&
    mkdir -m 0755 -p "${ALT_SEEDDIR}" &&
    ALT_SEEDFILE="${ALT_SEEDDIR}/munged.seed.$$" &&
    test_set_prereq ALT
'

# Check that a seedfile not owned by the EUID is ignored.
# The seedfile must be readable by group or other for munged to open it.
#   Those permissions would also fail the permission checks, so the test
#   relies on the ownership check running first and checks for its message.
#
test_expect_success ALT,SUDO 'seedfile ignored when not owned by euid' '
    local n &&
    sudo rm -f "${ALT_SEEDFILE}" &&
    create_seedfile 0644 "${ALT_SEEDFILE}" &&
    sudo chown "${ALT_UID}" "${ALT_SEEDFILE}" &&
    munged_start --seed-file="${ALT_SEEDFILE}" &&
    munged_stop &&
    grep "Warning:.* Ignoring PRNG seed .*: must be owned by UID" \
            "${MUNGE_LOGFILE}" &&
    n=$(seeded_bytes) &&
    test "${n}" -lt "${SEEDFILE_BYTES}"
'

# Check that the seedfile is written when the seedfile dir is owned by root.
#   The dir is writable by other so munged can create the seedfile, and the
#   sticky bit keeps the dir secure.
#
test_expect_success ALT,SUDO 'seedfile written to sticky dir owned by root' '
    sudo rm -f "${ALT_SEEDFILE}" &&
    sudo chown root "${ALT_SEEDDIR}" &&
    sudo chmod 1777 "${ALT_SEEDDIR}" &&
    munged_start --seed-file="${ALT_SEEDFILE}" &&
    munged_stop &&
    test -s "${ALT_SEEDFILE}" &&
    grep "Info:.* Wrote .* to PRNG seed" "${MUNGE_LOGFILE}"
'

# Check that the seedfile is not written when munged stops if the seedfile dir
#   is not owned by the EUID or root.
# The dir is writable by other with the sticky bit set so only the ownership
#   check can reject it.
#
test_expect_success ALT,SUDO 'seedfile not written to sticky dir owned by other' '
    sudo rm -f "${ALT_SEEDFILE}" &&
    sudo chown "${ALT_UID}" "${ALT_SEEDDIR}" &&
    sudo chmod 1777 "${ALT_SEEDDIR}" &&
    munged_start --seed-file="${ALT_SEEDFILE}" &&
    munged_stop &&
    grep "Warning:.* PRNG seed dir is insecure: invalid ownership" \
            "${MUNGE_LOGFILE}" &&
    test ! -f "${ALT_SEEDFILE}" &&
    ! grep "Wrote .* to PRNG seed" "${MUNGE_LOGFILE}"
'

# Cleanup the alternate seedfile dir.
#
test_expect_success ALT,SUDO 'alt seedfile dir cleanup' '
    sudo rm -r -f "${ALT_SEEDDIR}" &&
    if rmdir "$(dirname "${ALT_SEEDDIR}")" 2>/dev/null; then :; fi &&
    unset ALT_SEEDDIR &&
    unset ALT_SEEDFILE
'

test_done
