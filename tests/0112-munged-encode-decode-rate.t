#!/bin/sh

test_description='Check munged for slow encode or decode'

: "${SHARNESS_TEST_OUTDIR:=$(pwd)}"
: "${SHARNESS_TEST_SRCDIR:=$(cd "$(dirname "$0")" && pwd)}"
. "${SHARNESS_TEST_SRCDIR}/sharness.sh"

# Require EXPENSIVE since timing on slow or virtualized hosts can vary enough
#   to cause false positives.
#
if ! test_have_prereq EXPENSIVE; then
    skip_all="skipping tests: --long-tests not specified"
    test_done
fi

# Set the maximum allowed ratio between the time to decode a credential and
#   the time to encode one, in either direction.
# Encoding and decoding take about the same time, so the expected ratio is
#   about 1.  The limit leaves room for timing noise while still catching
#   a path that has become far slower than the other.  A slowdown affecting
#   both paths equally leaves the ratio unchanged and is not detected.
#
MAX_RATIO=5

# Set the maximum number of times to measure the rates before failing.
#
MAX_TRIES=3

# Measure the encode-only and encode+decode rates in creds/sec.
# Set [ENC_RATE] and [DEC_RATE].
#
measure_rates()
{
    ENC_RATE=$("${REMUNGE}" --socket="${MUNGE_SOCKET}" --quiet --encode) &&
    DEC_RATE=$("${REMUNGE}" --socket="${MUNGE_SOCKET}" --quiet --decode) &&
    test "${ENC_RATE}" -gt 0 &&
    test "${DEC_RATE}" -gt 0 &&
    test_debug "awk -v e=${ENC_RATE} -v d=${DEC_RATE} 'BEGIN {
            printf \"rates: %d encode, %d encode+decode, %.2f %s\\n\",
                e, d, e / d - 1, \"decode/encode time ratio\" }'"
}

# remunge --decode counts an encode and decode as one credential, so the encode
#   time is (1/ENC_RATE), and the decode time is (1/DEC_RATE - 1/ENC_RATE).
#   The checks below compare these times using integer arithmetic on the rates.
#
# Check the encode time is no more than [MAX_RATIO] times the decode time:
#   MAX_RATIO * ENC_RATE >= (MAX_RATIO + 1) * DEC_RATE
#
check_encode_time()
{
    test "$((MAX_RATIO * ENC_RATE))" -ge "$(((MAX_RATIO + 1) * DEC_RATE))"
}

# Check the decode time is no more than [MAX_RATIO] times the encode time:
#   ENC_RATE <= (MAX_RATIO + 1) * DEC_RATE
#
check_decode_time()
{
    test "${ENC_RATE}" -le "$(((MAX_RATIO + 1) * DEC_RATE))"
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

# Start the daemon, or bail out.
#
test_expect_success 'start munged' '
    munged_start
'
test "${MUNGED_START_STATUS}" = 0 || bail_out "Failed to start munged"

# Measure the rates up to [MAX_TRIES] times in all, stopping at the first
#   measurement that passes both checks.  Timing noise is usually intermittent,
#   but a slowdown repeats.
# This test fails only if remunge fails.  If every measurement fails a check,
#   this test still passes, and the check tests below fail on the last
#   measurement.
# Provide [ENC_RATE] and [DEC_RATE] for later tests.
#
test_expect_success 'measure rates' '
    local try=1 &&
    measure_rates &&
    while ! { check_encode_time && check_decode_time; } &&
            test "${try}" -lt "${MAX_TRIES}"; do
        try=$((try + 1)) &&
        measure_rates || return 1
    done
'

# Check the encode path has not slowed down relative to the decode path.
#
test_expect_success 'check for slow encode' '
    check_encode_time
'

# Check the decode path has not slowed down relative to the encode path.
#
test_expect_success 'check for slow decode' '
    check_decode_time
'

# Stop the daemon.
#
test_expect_success 'stop munged' '
    munged_stop
'

# Check the logfile for errors.
#
test_expect_success 'check logfile for errors' '
    ! grep -i "Error:" "${MUNGE_LOGFILE}"
'

test_done
