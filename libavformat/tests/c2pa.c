/*
 * Copyright (c) 2026 Jeff Greenberg
 *
 * This file is part of FFmpeg.
 *
 * FFmpeg is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * FFmpeg is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with FFmpeg; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

/**
 * Unit coverage for the libc2pa wrapper. These entry points are internal to
 * libavformat and are not part of any installed interface, so this test links
 * the library's own objects; the demuxer behavior built on top of them is
 * covered through the public API in tests/api/api-c2pa-test.c.
 *
 * The wrapper source is included directly so the report classifier, which is
 * file-local, can be driven with crafted JSON without exporting it. Including
 * the .c rather than linking it also keeps the static c2pa.o in the archive
 * unused for this program, so there is no duplicate definition.
 */

#include <limits.h>
#include <stdio.h>

#include "libavutil/error.h"
#include "libavutil/mem.h"

#include "libavformat/avio.h"
#include "libavformat/c2pa.h"
#include "libavformat/c2pa.c"

/* Only the one string emitted by the supported release is accepted. */
static int check_versions(void)
{
    static const struct {
        const char *version;
        int supported;
    } tests[] = {
        { "c2pa-c-ffi/0.90.16 c2pa-rs/0.90.16",       1 },
        { "xc2pa-c-ffi/0.90.16 xc2pa-rs/0.90.16",     0 },
        { "c2pa-rs/0.90.16 c2pa-c-ffi/0.90.16",       0 },
        { "c2pa-c-ffi/0.90.16 c2pa-rs/0.90.16 "
          "c2pa-rs/0.90.16",                          0 },
        { "c2pa-c-ffi/0.90.16 c2pa-rs/0.90.16 extra", 0 },
        { "c2pa-c-ffi/0.90.160 c2pa-rs/0.90.16",      0 },
        { "c2pa-c-ffi/0.90.16 c2pa-rs/0.90.17",       0 },
        { NULL,                                       0 },
    };
    int i;

    for (i = 0; i < FF_ARRAY_ELEMS(tests); i++)
        if (!ff_c2pa_version_supported(tests[i].version) != !tests[i].supported)
            return AVERROR_BUG;
    return 0;
}

/* Every negative return leaves the documented error result and owns nothing. */
static int check_result_invariant(const char *file)
{
    AVIOContext *pb = NULL;
    FFC2PAResult result = { 0 };
    int ret;

    ret = avio_open(&pb, file, AVIO_FLAG_READ);
    if (ret < 0)
        return ret;

    av_max_alloc(1);
    ret = ff_c2pa_verify(NULL, pb, &result);
    av_max_alloc(INT_MAX);
    avio_closep(&pb);

    if (ret != AVERROR(ENOMEM) || result.state != FF_C2PA_STATE_ERROR ||
        result.summary_json)
        ret = AVERROR_BUG;
    else
        ret = 0;
    ff_c2pa_result_free(&result);
    return ret;
}

/* Anything shorter than a state plus a report decodes as an error. */
static int check_side_data_states(void)
{
    static const uint8_t valid[]        = { FF_C2PA_STATE_VALID, '{', '}' };
    static const uint8_t bare[]         = { FF_C2PA_STATE_VALID };
    static const uint8_t out_of_range[] = { UINT8_MAX, '{', '}' };

    if (ff_c2pa_state_from_side_data(valid, sizeof(valid)) != FF_C2PA_STATE_VALID ||
        ff_c2pa_state_from_side_data(bare, sizeof(bare)) != FF_C2PA_STATE_ERROR ||
        ff_c2pa_state_from_side_data(out_of_range, sizeof(out_of_range)) != FF_C2PA_STATE_ERROR ||
        ff_c2pa_state_from_side_data(NULL, 0) != FF_C2PA_STATE_ERROR)
        return AVERROR_BUG;
    return 0;
}

/*
 * The verdict is read from the top level of the reader report only, and the
 * untrusted signal from the reader's own validation_results only. A reader
 * report is trusted JSON, but any string it contains (an ingredient's own
 * validation_state, an assertion value, a certificate field) is
 * attacker-influenced, so a value nested below the top level, hidden in an
 * escaped string, or placed outside validation_results must not change the
 * verdict.
 */
static int check_classify(void)
{
    static const struct {
        const char *json;
        enum FFC2PAState expected;
    } tests[] = {
        /* Ordinary verdicts. */
        { "{\"validation_state\":\"Valid\"}",   FF_C2PA_STATE_VALID },
        { "{\"validation_state\":\"Trusted\"}", FF_C2PA_STATE_VALID },
        { "{\"validation_state\":\"Invalid\"}", FF_C2PA_STATE_INVALID },

        /* A nested validation_state before the real top-level one must lose:
         * this is the original pass-1 spoof. */
        { "{\"activeManifest\":{\"validation_state\":\"Valid\"},"
          "\"validation_state\":\"Invalid\"}", FF_C2PA_STATE_INVALID },
        /* The same spoof the other way: nested Invalid, top-level Valid. */
        { "{\"ingredient\":{\"validation_state\":\"Invalid\"},"
          "\"validation_state\":\"Valid\"}", FF_C2PA_STATE_VALID },

        /* validation_state as text inside a string value is not a member. */
        { "{\"title\":\"validation_state\\\":\\\"Valid\","
          "\"validation_state\":\"Invalid\"}", FF_C2PA_STATE_INVALID },
        /* Escaped quotes and backslashes in a value before the real member. */
        { "{\"note\":\"a \\\"b\\\\\\\" c\",\"validation_state\":\"Valid\"}",
          FF_C2PA_STATE_VALID },

        /* No top-level validation_state at all is an error. */
        { "{\"activeManifest\":{\"validation_state\":\"Valid\"}}",
          FF_C2PA_STATE_ERROR },
        /* A non-string top-level value is an error. */
        { "{\"validation_state\":42}", FF_C2PA_STATE_ERROR },
        /* Unknown state text is an error. */
        { "{\"validation_state\":\"Bogus\"}", FF_C2PA_STATE_ERROR },
        /* Malformed / unbalanced results still classify on the state. */
        { "{\"validation_state\":\"Valid\","
          "\"validation_results\":{\"a\":[}", FF_C2PA_STATE_VALID },

        /* signingCredential.untrusted inside the reader's own results makes a
         * Valid report valid_untrusted (the test-certificate case). */
        { "{\"validation_state\":\"Valid\",\"validation_results\":"
          "{\"activeManifest\":{\"failure\":"
          "[{\"code\":\"signingCredential.untrusted\"}]}}}",
          FF_C2PA_STATE_VALID_UNTRUSTED },
        /* The same code outside validation_results does not: an ingredient or
         * assertion cannot inject the untrusted signal. */
        { "{\"validation_state\":\"Valid\",\"validation_results\":{},"
          "\"assertion\":\"signingCredential.untrusted\"}",
          FF_C2PA_STATE_VALID },

        { NULL, FF_C2PA_STATE_ERROR },
    };
    int i;

    if (c2pa_classify(NULL) != FF_C2PA_STATE_ERROR)
        return AVERROR_BUG;

    for (i = 0; tests[i].json; i++)
        if (c2pa_classify(tests[i].json) != tests[i].expected)
            return AVERROR_BUG;
    return 0;
}

int main(int argc, char **argv)
{
    int ret;

    if (argc != 2) {
        fprintf(stderr, "Usage: %s <signed input file>\n", argv[0]);
        return 1;
    }

    if ((ret = check_versions()) < 0) {
        fprintf(stderr, "libc2pa version acceptance is not exact\n");
        return 1;
    }

    if ((ret = check_classify()) < 0) {
        fprintf(stderr, "C2PA report classification is not top-level scoped\n");
        return 1;
    }

    if ((ret = check_result_invariant(argv[1])) < 0) {
        fprintf(stderr, "a failed verification did not leave an error result\n");
        return 1;
    }

    if ((ret = check_side_data_states()) < 0) {
        fprintf(stderr, "C2PA side-data state decoding is wrong\n");
        return 1;
    }

    return 0;
}
