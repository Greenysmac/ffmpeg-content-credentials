/*
 * C2PA manifest verification wrapper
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
 * @file
 * Thin wrapper around the external libc2pa (c2pa_c_ffi) verification API.
 *
 * This is the only file in the tree that includes the libc2pa header; no
 * libc2pa type appears on the surface below, so a version bump of the
 * fast-moving 0.x dependency stays contained to c2pa.c.
 */

#ifndef AVFORMAT_C2PA_H
#define AVFORMAT_C2PA_H

#include <stddef.h>
#include <stdint.h>

#include "avio.h"

/**
 * Overall verdict for a C2PA manifest, derived from the top-level
 * validation_state of the reader report.
 *
 * The numeric values are stable and are stored as the first byte of the
 * AV_PKT_DATA_C2PA side data payload.
 */
enum FFC2PAState {
    FF_C2PA_STATE_VALID           = 0, ///< signature and hard binding OK, credential trusted
    FF_C2PA_STATE_VALID_UNTRUSTED = 1, ///< valid, but signing certificate is not in a trust list
    FF_C2PA_STATE_INVALID         = 2, ///< signature or hard-binding verification failed
    FF_C2PA_STATE_ERROR           = 3, ///< verification could not be completed
};

/** Decode a side-data state, treating incomplete or unknown payloads as errors. */
static inline enum FFC2PAState ff_c2pa_state_from_side_data(const uint8_t *data,
                                                             size_t size)
{
    if (!data || size <= 1 || data[0] > FF_C2PA_STATE_ERROR)
        return FF_C2PA_STATE_ERROR;
    return data[0];
}

/**
 * Result of a manifest verification.
 */
typedef struct FFC2PAResult {
    enum FFC2PAState state;
    char *summary_json; ///< reader JSON report, owned by the result; NULL on error
} FFC2PAResult;

/** Return nonzero only for the exact supported libc2pa version string. */
int ff_c2pa_version_supported(const char *version);

/**
 * Verify the C2PA manifest carried by an asset using libc2pa.
 *
 * libc2pa reads the manifest store from @p asset itself and selects the active
 * manifest (handling original/update chains and rejecting ambiguous duplicate
 * stores), then checks the signature and the hard binding against the asset
 * bytes. Only the embedded manifest is used; remote manifest fetching is
 * disabled so the asset cannot trigger network access. @p asset must be
 * seekable; the caller retains ownership and its position is left unspecified
 * on return.
 *
 * A credential problem is reported through @p out (state INVALID/ERROR) and is
 * never turned into a fatal error: the return value distinguishes only whether
 * verification could run at all.
 *
 * @param logctx context for av_log, may be NULL
 * @param asset  AVIOContext over the whole asset
 * @param out    filled with the verification result on success
 *
 * @return 0 if verification ran (inspect out->state for the verdict), or a
 *         negative AVERROR if libc2pa could not process the input at all. On a
 *         negative return, @p out is set to FF_C2PA_STATE_ERROR with no owned
 *         resources.
 */
int ff_c2pa_verify(void *logctx, AVIOContext *asset, FFC2PAResult *out);

/**
 * Free any resources owned by a verification result.
 *
 * Safe to call on a zero-initialized or already-freed result.
 */
void ff_c2pa_result_free(FFC2PAResult *res);

#endif /* AVFORMAT_C2PA_H */
