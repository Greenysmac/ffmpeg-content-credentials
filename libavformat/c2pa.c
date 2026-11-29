/*
 * C2PA manifest verification and signing wrapper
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

#include <inttypes.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "libavutil/avstring.h"
#include "libavutil/bprint.h"
#include "libavutil/error.h"
#include "libavutil/log.h"
#include "libavutil/mem.h"

#include "avio.h"
#include "c2pa.h"
#include "version.h"

#include <c2pa.h>

/* Supported libc2pa (c2pa_c_ffi) release. The C API is 0.x and changes across
 * releases, so a mismatch is flagged; keep any version-specific handling in
 * this file. */
#define FF_C2PA_EXPECTED_VERSION "0.90.16"
#define FF_C2PA_EXPECTED_VERSION_STRING \
    "c2pa-c-ffi/" FF_C2PA_EXPECTED_VERSION " c2pa-rs/" FF_C2PA_EXPECTED_VERSION

/* MIME type reported to libc2pa for monolithic MP4/MOV assets. */
#define FF_C2PA_MIME "video/mp4"

/*
 * Asset access handed to libc2pa. libc2pa reports a failed callback only as a
 * failure of whatever it was doing at the time, and can still produce a report
 * from what it did read, so the first I/O error is recorded here for
 * ff_c2pa_verify() to act on.
 */
typedef struct C2PAIOContext {
    AVIOContext *pb;
    int error;
} C2PAIOContext;

static intptr_t c2pa_io_read(struct StreamContext *ctx, uint8_t *data, intptr_t len)
{
    C2PAIOContext *io = (C2PAIOContext *)ctx;
    int ret;

    if (len < 0 || len > INT_MAX)
        return -1;

    ret = avio_read_partial(io->pb, data, (int)len);
    if (ret == AVERROR_EOF)
        return 0;
    if (ret < 0) {
        if (!io->error)
            io->error = ret;
        return -1;
    }

    return ret;
}

static intptr_t c2pa_io_seek(struct StreamContext *ctx, intptr_t offset,
                             enum C2paSeekMode mode)
{
    C2PAIOContext *io = (C2PAIOContext *)ctx;
    AVIOContext *pb = io->pb;
    int whence;
    int64_t pos;

    switch (mode) {
    case Start:
        whence = SEEK_SET;
        break;
    case Current:
        whence = SEEK_CUR;
        break;
    case End: {
        /* Not every AVIOContext implements SEEK_END; resolve it against the
         * known size so libc2pa can size the stream. */
        int64_t size = avio_size(pb);
        if (size < 0) {
            if (!io->error)
                io->error = (int)size;
            return -1;
        }
        offset += size;
        whence = SEEK_SET;
        break;
    }
    default:
        return -1;
    }

    pos = avio_seek(pb, offset, whence);
    if (pos < 0) {
        if (!io->error)
            io->error = (int)pos;
        return -1;
    }

    return (intptr_t)pos;
}

/*
 * Return a pointer to the value of a top-level object member named @p key,
 * i.e. one that appears at brace depth 1 in @p json. Nested members with the
 * same name are ignored, so an attacker-authored value in the manifest cannot
 * be mistaken for the reader's own top-level verdict. Returns NULL if the key
 * is not present at the top level. The returned pointer is the first character
 * of the value (past the ':' and whitespace).
 */
static const char *c2pa_top_level_value(const char *json, const char *key)
{
    size_t key_len = strlen(key);
    int depth = 0;
    int in_string = 0;

    for (const char *p = json; *p; p++) {
        if (in_string) {
            if (*p == '\\' && p[1]) {
                p++;
            } else if (*p == '"') {
                in_string = 0;
            }
            continue;
        }

        switch (*p) {
        case '"':
            /* A key is a string opened at depth 1 whose next non-space
             * character is ':'. */
            if (depth == 1 && !strncmp(p + 1, key, key_len) &&
                p[1 + key_len] == '"') {
                const char *q = p + 2 + key_len;
                while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r')
                    q++;
                if (*q == ':') {
                    q++;
                    while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r')
                        q++;
                    return q;
                }
            }
            in_string = 1;
            break;
        case '{':
        case '[':
            depth++;
            break;
        case '}':
        case ']':
            depth--;
            break;
        }
    }

    return NULL;
}

/* Copy a JSON string value (dst := contents between the quotes). Returns 1 on
 * success. @p val must point at the opening quote. */
static int c2pa_copy_string(const char *val, char *dst, size_t dst_size)
{
    const char *end;
    size_t len;

    if (*val != '"')
        return 0;
    val++;
    end = strchr(val, '"');
    if (!end)
        return 0;

    len = end - val;
    if (len >= dst_size)
        len = dst_size - 1;
    memcpy(dst, val, len);
    dst[len] = '\0';
    return 1;
}

/*
 * Return the raw span [start, end) of the value that follows @p val, which
 * must point at the first character of an object or array value. Used to bound
 * a substring search to the authoritative validation-results section rather
 * than the whole document.
 */
static const char *c2pa_value_end(const char *val)
{
    int depth = 0;
    int in_string = 0;
    char open = *val;

    if (open != '{' && open != '[')
        return NULL;

    for (const char *p = val; *p; p++) {
        if (in_string) {
            if (*p == '\\' && p[1]) {
                p++;
            } else if (*p == '"') {
                in_string = 0;
            }
            continue;
        }
        if (*p == '"') {
            in_string = 1;
        } else if (*p == '{' || *p == '[') {
            depth++;
        } else if (*p == '}' || *p == ']') {
            if (!--depth)
                return p + 1;
        }
    }

    return NULL;
}

/*
 * Classify a reader report into an FFC2PAState.
 *
 * The authoritative verdict is the top-level "validation_state". libc2pa
 * reports "Trusted" when the signing certificate chains to a configured trust
 * anchor and "Valid" when the manifest verifies but trust was not established;
 * both mean the signature and hard binding are intact, so both map to VALID.
 * The c2pa-rs test certificate is structurally valid but not in a trust list,
 * so a signed test asset reports "Valid" with a "signingCredential.untrusted"
 * entry in its validation results; that combination is expected in development
 * and is classified VALID_UNTRUSTED.
 */
static enum FFC2PAState c2pa_classify(const char *json)
{
    const char *val, *results, *results_end;
    char state[16];

    if (!json)
        return FF_C2PA_STATE_ERROR;

    val = c2pa_top_level_value(json, "validation_state");
    if (!val || !c2pa_copy_string(val, state, sizeof(state)))
        return FF_C2PA_STATE_ERROR;

    if (!strcmp(state, "Invalid"))
        return FF_C2PA_STATE_INVALID;
    if (!strcmp(state, "Trusted"))
        return FF_C2PA_STATE_VALID;
    if (strcmp(state, "Valid"))
        return FF_C2PA_STATE_ERROR;

    /* Scope the untrusted check to the reader's own validation_results so a
     * value embedded inside the manifest cannot inject the signal. */
    results = c2pa_top_level_value(json, "validation_results");
    if (results && (results_end = c2pa_value_end(results))) {
        const char *hit = av_strnstr(results, "signingCredential.untrusted",
                                     results_end - results);
        if (hit)
            return FF_C2PA_STATE_VALID_UNTRUSTED;
    }

    return FF_C2PA_STATE_VALID;
}

/*
 * Enforce the pinned libc2pa version. The C API is 0.x and changes across
 * releases, so only the complete version string from the supported FFI shim
 * and underlying SDK is accepted.
 */
int ff_c2pa_version_supported(const char *version)
{
    return version && !strcmp(version, FF_C2PA_EXPECTED_VERSION_STRING);
}

/* Log and consume libc2pa's thread-local error string, if any. */
static void c2pa_log_error(void *logctx, int level)
{
    char *err = c2pa_error();
    if (err) {
        if (err[0])
            av_log(logctx, level, "libc2pa: %s\n", err);
        c2pa_free(err);
    }
}

/*
 * Build a context from @settings, which is consumed. Returns NULL on failure.
 */
static struct C2paContext *c2pa_context_with_settings(struct C2paSettings *settings)
{
    struct C2paContextBuilder *builder;

    builder = c2pa_context_builder_new();
    if (!builder) {
        c2pa_free(settings);
        return NULL;
    }

    if (c2pa_context_builder_set_settings(builder, settings) < 0) {
        c2pa_free(settings);
        c2pa_free(builder);
        return NULL;
    }
    c2pa_free(settings);

    /* Consumes the builder. */
    return c2pa_context_builder_build(builder);
}

/*
 * Settings shared by verification and signing.
 *
 * All network access is disabled: this feature reads an embedded manifest, and
 * libc2pa's defaults would otherwise follow asset-supplied URLs using its own
 * HTTP client, outside FFmpeg's protocol whitelist and I/O policy. CAWG
 * identity decoding is disabled separately because the supported SDK warns
 * that its did:web resolver may not honour the host restriction. Returns NULL
 * on failure.
 */
static struct C2paSettings *c2pa_locked_settings(void *logctx)
{
    struct C2paSettings *settings = c2pa_settings_new();

    if (!settings) {
        c2pa_log_error(logctx, AV_LOG_WARNING);
        return NULL;
    }

    if (c2pa_settings_set_value(settings, "verify.remote_manifest_fetch",
                                "false") < 0 ||
        c2pa_settings_set_value(settings, "core.allowed_network_hosts",
                                "[]") < 0 ||
        c2pa_settings_set_value(settings, "core.decode_identity_assertions",
                                "false") < 0) {
        c2pa_log_error(logctx, AV_LOG_WARNING);
        c2pa_free(settings);
        return NULL;
    }

    return settings;
}

/*
 * Build the libc2pa context used to verify an embedded manifest. Returns NULL
 * on failure.
 */
static struct C2paContext *c2pa_build_context(void *logctx)
{
    struct C2paSettings *settings;
    struct C2paContext *context;

    settings = c2pa_locked_settings(logctx);
    if (!settings)
        return NULL;

    context = c2pa_context_with_settings(settings);
    if (!context)
        c2pa_log_error(logctx, AV_LOG_WARNING);

    return context;
}

/* Refuse an unexpected libc2pa version: the 0.x C API changes across
 * releases. */
static int c2pa_check_version(void *logctx)
{
    char *version = c2pa_version();

    if (!version || !ff_c2pa_version_supported(version)) {
        av_log(logctx, AV_LOG_WARNING,
               "libc2pa version \"%s\" is not the supported %s\n",
               version ? version : "(unknown)", FF_C2PA_EXPECTED_VERSION);
        if (version)
            c2pa_free(version);
        return AVERROR_EXTERNAL;
    }
    c2pa_free(version);

    return 0;
}

int ff_c2pa_verify(void *logctx, AVIOContext *asset, FFC2PAResult *out)
{
    struct C2paContext *context = NULL;
    struct C2paReader *reader = NULL;
    struct C2paStream *stream = NULL;
    C2PAIOContext io = { .pb = asset };
    char *json = NULL;
    int ret = 0;

    out->state = FF_C2PA_STATE_ERROR;
    out->summary_json = NULL;

    if (!asset)
        return AVERROR(EINVAL);

    /* Refuse an unexpected version rather than risk misreading a report from
     * an unsupported ABI. */
    if ((ret = c2pa_check_version(logctx)) < 0)
        return ret;

    context = c2pa_build_context(logctx);
    if (!context) {
        ret = AVERROR_EXTERNAL;
        goto fail;
    }

    reader = c2pa_reader_from_context(context);
    if (!reader) {
        c2pa_log_error(logctx, AV_LOG_WARNING);
        ret = AVERROR_EXTERNAL;
        goto fail;
    }

    stream = c2pa_create_stream((struct StreamContext *)&io,
                                c2pa_io_read, c2pa_io_seek, NULL, NULL);
    if (!stream) {
        c2pa_log_error(logctx, AV_LOG_WARNING);
        ret = AVERROR_EXTERNAL;
        goto fail;
    }

    /* Consumes reader and returns a configured one. libc2pa reads the manifest
     * store from the asset stream and selects the active manifest itself. On
     * failure the passed reader is consumed, so clear it either way. */
    reader = c2pa_reader_with_stream(reader, FF_C2PA_MIME, stream);
    if (!reader) {
        c2pa_log_error(logctx, AV_LOG_WARNING);
        ret = AVERROR_INVALIDDATA;
        goto fail;
    }

    json = c2pa_reader_json(reader);
    if (!json) {
        c2pa_log_error(logctx, AV_LOG_WARNING);
        ret = AVERROR_EXTERNAL;
        goto fail;
    }

    /* An I/O failure while the asset was being read makes the report
     * meaningless: bytes that could not be read are indistinguishable from
     * bytes that do not match, so report the failure instead of a verdict. */
    if (io.error) {
        av_log(logctx, AV_LOG_WARNING,
               "Could not read the asset for C2PA verification\n");
        ret = io.error;
        goto fail;
    }

    out->state = c2pa_classify(json);
    out->summary_json = av_strdup(json);
    if (!out->summary_json) {
        out->state = FF_C2PA_STATE_ERROR;
        ret = AVERROR(ENOMEM);
    }

fail:
    if (json)
        c2pa_free(json);
    if (reader)
        c2pa_free(reader);
    if (stream)
        c2pa_release_stream(stream);
    if (context)
        c2pa_free(context);

    return ret;
}

void ff_c2pa_result_free(FFC2PAResult *res)
{
    if (!res)
        return;
    av_freep(&res->summary_json);
    res->state = FF_C2PA_STATE_ERROR;
}

struct FFC2PASigner {
    struct C2paContext *context;
    struct C2paBuilder *builder;
    char *format;
    int64_t placeholder_size;
};

/* Append @p str to @p bp as a JSON string literal. */
static void c2pa_bprint_json_string(AVBPrint *bp, const char *str)
{
    av_bprint_chars(bp, '"', 1);
    for (const unsigned char *p = (const unsigned char *)str; *p; p++) {
        if (*p == '"' || *p == '\\')
            av_bprintf(bp, "\\%c", *p);
        else if (*p < 0x20)
            av_bprintf(bp, "\\u%04x", *p);
        else
            av_bprint_chars(bp, *p, 1);
    }
    av_bprint_chars(bp, '"', 1);
}

/* Return an av_malloc()ed JSON document, or NULL on allocation failure. */
static char *c2pa_bprint_finish(AVBPrint *bp)
{
    char *str;

    if (!av_bprint_is_complete(bp) || av_bprint_finalize(bp, &str) < 0) {
        av_bprint_finalize(bp, NULL);
        return NULL;
    }
    return str;
}

static char *c2pa_manifest_definition(const FFC2PASignParams *params)
{
    AVBPrint bp;

    av_bprint_init(&bp, 0, AV_BPRINT_SIZE_UNLIMITED);
    av_bprintf(&bp, "{\"claim_generator_info\":[{\"name\":\"FFmpeg\","
                    "\"version\":\"" AV_STRINGIFY(LIBAVFORMAT_VERSION) "\"}],"
                    "\"format\":");
    c2pa_bprint_json_string(&bp, params->format);
    if (params->title) {
        av_bprintf(&bp, ",\"title\":");
        c2pa_bprint_json_string(&bp, params->title);
    }
    av_bprintf(&bp, "}");

    return c2pa_bprint_finish(&bp);
}

static char *c2pa_ingredient_definition(const FFC2PASignParams *params)
{
    AVBPrint bp;

    av_bprint_init(&bp, 0, AV_BPRINT_SIZE_UNLIMITED);
    av_bprintf(&bp, "{\"relationship\":\"parentOf\"");
    if (params->ingredient_title) {
        av_bprintf(&bp, ",\"title\":");
        c2pa_bprint_json_string(&bp, params->ingredient_title);
    }
    av_bprintf(&bp, "}");

    return c2pa_bprint_finish(&bp);
}

static char *c2pa_action_definition(const FFC2PASignParams *params)
{
    AVBPrint bp;

    av_bprint_init(&bp, 0, AV_BPRINT_SIZE_UNLIMITED);
    av_bprintf(&bp, "{\"action\":");
    c2pa_bprint_json_string(&bp, params->action);
    av_bprintf(&bp, "}");

    return c2pa_bprint_finish(&bp);
}

/* Copy libc2pa-owned bytes into an av_malloc()ed buffer and free them. */
static int c2pa_take_bytes(const unsigned char *src, int64_t len,
                           uint8_t **out, int *size)
{
    int ret = 0;

    *out = NULL;
    *size = 0;
    if (len <= 0 || len > INT_MAX) {
        ret = AVERROR_EXTERNAL;
    } else if (!(*out = av_memdup(src, len))) {
        ret = AVERROR(ENOMEM);
    } else {
        *size = len;
    }
    if (src)
        c2pa_free(src);

    return ret;
}

int ff_c2pa_sign_init(void *logctx, FFC2PASigner **out,
                      const FFC2PASignParams *params, AVIOContext *ingredient,
                      uint8_t **placeholder, int *size)
{
    struct C2paSettings *settings = NULL;
    struct C2paContextBuilder *ctx_builder = NULL;
    struct C2paSigner *c2pa_signer;
    struct C2paStream *stream = NULL;
    C2PAIOContext io = { .pb = ingredient };
    C2paSignerInfo info = {
        .alg         = params->alg,
        .sign_cert   = params->cert_pem,
        .private_key = params->key_pem,
    };
    const unsigned char *bytes = NULL;
    char *manifest_json = NULL, *ingredient_json = NULL, *action_json = NULL;
    FFC2PASigner *signer;
    int64_t len;
    int ret;

    *out = NULL;
    *placeholder = NULL;
    *size = 0;

    if ((ret = c2pa_check_version(logctx)) < 0)
        return ret;

    signer = av_mallocz(sizeof(*signer));
    if (!signer)
        return AVERROR(ENOMEM);
    signer->format = av_strdup(params->format);
    manifest_json   = c2pa_manifest_definition(params);
    ingredient_json = c2pa_ingredient_definition(params);
    action_json     = c2pa_action_definition(params);
    if (!signer->format || !manifest_json || !ingredient_json || !action_json) {
        ret = AVERROR(ENOMEM);
        goto fail;
    }

    ret = AVERROR_EXTERNAL;
    settings = c2pa_locked_settings(logctx);
    if (!settings)
        goto fail;
    /* Video thumbnails are not supported by the SDK's thumbnail generator. */
    if (c2pa_settings_set_value(settings, "builder.thumbnail.enabled",
                                "false") < 0) {
        c2pa_log_error(logctx, AV_LOG_ERROR);
        goto fail;
    }

    c2pa_signer = c2pa_signer_from_info(&info);
    if (!c2pa_signer) {
        c2pa_log_error(logctx, AV_LOG_ERROR);
        goto fail;
    }

    ctx_builder = c2pa_context_builder_new();
    if (!ctx_builder) {
        c2pa_free(c2pa_signer);
        c2pa_log_error(logctx, AV_LOG_ERROR);
        goto fail;
    }
    /* Consumes the signer. */
    if (c2pa_context_builder_set_signer(ctx_builder, c2pa_signer) < 0 ||
        c2pa_context_builder_set_settings(ctx_builder, settings) < 0) {
        c2pa_log_error(logctx, AV_LOG_ERROR);
        goto fail;
    }
    /* Consumes the context builder. */
    signer->context = c2pa_context_builder_build(ctx_builder);
    ctx_builder = NULL;
    if (!signer->context) {
        c2pa_log_error(logctx, AV_LOG_ERROR);
        goto fail;
    }

    signer->builder = c2pa_builder_from_context(signer->context);
    if (signer->builder)
        /* Consumes the builder and returns a configured one. */
        signer->builder = c2pa_builder_with_definition(signer->builder,
                                                       manifest_json);
    if (!signer->builder ||
        c2pa_builder_set_intent(signer->builder, Edit, Empty) < 0) {
        c2pa_log_error(logctx, AV_LOG_ERROR);
        goto fail;
    }

    stream = c2pa_create_stream((struct StreamContext *)&io,
                                c2pa_io_read, c2pa_io_seek, NULL, NULL);
    if (!stream) {
        c2pa_log_error(logctx, AV_LOG_ERROR);
        goto fail;
    }
    if (c2pa_builder_add_ingredient_from_stream(signer->builder, ingredient_json,
                                                params->ingredient_format,
                                                stream) < 0 || io.error) {
        c2pa_log_error(logctx, AV_LOG_ERROR);
        if (io.error)
            ret = io.error;
        goto fail;
    }
    if (c2pa_builder_add_action(signer->builder, action_json) < 0) {
        c2pa_log_error(logctx, AV_LOG_ERROR);
        goto fail;
    }

    len = c2pa_builder_placeholder(signer->builder, signer->format, &bytes);
    if (len < 0) {
        c2pa_log_error(logctx, AV_LOG_ERROR);
        goto fail;
    }
    if ((ret = c2pa_take_bytes(bytes, len, placeholder, size)) < 0)
        goto fail;
    signer->placeholder_size = len;

    *out = signer;
    ret = 0;

fail:
    if (ret < 0)
        ff_c2pa_sign_free(&signer);
    if (stream)
        c2pa_release_stream(stream);
    if (ctx_builder)
        c2pa_free(ctx_builder);
    if (settings)
        c2pa_free(settings);
    av_free(manifest_json);
    av_free(ingredient_json);
    av_free(action_json);

    return ret;
}

int ff_c2pa_sign_finish(void *logctx, FFC2PASigner *signer, AVIOContext *asset,
                        uint8_t **manifest, int *size)
{
    struct C2paStream *stream;
    C2PAIOContext io = { .pb = asset };
    const unsigned char *bytes = NULL;
    int64_t len;
    int ret;

    *manifest = NULL;
    *size = 0;

    stream = c2pa_create_stream((struct StreamContext *)&io,
                                c2pa_io_read, c2pa_io_seek, NULL, NULL);
    if (!stream) {
        c2pa_log_error(logctx, AV_LOG_ERROR);
        return AVERROR_EXTERNAL;
    }
    ret = c2pa_builder_update_hash_from_stream(signer->builder, signer->format,
                                               stream);
    c2pa_release_stream(stream);
    if (io.error)
        return io.error;
    if (ret < 0) {
        c2pa_log_error(logctx, AV_LOG_ERROR);
        return AVERROR_EXTERNAL;
    }

    len = c2pa_builder_sign_embeddable(signer->builder, signer->format, &bytes);
    if (len < 0) {
        c2pa_log_error(logctx, AV_LOG_ERROR);
        return AVERROR_EXTERNAL;
    }
    /* The box is patched in place, so it must not change size. */
    if (len != signer->placeholder_size) {
        c2pa_free(bytes);
        av_log(logctx, AV_LOG_ERROR,
               "Signed C2PA manifest is %"PRId64" bytes, expected %"PRId64"\n",
               len, signer->placeholder_size);
        return AVERROR_EXTERNAL;
    }

    return c2pa_take_bytes(bytes, len, manifest, size);
}

void ff_c2pa_sign_free(FFC2PASigner **psigner)
{
    FFC2PASigner *signer = *psigner;

    if (!signer)
        return;
    if (signer->builder)
        c2pa_free(signer->builder);
    if (signer->context)
        c2pa_free(signer->context);
    av_free(signer->format);
    av_freep(psigner);
}
