/*
 * Copyright (c) 2026 Jeff Greenberg
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

/**
 * Demuxer-level regressions for C2PA content credentials.
 *
 * Reading a credential must never change what the demuxer delivers: the packet
 * stream, the end-of-file result and the input's error state have to be the
 * same whether export_c2pa is set or not. The cases below drive that through a
 * custom AVIOContext that can refuse a seek, refuse a read, or exhaust memory
 * at a chosen point of the verification pass.
 *
 * Only public libavformat entry points are used, so the test links against the
 * installed library in both static and shared builds; libavformat/c2pa.h is
 * included for the side-data encoding, which is entirely compile time.
 */

#include <errno.h>
#include <stdio.h>

#include "libavutil/adler32.h"
#include "libavutil/mem.h"
#include "libavformat/avformat.h"
#include "libavformat/avio.h"
#include "libavformat/c2pa.h"

#define BUFFER_SIZE 4096

typedef struct CustomSource {
    FILE *f;
    int64_t size;
    int seekable;

    /* Injections apply while the header is being read and nowhere else, so
     * anything they cause belongs to the verification pass. */
    int active;
    int reads;

    int64_t fail_read_from; /* refuse a read starting at or past this offset */
    int read_failed;

    int64_t restore_offset; /* source position the demuxer expects on return */
    int fail_restore;
    int restore_failed;

    /* Return a position one past the requested restore, i.e. a nonexact but
     * nonnegative success, to prove the caller checks the exact value. */
    int nonexact_restore;
    int nonexact_restored;

    /* On the rewind to 0, physically move to move_to and then fail, to prove
     * a negative rewind is not assumed non-mutating. */
    int rewind_moves_then_fails;
    int64_t rewind_move_to;
    int rewind_moved;

    /* Fixed-block source: refuse a read larger than block_size and record the
     * largest oversized request seen. */
    int block_size;
    int oversize;

    int oom_at_rewind;      /* cap allocations at the rewind that starts it */
    int oom_at_restore;     /* cap allocations at the restoring seek */
    int oom_armed;
} CustomSource;

static int read_packet(void *opaque, uint8_t *buf, int buf_size)
{
    CustomSource *s = opaque;
    int64_t pos = ftell(s->f);
    size_t got;

    s->reads++;
    if (s->active && s->fail_read_from >= 0 && pos >= s->fail_read_from) {
        s->read_failed = 1;
        return AVERROR(EIO);
    }
    /* A fixed-block source never issues a read larger than its block: a
     * verification pass that asks for more is discarding the source's I/O
     * contract. */
    if (s->active && s->block_size && buf_size > s->block_size) {
        if (buf_size > s->oversize)
            s->oversize = buf_size;
        return AVERROR(EIO);
    }

    got = fread(buf, 1, buf_size, s->f);
    if (!got)
        return AVERROR_EOF;
    return got;
}

static int64_t seek_packet(void *opaque, int64_t offset, int whence)
{
    CustomSource *s = opaque;
    int64_t pos;

    if (whence == AVSEEK_SIZE)
        return s->size;
    if (!s->seekable)
        return AVERROR(ESPIPE);

    whence &= ~AVSEEK_FORCE;
    pos = ftell(s->f);
    /* Verification starts by rewinding from the demuxer's own position and
     * ends at end of file, so both ends identify each of its two seeks. */
    if (s->active && whence == SEEK_SET && !s->oom_armed) {
        if (s->oom_at_rewind && !offset && pos == s->restore_offset) {
            s->oom_armed = 1;
            av_max_alloc(1);
        } else if (s->oom_at_restore && pos == s->size &&
                   offset == s->restore_offset) {
            s->oom_armed = 1;
            av_max_alloc(1);
        }
    }
    /* The verification rewind moves off the demuxer's position but reports a
     * failure; the source is left moved, not where it was. */
    if (s->active && s->rewind_moves_then_fails && whence == SEEK_SET &&
        !offset && pos == s->restore_offset) {
        s->rewind_moved = 1;
        fseek(s->f, s->rewind_move_to, SEEK_SET);
        return AVERROR(EIO);
    }
    if (s->active && s->fail_restore && whence == SEEK_SET &&
        pos == s->size && offset == s->restore_offset) {
        s->restore_failed = 1;
        return AVERROR(EIO);
    }
    /* Restore to a position one byte past the request but report success, so a
     * caller that trusts a nonnegative return is left misaligned. */
    if (s->active && s->nonexact_restore && whence == SEEK_SET &&
        pos == s->size && offset == s->restore_offset) {
        s->nonexact_restored = 1;
        fseek(s->f, offset + 1, SEEK_SET);
        return offset + 1;
    }

    if (fseek(s->f, offset, whence))
        return AVERROR(errno ? errno : EIO);
    return ftell(s->f);
}

typedef struct Reader {
    CustomSource src;
    AVFormatContext *fmt;
    AVIOContext *pb;
} Reader;

static void reader_close(Reader *r)
{
    avformat_close_input(&r->fmt);
    if (r->pb) {
        /* avio may have replaced the buffer; free the current one. */
        av_freep(&r->pb->buffer);
        avio_context_free(&r->pb);
    }
    if (r->src.f)
        fclose(r->src.f);
    r->src.f = NULL;
}

/* Open @file through the custom source in r->src, whose injection fields the
 * caller has already set. r->src.fail_read_from is -1 unless set. */
static int reader_open(Reader *r, const char *file, int export_c2pa)
{
    AVDictionary *opts = NULL;
    uint8_t *buffer;
    int bufsize, ret;

    r->src.f = fopen(file, "rb");
    if (!r->src.f)
        return AVERROR(errno);
    if (fseek(r->src.f, 0, SEEK_END))
        return AVERROR(errno);
    r->src.size = ftell(r->src.f);
    rewind(r->src.f);
    r->src.active = 1;

    /* A fixed-block source configures its context with a matching buffer and
     * max_packet_size; everything else uses the ordinary buffer. */
    bufsize = r->src.block_size ? r->src.block_size : BUFFER_SIZE;
    buffer = av_malloc(bufsize);
    if (!buffer)
        return AVERROR(ENOMEM);
    r->pb = avio_alloc_context(buffer, bufsize, 0, &r->src,
                               read_packet, NULL, seek_packet);
    if (!r->pb) {
        av_free(buffer);
        return AVERROR(ENOMEM);
    }
    r->pb->seekable = r->src.seekable ? AVIO_SEEKABLE_NORMAL : 0;
    r->pb->max_packet_size = r->src.block_size;

    r->fmt = avformat_alloc_context();
    if (!r->fmt)
        return AVERROR(ENOMEM);
    r->fmt->pb = r->pb;
    if (export_c2pa)
        av_dict_set(&opts, "export_c2pa", "1", 0);

    ret = avformat_open_input(&r->fmt, NULL, NULL, &opts);
    av_dict_free(&opts);
    r->src.active = 0;
    av_max_alloc(INT_MAX);
    return ret;
}

/* Validation state of the attached C2PA side data, or -1 if there is none. */
static int reader_c2pa_state(const Reader *r)
{
    int i;

    for (i = 0; i < r->fmt->nb_streams; i++) {
        const AVCodecParameters *par = r->fmt->streams[i]->codecpar;
        const AVPacketSideData *sd = av_packet_side_data_get(par->coded_side_data,
                                                             par->nb_coded_side_data,
                                                             AV_PKT_DATA_C2PA);
        if (sd)
            return ff_c2pa_state_from_side_data(sd->data, sd->size);
    }
    return -1;
}

/* Drain the file, reporting the packet count, an Adler-32 over the packet
 * bytes and the result that ended it. The checksum makes a misaligned restore
 * detectable: the packet count can survive wrong bytes, the payload cannot. */
static int reader_drain(Reader *r, int64_t *count, unsigned long *adler, int *end)
{
    AVPacket *pkt = av_packet_alloc();
    unsigned long sum = 1;
    int ret;

    if (!pkt)
        return AVERROR(ENOMEM);
    *count = 0;
    if ((ret = avformat_find_stream_info(r->fmt, NULL)) < 0)
        goto end;
    while ((ret = av_read_frame(r->fmt, pkt)) >= 0) {
        (*count)++;
        sum = av_adler32_update(sum, pkt->data, pkt->size);
        av_packet_unref(pkt);
    }
    *end = ret;
    if (adler)
        *adler = sum;
    ret = 0;

end:
    av_packet_free(&pkt);
    return ret;
}

/* Packet count and Adler-32 of a plain seekable open, the reference the custom
 * source cases are held to. */
static int seekable_baseline(const char *file, int export_c2pa, int64_t *count,
                             unsigned long *adler)
{
    AVFormatContext *fmt = NULL;
    AVDictionary *opts = NULL;
    AVPacket *pkt = NULL;
    unsigned long sum = 1;
    int ret;

    if (export_c2pa)
        av_dict_set(&opts, "export_c2pa", "1", 0);
    ret = avformat_open_input(&fmt, file, NULL, &opts);
    av_dict_free(&opts);
    if (ret < 0)
        return ret;

    *count = 0;
    if ((ret = avformat_find_stream_info(fmt, NULL)) < 0)
        goto end;
    pkt = av_packet_alloc();
    if (!pkt) {
        ret = AVERROR(ENOMEM);
        goto end;
    }
    while ((ret = av_read_frame(fmt, pkt)) >= 0) {
        (*count)++;
        sum = av_adler32_update(sum, pkt->data, pkt->size);
        av_packet_unref(pkt);
    }
    if (ret == AVERROR_EOF)
        ret = 0;
    if (adler)
        *adler = sum;

end:
    av_packet_free(&pkt);
    avformat_close_input(&fmt);
    return ret;
}

/* A non-seekable input cannot be rewound, so verification is skipped. The
 * packets must be untouched and the detected credential must still be
 * reported, as an error state. */
static int check_non_seekable(const char *file, int64_t baseline,
                              unsigned long adler)
{
    Reader r = { .src = { .fail_read_from = -1, .restore_offset = -1 } };
    int64_t count = 0;
    unsigned long sum = 0;
    int end = 0, state, ret;

    ret = reader_open(&r, file, 1);
    if (ret < 0)
        goto end;
    state = reader_c2pa_state(&r);
    if (state != FF_C2PA_STATE_ERROR) {
        ret = AVERROR_BUG;
        goto end;
    }
    if ((ret = reader_drain(&r, &count, &sum, &end)) < 0)
        goto end;
    if (count != baseline || sum != adler || end != AVERROR_EOF)
        ret = AVERROR_BUG;

end:
    reader_close(&r);
    return ret;
}

/* Learn the source position the demuxer's buffered state expects at the end of
 * header parsing, and the file size, so the injections below can be aimed. */
static int probe_reference(const char *file, int64_t *source_pos, int64_t *size)
{
    Reader r = { .src = { .seekable = 1, .fail_read_from = -1,
                          .restore_offset = -1 } };
    int ret = reader_open(&r, file, 0);

    if (ret >= 0) {
        *source_pos = r.pb->pos;
        *size       = r.src.size;
    }
    reader_close(&r);
    return ret;
}

/* Losing the demuxer's position is an input failure, not a verdict: header
 * opening must fail with the error the source reported. */
static int check_restore_failure(const char *file, int64_t source_pos)
{
    Reader r = { .src = { .seekable = 1, .fail_read_from = -1,
                          .restore_offset = source_pos, .fail_restore = 1 } };
    int ret = reader_open(&r, file, 1);

    if (!r.src.restore_failed || ret != AVERROR(EIO))
        ret = AVERROR_BUG;
    else
        ret = 0;
    reader_close(&r);
    return ret;
}

/* A read that fails only while the manifest is being checked must stay inside
 * the verification pass: the credential is reported as an error and the file
 * still reads to its ordinary end of file. */
static int check_verification_read_error(const char *file, int64_t baseline,
                                         unsigned long adler, int64_t fail_from)
{
    Reader r = { .src = { .seekable = 1, .fail_read_from = fail_from,
                          .restore_offset = -1 } };
    int64_t count = 0;
    unsigned long sum = 0;
    int end = 0, ret;

    ret = reader_open(&r, file, 1);
    if (ret < 0)
        goto end;
    /* The injection must have happened, and only during verification. */
    if (!r.src.read_failed || r.pb->error) {
        ret = AVERROR_BUG;
        goto end;
    }
    if (reader_c2pa_state(&r) != FF_C2PA_STATE_ERROR) {
        ret = AVERROR_BUG;
        goto end;
    }
    if ((ret = reader_drain(&r, &count, &sum, &end)) < 0)
        goto end;
    if (count != baseline || sum != adler || end != AVERROR_EOF)
        ret = AVERROR_BUG;

end:
    reader_close(&r);
    return ret;
}

/* The report payload is the one allocation whose size the asset controls.
 * Failing it must fall back to the reserved error state, never to silence. */
static int check_report_alloc_failure(const char *file, int64_t baseline,
                                      unsigned long adler, int64_t source_pos)
{
    Reader r = { .src = { .seekable = 1, .fail_read_from = -1,
                          .restore_offset = source_pos, .oom_at_restore = 1 } };
    int64_t count = 0;
    unsigned long sum = 0;
    int end = 0, ret;

    ret = reader_open(&r, file, 1);
    if (ret < 0)
        goto end;
    if (!r.src.oom_armed || reader_c2pa_state(&r) != FF_C2PA_STATE_ERROR) {
        ret = AVERROR_BUG;
        goto end;
    }
    if ((ret = reader_drain(&r, &count, &sum, &end)) < 0)
        goto end;
    if (count != baseline || sum != adler || end != AVERROR_EOF)
        ret = AVERROR_BUG;

end:
    reader_close(&r);
    return ret;
}

/* Reserving the error state is a fixed-size allocation made before the
 * credential is verified. If it cannot be made the read fails with ENOMEM; it
 * never succeeds while hiding a detected credential. */
static int check_reserve_alloc_failure(const char *file, int64_t source_pos)
{
    Reader r = { .src = { .seekable = 1, .fail_read_from = -1,
                          .restore_offset = source_pos, .oom_at_rewind = 1 } };
    int ret = reader_open(&r, file, 1);

    if (!r.src.oom_armed)
        ret = AVERROR_BUG;
    else
        ret = ret == AVERROR(ENOMEM) ? 0 : AVERROR_BUG;
    reader_close(&r);
    return ret;
}

/* A restore that returns a nonnegative but wrong position must not be trusted:
 * the source is misaligned from the demuxer's buffered state, so header
 * opening fails with EIO rather than returning a poisoned demuxer. */
static int check_nonexact_restore(const char *file, int64_t source_pos)
{
    Reader r = { .src = { .seekable = 1, .fail_read_from = -1,
                          .restore_offset = source_pos, .nonexact_restore = 1 } };
    int ret = reader_open(&r, file, 1);

    if (!r.src.nonexact_restored || ret != AVERROR(EIO))
        ret = AVERROR_BUG;
    else
        ret = 0;
    reader_close(&r);
    return ret;
}

/* A rewind that moves the source before reporting failure has mutated it, so
 * the restore must still run. Here the restore succeeds exactly, so the
 * credential is a nonfatal error and the media reads unchanged. */
static int check_rewind_moves_then_fails(const char *file, int64_t baseline,
                                         unsigned long adler, int64_t source_pos)
{
    Reader r = { .src = { .seekable = 1, .fail_read_from = -1,
                          .restore_offset = source_pos,
                          .rewind_moves_then_fails = 1, .rewind_move_to = 1 } };
    int64_t count = 0;
    unsigned long sum = 0;
    int end = 0, ret;

    ret = reader_open(&r, file, 1);
    if (ret < 0)
        goto end;
    if (!r.src.rewind_moved ||
        reader_c2pa_state(&r) != FF_C2PA_STATE_ERROR) {
        ret = AVERROR_BUG;
        goto end;
    }
    if ((ret = reader_drain(&r, &count, &sum, &end)) < 0)
        goto end;
    if (count != baseline || sum != adler || end != AVERROR_EOF)
        ret = AVERROR_BUG;

end:
    reader_close(&r);
    return ret;
}

/* A fixed-block source never issues a read larger than its block. Verification
 * must honour that limit: no oversized request, the intact credential is
 * reported valid_untrusted, and the media reads exactly as the baseline. */
static int check_fixed_block(const char *file, int64_t baseline,
                             unsigned long adler)
{
    Reader r = { .src = { .seekable = 1, .fail_read_from = -1,
                          .restore_offset = -1, .block_size = 16384 } };
    int64_t count = 0;
    unsigned long sum = 0;
    int end = 0, ret;

    ret = reader_open(&r, file, 1);
    if (ret < 0)
        goto end;
    if (r.src.oversize || reader_c2pa_state(&r) != FF_C2PA_STATE_VALID_UNTRUSTED) {
        ret = AVERROR_BUG;
        goto end;
    }
    if ((ret = reader_drain(&r, &count, &sum, &end)) < 0)
        goto end;
    if (count != baseline || sum != adler || end != AVERROR_EOF)
        ret = AVERROR_BUG;

end:
    reader_close(&r);
    return ret;
}

int main(int argc, char **argv)
{
    int64_t baseline, source_pos = -1, size = 0;
    unsigned long adler = 0;
    int ret;

    if (argc != 2) {
        av_log(NULL, AV_LOG_ERROR, "Usage: %s <input file>\n", argv[0]);
        return 1;
    }

    if ((ret = seekable_baseline(argv[1], 0, &baseline, &adler)) < 0) {
        av_log(NULL, AV_LOG_ERROR, "seekable read failed: %s\n", av_err2str(ret));
        return 1;
    }

    if ((ret = probe_reference(argv[1], &source_pos, &size)) < 0) {
        av_log(NULL, AV_LOG_ERROR, "custom source read failed: %s\n",
               av_err2str(ret));
        return 1;
    }

    if ((ret = check_non_seekable(argv[1], baseline, adler)) < 0) {
        av_log(NULL, AV_LOG_ERROR,
               "non-seekable input did not read unchanged: %s\n", av_err2str(ret));
        return 1;
    }

    if ((ret = check_restore_failure(argv[1], source_pos)) < 0) {
        av_log(NULL, AV_LOG_ERROR,
               "failed restore did not abort header open: %s\n", av_err2str(ret));
        return 1;
    }

    if ((ret = check_nonexact_restore(argv[1], source_pos)) < 0) {
        av_log(NULL, AV_LOG_ERROR,
               "a nonexact restore did not abort header open: %s\n",
               av_err2str(ret));
        return 1;
    }

    if ((ret = check_rewind_moves_then_fails(argv[1], baseline, adler,
                                             source_pos)) < 0) {
        av_log(NULL, AV_LOG_ERROR,
               "a mutating failed rewind was not restored: %s\n", av_err2str(ret));
        return 1;
    }

    /* Half way in is past everything header parsing reads in this sample, so
     * only the verification reread can trigger the failure. */
    if ((ret = check_verification_read_error(argv[1], baseline, adler,
                                             size / 2)) < 0) {
        av_log(NULL, AV_LOG_ERROR,
               "a verification read error escaped into the demuxer: %s\n",
               av_err2str(ret));
        return 1;
    }

    if ((ret = check_fixed_block(argv[1], baseline, adler)) < 0) {
        av_log(NULL, AV_LOG_ERROR,
               "verification did not honour the source block size: %s\n",
               av_err2str(ret));
        return 1;
    }

    if ((ret = check_report_alloc_failure(argv[1], baseline, adler,
                                          source_pos)) < 0) {
        av_log(NULL, AV_LOG_ERROR,
               "a failed report allocation dropped the credential: %s\n",
               av_err2str(ret));
        return 1;
    }

    if ((ret = check_reserve_alloc_failure(argv[1], source_pos)) < 0) {
        av_log(NULL, AV_LOG_ERROR,
               "a failed side-data reservation was not reported: %s\n",
               av_err2str(ret));
        return 1;
    }

    printf("%"PRId64"\n", baseline);
    return 0;
}
