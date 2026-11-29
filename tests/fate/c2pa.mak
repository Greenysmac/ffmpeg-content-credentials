# C2PA content credentials read/verify tests (mov/mp4 demuxer, libc2pa).
# The reported validation state is checked; c2pa_summary is intentionally not
# probed as it carries non-deterministic data (certificate serials, manifest
# URNs, timestamps). The error and decode cases confirm that a broken
# credential never damages the media: the file still demuxes to its packets.
#
# The probe tests require the mov demuxer, the H.264 decoder and the file
# protocol (via DEMDEC) plus libc2pa; the decode test additionally needs the
# framecrc muxer (via FRAMECRC). LIBC2PA is passed as an extra prerequisite so
# a reduced build does not select a test whose components are disabled.

FATE_C2PA-$(call DEMDEC, MOV, H264, LIBC2PA) += fate-c2pa-read-signed
fate-c2pa-read-signed: CMD = run ffprobe$(PROGSSUF)$(EXESUF) -export_c2pa 1 -show_entries stream_side_data=c2pa_present,c2pa_validation_state -select_streams v -v 0 -of default=nw=1 $(TARGET_SAMPLES)/c2pa/video-signed.mp4

FATE_C2PA-$(call DEMDEC, MOV, H264, LIBC2PA) += fate-c2pa-read-unsigned
fate-c2pa-read-unsigned: CMD = run ffprobe$(PROGSSUF)$(EXESUF) -export_c2pa 1 -show_entries stream_side_data=c2pa_present,c2pa_validation_state -select_streams v -v 0 -of default=nw=1 $(TARGET_SAMPLES)/c2pa/video-unsigned.mp4

FATE_C2PA-$(call DEMDEC, MOV, H264, LIBC2PA) += fate-c2pa-read-tampered
fate-c2pa-read-tampered: CMD = run ffprobe$(PROGSSUF)$(EXESUF) -export_c2pa 1 -show_entries stream_side_data=c2pa_present,c2pa_validation_state -select_streams v -v 0 -of default=nw=1 $(TARGET_SAMPLES)/c2pa/video-tampered.mp4

# A bogus top-level C2PA box on otherwise-intact media: the credential is
# reported as an error, not as valid/invalid.
FATE_C2PA-$(call DEMDEC, MOV, H264, LIBC2PA) += fate-c2pa-read-error
fate-c2pa-read-error: CMD = run ffprobe$(PROGSSUF)$(EXESUF) -export_c2pa 1 -show_entries stream_side_data=c2pa_present,c2pa_validation_state -select_streams v -v 0 -of default=nw=1 $(TARGET_SAMPLES)/c2pa/video-error.mp4

# A C2PA UUID nested inside moov is not a top-level store and must be ignored:
# no C2PA side data, and the media still demuxes.
FATE_C2PA-$(call DEMDEC, MOV, H264, LIBC2PA) += fate-c2pa-read-nested-decoy
fate-c2pa-read-nested-decoy: CMD = run ffprobe$(PROGSSUF)$(EXESUF) -export_c2pa 1 -show_entries stream_side_data=c2pa_present,c2pa_validation_state -select_streams v -v 0 -of default=nw=1 $(TARGET_SAMPLES)/c2pa/video-nested-decoy.mp4

# A pipe cannot be rewound, so the credential is reported without being
# verified. This exercises ffprobe's own side-data branch on a payload that
# carries a state and nothing else.
FATE_C2PA-$(call DEMDEC, MOV, H264, LIBC2PA PIPE_PROTOCOL) += fate-c2pa-read-pipe
fate-c2pa-read-pipe: CMD = cat $(SAMPLES)/c2pa/video-signed-faststart.mp4 | run ffprobe$(PROGSSUF)$(EXESUF) -export_c2pa 1 -show_entries stream_side_data=c2pa_present,c2pa_validation_state -select_streams v -v 0 -of default=nw=1 pipe:0

FATE_SAMPLES_FFPROBE += $(FATE_C2PA-yes)

# Signing on output: the source is recorded as the parent ingredient and the
# output must verify on its own. The C2PA test certificate is not in a trust
# list, so a correct result is valid_untrusted.
C2PA_SIGN = -c2pa_sign_cert $(TARGET_SAMPLES)/c2pa/es256_certs.pem \
            -c2pa_sign_key $(TARGET_SAMPLES)/c2pa/es256_private.key \
            -c2pa_ingredient $(TARGET_SAMPLES)/c2pa/video-signed.mp4

FATE_C2PA_SIGN-$(call DEMMUX, MOV, MP4, H264_DECODER LIBC2PA) += fate-c2pa-sign-copy
fate-c2pa-sign-copy: CMD = c2pa_sign $(TARGET_SAMPLES)/c2pa/video-signed.mp4 mp4 "-c copy $(C2PA_SIGN) -c2pa_action c2pa.repackaged"

FATE_C2PA_SIGN-$(call DEMMUX, MOV, MP4, H264_DECODER LIBC2PA) += fate-c2pa-sign-faststart
fate-c2pa-sign-faststart: CMD = c2pa_sign $(TARGET_SAMPLES)/c2pa/video-signed.mp4 mp4 "-c copy -movflags +faststart $(C2PA_SIGN) -c2pa_action c2pa.repackaged"

FATE_C2PA_SIGN-$(call DEMMUX, MOV, MOV, H264_DECODER LIBC2PA) += fate-c2pa-sign-mov
fate-c2pa-sign-mov: CMD = c2pa_sign $(TARGET_SAMPLES)/c2pa/video-signed.mp4 mov "-c copy $(C2PA_SIGN) -c2pa_action c2pa.repackaged"

FATE_C2PA_SIGN-$(call DEMMUX, MOV, MP4, H264_DECODER MPEG4_ENCODER MPEG4_DECODER LIBC2PA) += fate-c2pa-sign-transcode
fate-c2pa-sign-transcode: CMD = c2pa_sign $(TARGET_SAMPLES)/c2pa/video-signed.mp4 mp4 "-c:v mpeg4 $(C2PA_SIGN)"

# A tampered source can still be the parent: its failed binding is recorded in
# the ingredient, and the new manifest verifies against the new bytes.
FATE_C2PA_SIGN-$(call DEMMUX, MOV, MP4, H264_DECODER LIBC2PA) += fate-c2pa-sign-tampered
fate-c2pa-sign-tampered: CMD = c2pa_sign $(TARGET_SAMPLES)/c2pa/video-tampered.mp4 mp4 "-c copy -c2pa_sign_cert $(TARGET_SAMPLES)/c2pa/es256_certs.pem -c2pa_sign_key $(TARGET_SAMPLES)/c2pa/es256_private.key -c2pa_ingredient $(TARGET_SAMPLES)/c2pa/video-tampered.mp4 -c2pa_action c2pa.repackaged"

FATE_SAMPLES_FFMPEG += $(FATE_C2PA_SIGN-yes)

# The same bogus-box file must still demux to its ordinary packets, proving a
# broken credential does not corrupt media addressing (framecrc, not a probe).
FATE_C2PA_FFMPEG-$(call FRAMECRC, MOV, H264, LIBC2PA) += fate-c2pa-read-error-decode
fate-c2pa-read-error-decode: CMD = framecrc -export_c2pa 1 -i $(TARGET_SAMPLES)/c2pa/video-error.mp4 -c:v copy

FATE_SAMPLES_FFMPEG += $(FATE_C2PA_FFMPEG-yes)

# The wrapper's own entry points are internal to libavformat, so their unit
# coverage links the library objects instead of the installed library.
FATE_C2PA_LIBAVFORMAT-$(call ALLYES, LIBC2PA FILE_PROTOCOL) += fate-c2pa-wrapper
fate-c2pa-wrapper: libavformat/tests/c2pa$(EXESUF)
fate-c2pa-wrapper: CMD = run libavformat/tests/c2pa$(EXESUF) $(TARGET_SAMPLES)/c2pa/video-signed.mp4 $(TARGET_SAMPLES)/c2pa/video-cawg-did-web.mp4
fate-c2pa-wrapper: CMP = null

ifdef SAMPLES
FATE-$(CONFIG_AVFORMAT) += $(FATE_C2PA_LIBAVFORMAT-yes)
endif

fate-c2pa: $(FATE_C2PA-yes) $(FATE_C2PA_FFMPEG-yes) $(FATE_C2PA_SIGN-yes) $(FATE_C2PA_LIBAVFORMAT-yes)
