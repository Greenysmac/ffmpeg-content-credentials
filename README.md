# FFmpeg with C2PA Content Credentials (experimental)

This is a patch series for FFmpeg that adds optional support for C2PA Content Credentials in MP4 and MOV files. C2PA is a published standard for a signed record, stored inside a media file, that says where the file came from and what was done to it. Built with `--enable-libc2pa`, FFmpeg can do two things it can't do today: read and check a file's credential (ffprobe reports whether it is valid, invalid or absent), and sign its own output. Without the build flag none of the code is compiled in, and with it both halves stay off until the user asks.

The signing half exists because any conversion breaks the original credential. The credential's hash covers the whole file, so even a stream copy that keeps every picture byte invalidates it, and today FFmpeg drops it without a word. With this series the MP4/MOV muxer writes a new credential signed with the user's own certificate, records whether the output was transcoded or only repackaged, and carries the source file's credential inside it as the parent. A validator can then follow the chain from the converted file back to the original. The code calls the C2PA project's own library through its C interface, makes no network requests, and is 12 commits on current FFmpeg master with 14 tests.

## Status

Experimental. It has not been submitted to FFmpeg. The work is on the `c2pa` branch, on top of FFmpeg master `fd87ea0c4c` (November 2026). It has been built and tested on macOS (arm64) and Linux (x86-64, Ubuntu 24.04). The branch is rebased onto FFmpeg master about once a week, which rewrites its history; a dated tag marks each week's state.

This is a personal fork. It is not part of the FFmpeg project and has not been reviewed by it.

## How this was made

This code was written with AI tools. Since the project is about provenance, here is the record. Most of the code, the tests and the review came from Anthropic's Claude models, predominantly Fable and Opus at high and very high reasoning effort, run through Kiro and Claude Code. OpenAI's ChatGPT was used for adversarial review passes. Jeff Greenberg directed the work, approved each phase against written test evidence, and is responsible for it.

## Build

You need a Rust toolchain and the C2PA library's C interface, release `c2pa-c-ffi-v0.90.16` from https://github.com/contentauth/c2pa-rs. Build that first with `C2PA_HEADER_DIR` set to its `target/release` folder, so `c2pa.h` lands next to `libc2pa_c` (recent Rust toolchains otherwise put the header one folder deeper):

```
C2PA_HEADER_DIR=$PWD/target/release cargo build --release -p c2pa-c-ffi
```

Then configure FFmpeg with:

```
./configure --enable-libc2pa \
  --extra-cflags=-I/path/to/c2pa-rs/target/release \
  --extra-ldflags=-L/path/to/c2pa-rs/target/release
```

On Linux, set `LD_LIBRARY_PATH` to that same folder when running `ffmpeg` and `ffprobe`, or install the library system-wide.

## Use

Read and check a credential:

```
ffprobe -export_c2pa 1 -show_entries stream_side_data input.mp4
```

Sign the output, carrying the source's credential as the parent:

```
ffmpeg -i input.mp4 -c copy \
  -c2pa_sign_cert cert.pem -c2pa_sign_key key.pem \
  -c2pa_ingredient input.mp4 -c2pa_action c2pa.repackaged output.mp4
```

For a re-encode, leave `-c2pa_action` at its default, `c2pa.transcoded`.

The c2pa-rs repository ships a sample certificate and key for testing (`cli/sample/es256_certs.pem` and `es256_private.key`). Files signed with them read "valid, untrusted" in every validator, because the sample signer is on no trust list. That is expected.

## Limits

- MP4 and MOV only. Fragmented output and pipes are refused with an error.
- The user names the source file (`-c2pa_ingredient`) and, for a stream copy, the action. The muxer can't tell either on its own.
- Signatures are not timestamped, since the code makes no network requests.
- Not tested: a camera-signed file, files over 4 GB, a trusted signing certificate, Windows.
- With `-export_c2pa 1` and no signing options, ffmpeg's output listing still shows the input's credential line. The file written has no credential, and a warning says so.

The rest of this file is FFmpeg's own README, unchanged.

# FFmpeg README

FFmpeg is a collection of libraries and tools to process multimedia content
such as audio, video, subtitles and related metadata.

## Libraries

* `libavcodec` provides implementation of a wider range of codecs.
* `libavformat` implements streaming protocols, container formats and basic I/O access.
* `libavutil` includes hashers, decompressors and miscellaneous utility functions.
* `libavfilter` provides means to alter decoded audio and video through a directed graph of connected filters.
* `libavdevice` provides an abstraction to access capture and playback devices.
* `libswresample` implements audio mixing and resampling routines.
* `libswscale` implements color conversion and scaling routines.

## Tools

* [ffmpeg](https://ffmpeg.org/ffmpeg.html) is a command line toolbox to
  manipulate, convert and stream multimedia content.
* [ffplay](https://ffmpeg.org/ffplay.html) is a minimalistic multimedia player.
* [ffprobe](https://ffmpeg.org/ffprobe.html) is a simple analysis tool to inspect
  multimedia content.
* Additional small tools such as `aviocat`, `ismindex` and `qt-faststart`.

## Documentation

The offline documentation is available in the **doc/** directory.

The online documentation is available in the main [website](https://ffmpeg.org)
and in the [wiki](https://trac.ffmpeg.org).

### Examples

Coding examples are available in the **doc/examples** directory.

## License

FFmpeg codebase is mainly LGPL-licensed with optional components licensed under
GPL. Please refer to the LICENSE file for detailed information.

## Contributing

Patches should be submitted to [Forgejo](https://code.ffmpeg.org/FFmpeg/FFmpeg/pulls) or the [ffmpeg-devel mailing list](https://lists.ffmpeg.org/mailman3/lists/ffmpeg-devel.ffmpeg.org/) using `git format-patch` or `git send-email`. Github pull requests should be avoided because they are not part of our review process and **will be ignored**.

See [https://ffmpeg.org/developer.html](https://ffmpeg.org/developer.html) for more information.
