# decayfmt

[![CI](https://github.com/aravpanwar/decayfmt/actions/workflows/ci.yml/badge.svg)](https://github.com/aravpanwar/decayfmt/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/decayfmt.svg)](https://crates.io/crates/decayfmt)

A decayfmt file gets a little worse every time you run `decayfmt open` on it.
The command saves the damage before showing you what’s left. It works with
images, text, and audio.

![The same image decaying at four different rates](assets/decay-grid.gif)

## Install

If you have Rust installed, run `cargo install decayfmt`. You can also download
the executable for your platform from the [releases page](https://github.com/aravpanwar/decayfmt/releases)
and put it on your PATH.

To build from source, run `cargo build --release`. The executable is at
`target/release/decayfmt` (`decayfmt.exe` on Windows).

The Windows release requires Windows 10 or later. The macOS binary is
unsigned. If Gatekeeper blocks it, try right-clicking the binary and choosing
Open, or clear its quarantine flag with `xattr -d com.apple.quarantine decayfmt`.

## Try it

```sh
echo "this sentence is about to start dying" > note.txt
decayfmt encode --input note.txt --output note.tdcy8
decayfmt open note.tdcy8
```

Run the last command a few more times to see what happens to the sentence.
Try `note.tdcy1` as the output name to make it last longer.

In Windows PowerShell 5.1, `>` writes UTF-16. To create the sample text file
there, use `Set-Content note.txt "this sentence is about to start dying"`.

## Watch it decay

The grid above shows the same image opened the same number of times at `x=1`,
`x=3`, `x=8`, and `x=15`. Here’s the original and what it looks like after one
and three opens at two different settings.

![Original image](assets/original.png)

| Setting | After 1 open | After 3 opens |
| --- | --- | --- |
| `x=3` | ![x3 after one open](assets/x3-after-1.png) | ![x3 after three opens](assets/x3-after-3.png) |
| `x=10` | ![x10 after one open](assets/x10-after-1.png) | ![x10 after three opens](assets/x10-after-3.png) |

Here’s a text file at `x=1`.

```text
original : This sentence is dying, and every time you read it you kill it a little more.
 open 1  : This sgntence is d+ingd !nd every time you re&p it P~u kiKl it a little more}
 open 3  : This sgfxFn0e is d+ingd 3D6 every tibe you re&" it P~u kiKl it a 1ittl> m1re}
 open 6  : TIbm sgf}Fn0e ts d+iqgd yD6 ev*ry tibe you re&" )t Pnu kiKB )t aC1it"l> m1^e}
 open 9  : T/Sm sgf}Fk0- ts d|iqgd HD6 e@*rV tiFe you re&" )t Pnu kiKB )tpaC1it"lYMm1^>}
 open 12 : h/Sm hgf}Nk0-'ts?K|iqgd HD6 e@`~V}t&Fe y%u re&" )2 Pnu kiKB )6UaC1it1lYMm1]b!
```

## Usage

### Encode

Pick the format and decay rate in the output name. `x` is a positive whole
number. The higher it is, the more damage each open can do.

| Source | Extension | Example |
| --- | --- | --- |
| Image | `.idcy<x>` | `photo.idcy3` |
| Text | `.tdcy<x>` | `note.tdcy7` |
| Audio | `.adcy<x>` | `song.adcy5` |

```sh
decayfmt encode --input photo.png --output photo.idcy3
decayfmt encode --input note.txt  --output note.tdcy7
decayfmt encode --input song.mp3  --output song.adcy5
```

Encoding writes a clean payload and leaves the source alone. Choose a separate
output file. `encode` rejects invalid extensions and paths that point to the
source, including through a hard link.

Images are stored as raw RGBA pixels. Text sources must be valid UTF-8. Audio
sources can be WAV, FLAC, MP3, or Ogg Vorbis. They’re stored as 16-bit PCM, so
the output can be much larger than a compressed source.

### Open

```sh
decayfmt open photo.idcy3
decayfmt open note.tdcy7
decayfmt open song.adcy5
```

Images and audio open in your default viewer or player. Text goes to standard
output. When standard output is redirected or there’s no terminal, decayfmt
also tries to open the result in your default text editor.

You can rename `note.tdcy7` to `note.tdcy1` to slow down the next open. The file
type prefix needs to match the type recorded in the header.

## What happens to the file

- `open` checks the header and image or audio payload before changing the file.
  It needs write access, even if you only want to see what the file looks like.
- The header and file length stay the same. Decay only affects the payload.
  An exclusive lock gives each concurrent open its own turn to change the file.
- If the viewer fails to launch, decay has already been written to disk.
- The format stores no read counter, timestamp, or open history.

The viewer reads a temp copy. The next `encode` or `open` tries to clear old
copies. The latest copy can stick around until you run another command, or
longer if a viewer still has it open.

## How decay works

On each open, the chance of selecting an eligible byte or sample is
`p = 1 - exp(-x / 10)`. That’s about 9.5% at `x=1`, 39% at `x=5`, and 63% at
`x=10`. The random generator is seeded from the operating system.

- **Images.** Selected red, green, and blue bytes get random values.
  Alpha stays intact, so transparent areas keep their original opacity.
- **Text.** Selected bytes become printable ASCII, including spaces. This
  can break UTF-8. Invalid sequences display as `�`.
- **Audio.** Decayfmt adds a random offset to selected 16-bit samples and
  clamps the result to the sample range. A higher `x` lets each sample move
  farther. Random byte changes would cause full-scale clicks even at a low `x`;
  bounded offsets keep low settings quiet. The clip keeps its duration, sample
  rate, and channel count.

## FAQ

A video sent a lot of people here at once, so here are the questions I keep getting.

**Does the file corrupt itself?**

You have to run `decayfmt open`. Viewing or copying the file with another
program leaves it alone. There’s no background process watching for opens.

**Can I get a decayed file back?**

You need a copy from before the open. Decayfmt can’t undo decay.

**Is this DRM? Could a company use it to make you re-buy games?**

Anyone can copy the file first or edit it with a hex editor. Opening one copy
with decayfmt only changes that copy. It also offers no guarantee of secure
erasure.

**Why does it exist?**

Mostly for fun. I liked the idea of a file you could use up, like a print left in the sun.

## Use it from Rust

```rust
use decayfmt::corrupt::corrupt;
use decayfmt::format::FileType;

let mut data = b"the quick brown fox jumps over the lazy dog".to_vec();
corrupt(&mut data, FileType::Text, 1.0);
```

To work with files, use `decayfmt::encode::encode_file` to encode a source and
`decayfmt::open::decay_in_place` to open it without launching a viewer.

Version 0.2.1 of the old `decayfmt-py` package is still available on
[PyPI](https://pypi.org/project/decayfmt-py/). It reads files written by
decayfmt 0.2.

## Benchmarks

The update batched random draws, split decay across threads, and wrote the
header and payload separately during encoding. The numbers below compare
release builds before and after the update on an Apple silicon Mac with 10
logical cores. `cargo bench --bench corrupt` used 64 MiB payloads.
`cargo bench --bench encode` used 16 MiB of text or raw image data.

| Scenario | Before | After | Speedup |
| --- | ---: | ---: | ---: |
| Text decay, `x=1` | 142 MiB/s | 1,366 MiB/s | 9.6x |
| Text decay, `x=10` | 86 MiB/s | 754 MiB/s | 8.8x |
| Image decay, `x=1` | 187 MiB/s | 1,421 MiB/s | 7.6x |
| Image decay, `x=10` | 116 MiB/s | 950 MiB/s | 8.2x |
| Encode 16 MiB image | 33.2 ms | 32.3 ms | ~1x |
| Encode 16 MiB text | 7.9 ms | 3.9 ms | 2.0x |

Image encoding changed little. Both versions still spend most of their time
decoding the PNG and writing the output. The decay tests check that the 16-bit
probability threshold stays within `1/65536` of the formula above.

## License

[MIT](LICENSE)

Featured in [This Week in Rust #660](https://this-week-in-rust.org/blog/2026/07/15/this-week-in-rust-660/).
[HN discussion](https://news.ycombinator.com/item?id=49390206).
