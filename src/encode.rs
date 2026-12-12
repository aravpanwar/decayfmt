//! Encode a source file into a decayfmt file.
//!
//! This module reads a source image, text, or audio file, builds the fixed header via
//! format.rs, and writes the header followed by the raw, uncorrupted payload. The
//! invariant it upholds is that encoding never corrupts: a freshly encoded file is
//! clean. Corruption only ever happens at open time, in open.rs. All file I/O for
//! the encode flow lives here.

use crate::error::DecayError;
use crate::format::{FileType, Header, AUDIO_BITS_PER_SAMPLE};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

/// Stands in for the source path in error messages when the source is a byte buffer
/// rather than a file.
const IN_MEMORY_SOURCE: &str = "<in-memory bytes>";

/// Decodes a source image's bytes into its pixel dimensions and a raw RGBA payload.
///
/// The image crate accepts any format it supports (PNG, JPEG, and others) and is
/// reduced here to raw RGBA, four bytes per pixel, which is exactly what the
/// decayfmt payload stores. The dimensions are returned alongside so the header can
/// record them; the payload is the pixel data only and does not encode its own size.
pub fn decode_image(source_bytes: &[u8], input: &Path) -> Result<(u32, u32, Vec<u8>), DecayError> {
    let decoded =
        image::load_from_memory(source_bytes).map_err(|error| DecayError::ImageDecode {
            context: format!("couldn't decode image '{}': {}", input.display(), error),
        })?;
    let rgba = decoded.to_rgba8();
    let (width, height) = rgba.dimensions();
    Ok((width, height, rgba.into_raw()))
}

/// Decodes a source audio file into its playback parameters and a raw PCM payload.
///
/// symphonia probes the container (WAV, FLAC, MP3, OGG) and decodes the first audio
/// track to interleaved signed 16-bit little-endian samples, which is what the decayfmt
/// payload stores. This mirrors how images are reduced to raw RGBA: the container is
/// stripped so corruption operates on samples rather than on compressed frames, where
/// damaging a single byte would break the codec instead of degrading the sound.
///
/// The sample rate and channel count are returned alongside so the header can record
/// them; the payload is sample data only and does not describe itself.
pub fn decode_audio(source_bytes: &[u8], input: &Path) -> Result<(u32, u8, Vec<u8>), DecayError> {
    use symphonia::core::codecs::audio::AudioDecoderOptions;
    use symphonia::core::formats::probe::Hint;
    use symphonia::core::formats::FormatOptions;
    use symphonia::core::io::MediaSourceStream;
    use symphonia::core::meta::MetadataOptions;

    let decode_error = |message: String| DecayError::AudioDecode {
        context: format!("couldn't decode audio '{}': {}", input.display(), message),
    };

    // symphonia reads from a seekable stream; the source is already in memory.
    let stream = MediaSourceStream::new(
        Box::new(std::io::Cursor::new(source_bytes.to_vec())),
        Default::default(),
    );

    // The extension is a hint only. If it is wrong or absent, symphonia still probes
    // the container by its magic bytes.
    let mut hint = Hint::new();
    if let Some(extension) = input.extension().and_then(|raw| raw.to_str()) {
        hint.with_extension(extension);
    }

    let mut format = symphonia::default::get_probe()
        .probe(
            &hint,
            stream,
            FormatOptions::default(),
            MetadataOptions::default(),
        )
        .map_err(|error| decode_error(error.to_string()))?;

    let track = format
        .default_track(symphonia::core::formats::TrackType::Audio)
        .ok_or_else(|| decode_error("no audio track found".to_string()))?;
    let track_id = track.id;
    let codec_params = track
        .codec_params
        .as_ref()
        .and_then(|params| params.audio())
        .ok_or_else(|| decode_error("track has no audio parameters".to_string()))?;

    let mut decoder = symphonia::default::get_codecs()
        .make_audio_decoder(codec_params, &AudioDecoderOptions::default())
        .map_err(|error| decode_error(error.to_string()))?;

    let mut sample_rate = codec_params.sample_rate.unwrap_or(0);
    let mut channels = codec_params
        .channels
        .as_ref()
        .map(|channels| channels.count())
        .unwrap_or(0);
    let mut payload: Vec<u8> = Vec::new();
    // copy_bytes_to_vec_interleaved_as resizes its destination to exactly the packet it
    // is given, so each packet is converted into this scratch buffer and then appended.
    // Writing straight into the payload would overwrite the packets already decoded.
    let mut packet_bytes: Vec<u8> = Vec::new();

    // Decode every packet of the chosen track, interleaving samples as they arrive.
    // An unsupported or corrupt packet ends decoding rather than being skipped, so a
    // truncated clip is never silently encoded as if it were whole.
    while let Some(packet) = format
        .next_packet()
        .map_err(|error| decode_error(error.to_string()))?
    {
        if packet.track_id != track_id {
            continue;
        }
        let decoded = decoder
            .decode(&packet)
            .map_err(|error| decode_error(error.to_string()))?;

        let spec = decoded.spec();
        if sample_rate == 0 {
            sample_rate = spec.rate();
        }
        if channels == 0 {
            channels = spec.channels().count();
        }

        // Append this packet's frames as interleaved signed 16-bit little-endian bytes,
        // converting from whatever sample format the codec produced.
        decoded.copy_bytes_to_vec_interleaved_as::<i16>(&mut packet_bytes);
        payload.extend_from_slice(&packet_bytes);
    }

    if sample_rate == 0 || channels == 0 {
        return Err(decode_error(
            "missing sample rate or channel count".to_string(),
        ));
    }
    if payload.is_empty() {
        return Err(decode_error("no audio samples decoded".to_string()));
    }
    let channels = u8::try_from(channels).map_err(|_| {
        decode_error(format!(
            "{channels} channels exceeds the 255 the header holds"
        ))
    })?;

    Ok((sample_rate, channels, payload))
}

/// Produces a raw text payload from source bytes, requiring valid UTF-8.
///
/// The payload is stored as raw UTF-8 bytes exactly as read. Invalid UTF-8 is
/// refused at encode time so that only well-formed text ever enters the format;
/// the later corruption at open time is what may break that validity.
pub fn text_payload(source_bytes: Vec<u8>) -> Result<Vec<u8>, DecayError> {
    match std::str::from_utf8(&source_bytes) {
        Ok(_) => Ok(source_bytes),
        Err(_) => Err(DecayError::InvalidUtf8),
    }
}

/// Writes the header and raw payload to the output path as a single file.
///
/// The header is written exactly once, here, and is never rewritten afterward.
/// The payload follows immediately after the fixed 16-byte header. The two are
/// written with two calls so the payload is never copied into a second full-size
/// buffer; the bytes on disk are identical to writing one concatenated buffer.
pub fn write_decayfmt(output: &Path, header: Header, payload: &[u8]) -> Result<(), DecayError> {
    write_output(output, header, payload, None)
}

/// Writes the header and payload to `output` under the same exclusive lock open uses.
///
/// When `input` is given, the output is refused if it is the same file, since the
/// truncate would destroy the source.
fn write_output(
    output: &Path,
    header: Header,
    payload: &[u8],
    input: Option<&File>,
) -> Result<(), DecayError> {
    let write_error = |error| DecayError::Io {
        context: format!("couldn't write output '{}'", output.display()),
        source: error,
    };

    // Keep the opened handle for both the identity check and the write. Comparing
    // paths alone can miss hard links, and reopening a checked path can follow a
    // different link.
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(output)
        .map_err(write_error)?;
    if let Some(input) = input {
        let input_id = file_identity(input).map_err(write_error)?;
        let output_id = file_identity(&file).map_err(write_error)?;
        if input_id == output_id {
            return Err(write_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output refers to the input file",
            )));
        }
    }

    // Share the lock used by open so an encode cannot truncate a file while
    // another decayfmt invocation is reading and corrupting it.
    fs2::FileExt::lock_exclusive(&file).map_err(write_error)?;
    file.set_len(0).map_err(write_error)?;
    file.write_all(&header.write()).map_err(write_error)?;
    file.write_all(payload).map_err(write_error)
}

/// Identifies the file behind a handle, so two paths can be compared by what they
/// point at rather than by how they are spelled.
#[cfg(unix)]
fn file_identity(file: &File) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;

    let metadata = file.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Identifies the file behind a handle, so two paths can be compared by what they
/// point at rather than by how they are spelled.
#[cfg(windows)]
fn file_identity(file: &File) -> io::Result<(u32, u32, u32)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The file keeps the handle valid, and info is a writable struct.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

/// Encodes a source file at `input` into a decayfmt file at `output`.
///
/// The payload type and the instability value x both come from the output filename
/// (`name.idcy<x>`, `name.tdcy<x>`, or `name.adcy<x>`), parsed by the same routine
/// open uses, so an output name that could never be opened, a missing or malformed x,
/// is refused here rather than producing a permanently unopenable file. The source is
/// read and turned into a raw payload (RGBA for images, UTF-8 for text, 16-bit PCM for
/// audio), and the header plus payload are written out. No corruption is applied; the
/// produced file is clean and parses cleanly via format.rs. The value of x is not
/// stored; it lives only in the filename. An output that is the input under another
/// name, including a hard link, is refused before anything is truncated.
pub fn encode_file(input: &Path, output: &Path) -> Result<(), DecayError> {
    // Parse the output name first, before any read: an output name that could
    // never be opened is refused rather than producing a permanently unopenable
    // file.
    let (file_type, _x) = crate::format::parse_filename(output)?;

    let read_error = |error| DecayError::Io {
        context: format!("couldn't read input '{}'", input.display()),
        source: error,
    };
    let mut source = File::open(input).map_err(read_error)?;
    let mut source_bytes = Vec::new();
    source.read_to_end(&mut source_bytes).map_err(read_error)?;

    let (header, payload) = build_payload(file_type, source_bytes, input)?;
    write_output(output, header, &payload, Some(&source))
}

/// Encodes in-memory source bytes into a decayfmt file at `output`.
///
/// The bytes are treated as a source file: decoded to raw RGBA for images, validated
/// as UTF-8 for text, and decoded to raw PCM for audio, exactly as `encode_file`
/// treats a file on disk. The payload type and x come from the output filename, as
/// always.
pub fn encode_bytes(source: &[u8], output: &Path) -> Result<(), DecayError> {
    let (file_type, _x) = crate::format::parse_filename(output)?;
    // There is no source path to report, and naming the output instead would blame a
    // decode failure on a file that was never read.
    let (header, payload) = build_payload(file_type, source.to_vec(), Path::new(IN_MEMORY_SOURCE))?;
    write_decayfmt(output, header, &payload)
}

/// Turns already-read source bytes into a header and payload.
///
/// `source_path` names the source only for error message context; the bytes have
/// already been read by the caller.
fn build_payload(
    file_type: FileType,
    source_bytes: Vec<u8>,
    source_path: &Path,
) -> Result<(Header, Vec<u8>), DecayError> {
    Ok(match file_type {
        FileType::Image => {
            let (width, height, payload) = decode_image(&source_bytes, source_path)?;
            (Header::for_image(width, height), payload)
        }
        FileType::Text => (Header::for_text(), text_payload(source_bytes)?),
        FileType::Audio => {
            let (sample_rate, channels, payload) = decode_audio(&source_bytes, source_path)?;
            (
                Header::for_audio(sample_rate, channels, AUDIO_BITS_PER_SAMPLE),
                payload,
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{ImageDimensions, FILE_TYPE_TEXT, HEADER_SIZE, MAGIC, VERSION};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Builds a unique path in the system temp directory so concurrent test runs do
    /// not collide. The suffix carries the extension the test needs.
    ///
    /// The clock alone is not enough: tests run on parallel threads and some platforms
    /// tick coarsely, so two tests asking for the same suffix can read the same instant.
    /// The process id separates concurrent test binaries and the counter separates
    /// threads within one.
    fn unique_temp_path(suffix: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before unix epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "decayfmt_test_{}_{}_{}_{}",
            std::process::id(),
            nanos,
            NEXT.fetch_add(1, Ordering::Relaxed),
            suffix
        ))
    }

    #[test]
    fn encode_text_writes_header_and_exact_payload() {
        let source = b"the quick brown fox jumps over the lazy dog";
        let input = unique_temp_path("source.txt");
        let output = unique_temp_path("note.tdcy3");
        fs::write(&input, source).expect("write test source");

        encode_file(&input, &output).expect("encode text should succeed");

        let written = fs::read(&output).expect("read encoded file");
        assert_eq!(&written[0..4], &MAGIC, "magic bytes must be DCYF");
        assert_eq!(written[4], VERSION, "version byte must match");
        assert_eq!(written[5], FILE_TYPE_TEXT, "file_type byte must be text");
        assert_eq!(
            &written[HEADER_SIZE..],
            source,
            "text payload must match source bytes exactly"
        );

        let _ = fs::remove_file(&input);
        let _ = fs::remove_file(&output);
    }

    #[test]
    fn encode_refuses_to_overwrite_its_source() {
        let source = b"original text";
        let input = unique_temp_path("source.tdcy3");
        let alias = unique_temp_path("alias.tdcy3");
        fs::write(&input, source).expect("write test source");
        fs::hard_link(&input, &alias).expect("create a second name for the source");

        for output in [&input, &alias] {
            let error = encode_file(&input, output).expect_err("must refuse the source file");
            assert!(error
                .to_string()
                .contains("output refers to the input file"));
            let preserved = fs::read(&input).expect("read original source");
            assert_eq!(preserved.as_slice(), source);
        }

        let _ = fs::remove_file(&alias);
        let _ = fs::remove_file(&input);
    }

    #[test]
    fn encode_bytes_matches_encode_file_and_names_its_source() {
        let source = b"bytes that never touched the disk";
        let output = unique_temp_path("memory.tdcy3");
        encode_bytes(source, &output).expect("encode bytes should succeed");
        let written = fs::read(&output).expect("read encoded file");
        assert_eq!(
            &written[HEADER_SIZE..],
            source,
            "in-memory text must be stored exactly as given"
        );
        let _ = fs::remove_file(&output);

        // A failed decode must point at the buffer, not at the output path, which was
        // never read and may not exist.
        let image_output = unique_temp_path("memory.idcy3");
        let error = encode_bytes(b"not an image", &image_output)
            .expect_err("undecodable bytes must be refused");
        assert!(matches!(error, DecayError::ImageDecode { .. }));
        let message = error.to_string();
        assert!(
            message.contains(IN_MEMORY_SOURCE),
            "'{message}' should name the in-memory source"
        );
        assert!(
            !image_output.exists(),
            "a refused encode must not leave an output file behind"
        );
    }

    #[test]
    fn encode_image_payload_length_matches_dimensions() {
        // A known 2x2 image has a payload of exactly width * height * 4 bytes.
        let width = 2u32;
        let height = 2u32;
        let source_image = image::RgbaImage::from_fn(width, height, |x, y| {
            image::Rgba([x as u8 * 10, y as u8 * 10, 20, 255])
        });
        let input = unique_temp_path("source.png");
        let output = unique_temp_path("photo.idcy3");
        source_image.save(&input).expect("save test png");

        encode_file(&input, &output).expect("encode image should succeed");

        let written = fs::read(&output).expect("read encoded file");
        assert_eq!(&written[0..4], &MAGIC, "magic bytes must be DCYF");
        assert_eq!(written[4], VERSION, "version byte must match");
        let payload_len = written.len() - HEADER_SIZE;
        assert_eq!(
            payload_len,
            (width * height * 4) as usize,
            "image payload must be width * height * 4 bytes"
        );

        let header = Header::read(&written).expect("encoded header must parse");
        assert_eq!(
            header.image_dimensions(),
            Some(ImageDimensions { width, height }),
            "header must record the source image dimensions"
        );

        let _ = fs::remove_file(&input);
        let _ = fs::remove_file(&output);
    }
}
