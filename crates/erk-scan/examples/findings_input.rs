//! Writes a text with many findings, for timing `erk scan` as their number grows (#117).
//!
//! `findings_input COUNT PAD FILE` writes `COUNT` lines to `FILE`, each `PAD` bytes of ordinary words
//! and a made-up provider key, a different one per line. The same arguments write the same bytes.

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const WORDS: &[u8] = b"the quick brown fox jumps over a lazy dog and ";
/// How many characters follow `ghp_` in a key.
const BODY: usize = 36;

fn text(count: usize, pad: usize) -> String {
    let mut state = 0x243f_6a88_85a3_08d3_u64;
    let mut out = String::new();
    for _ in 0..count {
        out.extend(WORDS.iter().cycle().take(pad).map(|&b| char::from(b)));
        out.push_str(" ghp_");
        for _ in 0..BODY {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let at = usize::try_from(state % 62).unwrap_or(0);
            out.push(char::from(ALPHABET.get(at).copied().unwrap_or(b'A')));
        }
        out.push('\n');
    }
    out
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [count, pad, file] = args.as_slice() else {
        eprintln!("usage: findings_input COUNT PAD FILE");
        return std::process::ExitCode::from(2);
    };
    let (Ok(count), Ok(pad)) = (count.parse(), pad.parse()) else {
        eprintln!("findings_input: COUNT and PAD are numbers");
        return std::process::ExitCode::from(2);
    };
    if let Err(err) = std::fs::write(file, text(count, pad)) {
        eprintln!("findings_input: {file}: {err}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
