//! Finding a refused parameter, such as `access_token` (RFC 6750 section
//! 2.3), in a request's query, as some downstream framework could read
//! it. The normalization is described in docs/notes/gateway-plan.md.

use tsong_config::{compatible_ascii, ends_name, fold_name_char};

/// The most decoding passes a name gets, so `%255F` decodes too.
const PASSES: usize = 3;

/// Whether `query` has a parameter named one of `refused`, each already
/// normalized: pairs split on `&` or `;`, each name percent-decoded and
/// normalized. Values aren't read, so a refused name inside another
/// parameter's encoded value isn't found.
pub(crate) fn has_refused_param(query: Option<&str>, refused: &[String]) -> bool {
    has_param_read(query, refused, any_reading_is)
}

/// Whether `query` has a parameter whose name, at some stage of
/// decoding, `reads` as one of `refused`, or whose decoding is
/// ambiguous.
fn has_param_read(
    query: Option<&str>,
    refused: &[String],
    reads: impl Fn(&[u8], &[u8]) -> bool,
) -> bool {
    query.is_some_and(|query| {
        query.split(['&', ';']).any(|pair| {
            let name = pair.split_once('=').map_or(pair, |(name, _)| name);
            decodings(name.as_bytes()).is_none_or(|decodings| {
                decodings
                    .iter()
                    .any(|name| refused.iter().any(|target| reads(name, target.as_bytes())))
            })
        })
    })
}

/// Whether the decoded name `name` reads as `target` to some decoder: a
/// lenient UTF-8 one that drops the bytes it can't decode, one that
/// doesn't check continuation bytes, or a single-byte code page.
fn any_reading_is(name: &[u8], target: &[u8]) -> bool {
    reads_as(characters(name, true), target)
        || reads_as(characters(name, false), target)
        || reads_as_any_code_page(name, target)
}

/// The most ASCII letters and digits a character of a single-byte code
/// page folds to, such as `ß`, `Œ` and `™` in ISO-8859-1 and
/// windows-1252.
const CODE_PAGE_FOLD: usize = 2;

/// Whether `name` could read as `target`, whole or cut at its first NUL
/// or `[`, in some single-byte code page: each byte above `0x7F` may fold
/// to any letters or digits, up to [`CODE_PAGE_FOLD`] of them, or none.
fn reads_as_any_code_page(name: &[u8], target: &[u8]) -> bool {
    let mut reached = vec![false; target.len() + 1];
    if let Some(start) = reached.first_mut() {
        *start = true;
    }
    let mut cut_matches = None;
    for &byte in name {
        if cut_matches.is_none() && matches!(byte, 0 | b'[') {
            cut_matches = Some(reached.last() == Some(&true));
        }
        let mut next = vec![false; reached.len()];
        for (at, _) in reached.iter().enumerate().filter(|(_, reached)| **reached) {
            let steps = if byte.is_ascii() {
                match fold_name_char(char::from(byte)).next() {
                    None => 0..=0,
                    Some(c) if target.get(at) == Some(&(c as u8)) => 1..=1,
                    Some(_) => continue,
                }
            } else {
                0..=CODE_PAGE_FOLD
            };
            for step in steps {
                if let Some(next) = next.get_mut(at + step) {
                    *next = true;
                }
            }
        }
        reached = next;
    }
    reached.last() == Some(&true) || cut_matches == Some(true)
}

/// Whether the name `chars` normalizes to `target`, whole or cut where a
/// character first [ends the name](ends_name): case-folded and stripped
/// of everything but ASCII letters and digits. Both forms are read in
/// one pass.
fn reads_as(chars: impl Iterator<Item = char>, target: &[u8]) -> bool {
    let mut matched = 0;
    let mut cut_matches = None;
    for c in chars {
        if cut_matches.is_none() && ends_name(c) {
            cut_matches = Some(matched == target.len());
        }
        for folded in fold_name_char(c) {
            let expected = target.get(matched).copied().map(char::from);
            if expected != Some(folded) {
                // The cut form ended before this, or shares the miss.
                return cut_matches.unwrap_or(false);
            }
            matched += 1;
        }
    }
    matched == target.len() || cut_matches.unwrap_or(false)
}

/// `name` as it is and after each pass of percent-decoding, as some
/// downstream could read it: `%XX`, and IIS's `%uXXXX` as UTF-16, with
/// `+` read as a space. Decoding repeats while a `%` remains, up to
/// [`PASSES`] passes. A malformed escape is kept as it is. Every stage
/// is a reading, since a downstream may stop at any of them. `None` when
/// a stage's escapes depend on how a downstream reads it: when a byte
/// above `0x7F` sits where an escape's digits go, or when reading it as
/// lenient UTF-8, with or without checking continuation bytes, or as
/// ISO-8859-1, and compatibility-normalizing to ASCII, makes part of an
/// escape, such as an overlong or fullwidth `%` or a superscript digit.
fn decodings(name: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut decodings = vec![name.to_vec()];
    for _ in 0..PASSES {
        let stage = decodings.last()?;
        let substitutions = [
            substituted(lenient_utf8(stage, true)),
            substituted(lenient_utf8(stage, false)),
            substituted(
                stage
                    .chunks(1)
                    .zip(stage)
                    .map(|(bytes, &byte)| (Ok(char::from(byte)), bytes)),
            ),
        ];
        if high_byte_in_escape(stage)
            || substitutions
                .iter()
                .any(|(bytes, made)| made_in_escape(bytes, made) || high_byte_in_escape(bytes))
        {
            return None;
        }
        if !stage.contains(&b'%') {
            break;
        }
        let decoded = decoded_once(stage);
        decodings.push(decoded);
    }
    Some(decodings)
}

/// Whether some escape in `stage` has a byte above `0x7F` where its hex
/// digits go, which a code page, or a decoder that strips accents or
/// drops what it can't decode, could read as a digit.
fn high_byte_in_escape(stage: &[u8]) -> bool {
    stage.iter().enumerate().any(|(at, &byte)| {
        let rest = stage.get(at + 1..).unwrap_or_default();
        let wide = rest.first().is_some_and(|u| u.eq_ignore_ascii_case(&b'u'));
        let digits = if wide { 5 } else { 2 };
        byte == b'%' && rest.iter().take(digits).any(|byte| !byte.is_ascii())
    })
}

/// Whether an escape in `bytes` holds a byte `made` marks.
fn made_in_escape(bytes: &[u8], made: &[bool]) -> bool {
    (0..bytes.len()).any(|at| {
        let rest = bytes.get(at..).unwrap_or_default();
        escape_len(rest).is_some_and(|len| made.iter().skip(at).take(len).any(|&made| made))
    })
}

/// The length of the escape `bytes` starts with, if any.
fn escape_len(bytes: &[u8]) -> Option<usize> {
    let rest = bytes.strip_prefix(b"%")?;
    if unit(rest).is_some() {
        Some(6)
    } else {
        hex(rest.get(..2)).map(|_| 3)
    }
}

/// The bytes `units` were read from, with each character replaced by
/// the ASCII text compatibility normalization makes of it, if that
/// differs, and which bytes those replacements made.
fn substituted<'a>(
    units: impl Iterator<Item = (Result<char, u8>, &'a [u8])>,
) -> (Vec<u8>, Vec<bool>) {
    let mut substituted = (Vec::new(), Vec::new());
    for (unit, bytes) in units {
        let ascii = unit
            .ok()
            .and_then(compatible_ascii)
            .filter(|ascii| ascii.as_bytes() != bytes);
        let made = ascii.as_ref().map_or(bytes, String::as_bytes);
        substituted.0.extend_from_slice(made);
        substituted.1.extend(made.iter().map(|_| ascii.is_some()));
    }
    substituted
}

/// `bytes` with one pass of escapes decoded.
fn decoded_once(bytes: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            let rest = bytes.get(index + 1..).unwrap_or_default();
            if let Some(unit) = unit(rest) {
                push_unit(&mut decoded, unit);
                index += 6;
                continue;
            }
            if let Some(value) = hex(rest.get(..2)).and_then(|value| u8::try_from(value).ok()) {
                decoded.push(value);
                index += 3;
                continue;
            }
        }
        decoded.push(if byte == b'+' { b' ' } else { byte });
        index += 1;
    }
    decoded
}

/// Appends the UTF-16 code unit `unit` in UTF-8, a surrogate as its own
/// three bytes, so a pair of them, even one split across passes, decodes
/// as CESU-8 does.
fn push_unit(bytes: &mut Vec<u8>, unit: u16) {
    match char::from_u32(u32::from(unit)) {
        Some(c) => bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        None => {
            let [high, low] = unit.to_be_bytes();
            bytes.extend([0xED, 0x80 + (high & 0x0F) * 4 + low / 64, 0x80 + low % 64]);
        }
    }
}

/// The UTF-16 code unit a `uXXXX` escape names, from its `u` on.
fn unit(rest: &[u8]) -> Option<u16> {
    let (&u, digits) = rest.split_first()?;
    if !u.eq_ignore_ascii_case(&b'u') {
        return None;
    }
    u16::try_from(hex(digits.get(..4))?).ok()
}

/// The value of `digits`, when there are some and all are hex digits.
fn hex(digits: Option<&[u8]>) -> Option<u32> {
    digits?.iter().try_fold(0, |value: u32, &digit| {
        Some(value * 16 + char::from(digit).to_digit(16)?)
    })
}

/// The characters a lenient UTF-8 decoder finds in `bytes`, checking
/// continuation bytes when `checked`, dropping the bytes it can't decode.
fn characters(bytes: &[u8], checked: bool) -> impl Iterator<Item = char> {
    lenient_utf8(bytes, checked).filter_map(|(unit, _)| unit.ok())
}

/// `bytes` read as the most lenient UTF-8 decoder would: overlong forms,
/// the old five- and six-byte forms, and surrogate pairs encoded one by
/// one (CESU-8) decode as characters. Unless `checked`, any byte after a
/// lead byte counts as a continuation, as decoders that don't check them
/// read it. A byte that starts no character is an error. Each unit comes
/// with the bytes it was read from.
fn lenient_utf8(bytes: &[u8], checked: bool) -> impl Iterator<Item = (Result<char, u8>, &[u8])> {
    let mut rest = bytes;
    std::iter::from_fn(move || {
        let start = rest;
        let (&byte, tail) = rest.split_first()?;
        let mut unit = Err(byte);
        rest = tail;
        if let Some((value, after)) = sequence(start, checked) {
            if let Some(c) = char::from_u32(value) {
                unit = Ok(c);
                rest = after;
            } else if let Ok(high) = u16::try_from(value)
                && let Some((low, after_low)) = sequence(after, checked)
                && let Ok(low) = u16::try_from(low)
                && let Some(Ok(c)) = char::decode_utf16([high, low]).next()
            {
                unit = Ok(c);
                rest = after_low;
            }
        }
        let read = start.len() - rest.len();
        Some((unit, start.get(..read).unwrap_or_default()))
    })
}

/// The value of the sequence `bytes` starts with, overlong or not, and
/// the bytes after it. Continuation bytes are checked when `checked`.
fn sequence(bytes: &[u8], checked: bool) -> Option<(u32, &[u8])> {
    let (&lead, tail) = bytes.split_first()?;
    let len = lead.leading_ones() as usize;
    if len == 0 {
        return Some((u32::from(lead), tail));
    }
    if !(2..=6).contains(&len) {
        return None;
    }
    let (continuation, after) = tail.split_at_checked(len - 1)?;
    continuation
        .iter()
        .try_fold(u32::from(lead & (0x7F >> len)), |value, &byte| {
            (!checked || byte & 0xC0 == 0x80).then_some((value << 6) + u32::from(byte & 0x3F))
        })
        .map(|value| (value, after))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tsong_config::{ACCESS_TOKEN, default_refused_query_params, normalize_name};

    fn defaults() -> Vec<String> {
        std::iter::once(ACCESS_TOKEN.to_owned())
            .chain(default_refused_query_params())
            .map(|name| normalize_name(&name))
            .collect()
    }

    fn refused(query: &str) -> bool {
        has_refused_param(Some(query), &defaults())
    }

    /// Whether `query` is refused by its UTF-8 readings alone.
    fn read_in_utf8(query: &str) -> bool {
        has_param_read(Some(query), &defaults(), |name, target| {
            [true, false]
                .into_iter()
                .any(|checked| reads_as(characters(name, checked), target))
        })
    }

    #[test]
    fn names_that_read_as_a_refused_name_are_found() {
        for query in [
            "access_token=x",
            "a=1&ACCESS_TOKEN",
            "a=1;access.token=x",
            "+access-token=x",
            "%20access__token=x",
            "access_token%00x=1",
            "access_token[]=x",
            "acc%E2%84ess_token[x=1",
            "access%5Btoken=x",
            "acce%C5%BF%C5%BF_to%E2%84%AAen=x",
            "access%255Ftoken=x",
            "access%25255Ftoken=x",
            "access%u005Ftoken=x",
            "%U0061ccess_token=x",
            "access%FFtoken%FF=x",
            "%uFF41ccess_token=x",
            "%EF%BC%A1ccess_token=x",
            "%EF%BC%A1CCESS%EF%BC%BFTOKEN=x",
            "private_token=x",
            "PRIVATE-TOKEN=x",
            "job_token=x",
            "Job.Token=x",
            "api_key=x",
            "API-KEY=x",
            "pr%C4%B1vate_token=x",
            "ap%C4%B1_key=x",
            "%C4%B0%C4%B0=x&ap%C4%B0_key=1",
            "acce%C3%9F_token=x",
            "access_to%EF%AC%80=x&access_token=1",
            "%F0%9D%90%9Access_token=x",
            "%E2%92%B6ccess_token=x",
            "%C2%AAccess_t%C2%BAken=x",
            "%E1%B5%83ccess_to%E2%82%96en=x",
            "acce%E1%BA%9E_token=x",
            "acce%u017F%u017F_token=x",
            "%C1%81ccess_token=x",
            "access%C0%AEtoken=x",
            "%E0%81%81ccess_token=x",
            "%F0%80%81%81ccess_token=x",
            "%F8%80%80%81%81ccess_token=x",
            "%FC%80%80%80%81%81ccess_token=x",
            "%C1ccess%C1%81ccess_token=x&access_token",
            "%ED%A0%B5%ED%B0%9Access_token=x",
            "%uD835%uDC1Access_token=x",
            "%uD835%uD835access_token=x",
            "%uD835%u0061ccess_token=x",
            "%uD835%uDC1A%uD835%uDC1Ccess_token=x",
            "%FD%BF%BF%BF%BF%BFaccess_token=x",
            "access%C0%A55Ftoken=x",
            "a%C0%A5ccess_token=x",
            "ac%C0%A5cess_token=x",
            "%uD835%25uDC1Access_token=x",
            "%uD835%uDC4Eccess_token=x",
            "access_token%E0xx=1",
            "%E0acce%C5%BF%C5%BF_token=x",
            "access_to%E2%2584%25AAen=x",
            "access_token%C0%80x=1",
            "access_token%C1%9Bx=1",
            "access_token%EF%BC%BBx=1",
        ] {
            assert!(read_in_utf8(query), "{query}");
            assert!(refused(query), "{query}");
        }
    }

    #[test]
    fn names_a_single_byte_code_page_reads_as_a_refused_name_are_found() {
        for query in [
            "acce%DF_token=x",
            "%AAccess_token=x",
            "%C1ccess_token=x",
            "access_t%BAken=x",
            "acce%8A%9A_token=x",
            "access_t%99en=x",
            "access_t%99en[x=1",
            "access_t%99en%00x=1",
            "%uD835ccess_token=x",
        ] {
            assert!(!read_in_utf8(query), "{query}");
            assert!(refused(query), "{query}");
        }
    }

    #[test]
    fn names_whose_next_pass_depends_on_the_decoder_are_refused() {
        for query in [
            "%E0@e41ccess_token=x",
            "%25E0@e41ccess_token=x",
            "%C0%A541ccess_token=x",
            "%EF%BC%8541ccess_token=x",
            "%254%C2%B9ccess_token=x",
            "%254%B9ccess_token=x",
            "%25%FF41ccess_token=x",
            "%256%A6ob_token=x",
            "%25u%B9234=x",
            "%EF%BC%85%FF41ccess_token=x",
            "access_toke%EF%BC%856%C3%A9=x",
            "%EF%BC%854%C3%A1ob_token=x",
        ] {
            assert!(decodings(query.as_bytes()).is_none(), "{query}");
            assert!(refused(query), "{query}");
        }
        assert!(has_refused_param(
            Some("x%EF%B9%AA50%39cert=1"),
            &[normalize_name("x509cert")]
        ));
    }

    #[test]
    fn no_latin_1_or_windows_1252_character_folds_past_the_code_page_bound() {
        let windows_1252 = "€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ";
        for c in ('\u{80}'..='\u{FF}').chain(windows_1252.chars()) {
            let folded = normalize_name(&c.to_string());
            assert!(folded.len() <= CODE_PAGE_FOLD, "{c} folds to {folded}");
        }
        // ISO-8859-1 is read before each pass; windows-1252 adds no escape.
        for c in windows_1252.chars() {
            let ascii = compatible_ascii(c).unwrap_or_default();
            assert!(
                !ascii.contains(|c: char| c == '%' || c.is_ascii_hexdigit()),
                "{c}"
            );
        }
    }

    #[test]
    fn other_names_are_not() {
        for query in [
            "",
            "access",
            "x=access_token",
            "x=a%26access_token%3Dy",
            "access_tokens=x",
            "my_access_token=x",
            "xaccess_token=x",
            "access_token_x=1",
            "access%5token=x",
            "access%u5Ftoken=x",
            "access%2525255Ftoken=x",
            "token=x",
            "api=x",
            "access_token%3Dx=1",
            "x%26access_token=1",
            "access[token[x=1",
            "access_%99en=x",
            "x%FFaccess_token=1",
            "access_token%FFs=1",
            "acc%FFess_token%FFx=1",
            "a%E9%E9%25token=1",
            "acc%E9xy%25token=1",
            "caf%C3%A9%25_off=1",
            "x%25uABCD%B9=1",
            "x%25AB%B9=1",
            "d%C3%A9cembre=1",
        ] {
            assert!(!refused(query), "{query}");
        }
        for query in [
            "%uD835ccess_token=x",
            "%uD835%uD835ccess_token=x",
            "%uDC1Access_token=x",
            "%uD835%uDC1Bccess_token=x",
        ] {
            assert!(!read_in_utf8(query), "{query}");
        }
        assert!(!has_refused_param(None, &[normalize_name("access_token")]));
    }

    #[test]
    fn a_configured_name_is_found_as_the_defaults_are() {
        let refused = [normalize_name("X-Sig")];
        assert!(has_refused_param(Some("a=1&x_sig=2"), &refused));
        assert!(has_refused_param(Some("X%2ESIG=2"), &refused));
        assert!(!has_refused_param(Some("access_token=2"), &refused));
    }
}
