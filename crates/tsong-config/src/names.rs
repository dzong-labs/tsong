//! Normalizing query parameter and header names, so a refused name is
//! found however a downstream framework could spell it. The rules are
//! described in docs/notes/gateway-plan.md.

use icu_normalizer::DecomposingNormalizerBorrowed;

const NFKD: DecomposingNormalizerBorrowed<'static> = DecomposingNormalizerBorrowed::new_nfkd();

/// `c` case-folded, as part of a name, keeping only ASCII letters and
/// digits. A character that compatibility normalization (NFKC or NFKD)
/// maps to ASCII letters folds to them, such as a fullwidth, circled or
/// mathematical letter, and so does one that upper- or lowercasing maps
/// to them, such as `ß` to `SS` or the dotless `ı` to `I`.
pub fn fold_name_char(c: char) -> impl Iterator<Item = char> {
    let ascii = Some(c).filter(char::is_ascii);
    let other = Some(c).filter(|c| !c.is_ascii());
    ascii
        .into_iter()
        .chain(
            NFKD.normalize_iter(other.into_iter())
                .flat_map(char::to_lowercase)
                .flat_map(char::to_uppercase)
                .flat_map(char::to_lowercase),
        )
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
}

/// The ASCII text compatibility normalization (NFKD) makes of `c`, when
/// it makes only ASCII: `%` of the fullwidth `％`, `1` of `¹`.
pub fn compatible_ascii(c: char) -> Option<String> {
    let text: String = NFKD.normalize_iter(std::iter::once(c)).collect();
    text.is_ascii().then_some(text)
}

/// Whether `c` ends a name for a framework that reads `name[key]` as an
/// array, or a NUL-terminated string, after compatibility normalization.
pub fn ends_name(c: char) -> bool {
    matches!(c, '\0' | '[' | '\u{FE47}' | '\u{FF3B}')
}

/// `name` normalized: each character folded, and everything but ASCII
/// letters and digits dropped, so `Access-Token` is `accesstoken`.
pub fn normalize_name(name: &str) -> String {
    name.chars().flat_map(fold_name_char).collect()
}
