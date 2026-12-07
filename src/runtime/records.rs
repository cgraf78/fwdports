//! Line and field splitting with the exact semantics of the Bash readers.
//!
//! Every runtime record was read with `while IFS= read -r line || [[ -n
//! $line ]]` and split with `IFS=$'\t' read -r a b ...`. Tab is an IFS
//! whitespace character, so that split trims leading and trailing tabs and
//! treats a run of tabs as one separator, and the last variable takes the
//! rest of the line. Reproducing those rules exactly, instead of a strict
//! one-tab split, keeps every record Bash accepted or rejected the same.

/// The lines of `bytes` as `read -r` yields them: split at newlines, with a
/// final unterminated line included when it is not empty.
pub(crate) fn lines(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    // An empty file has no lines, not one empty line.
    let mut split = (!bytes.is_empty()).then(|| body.split(|b| *b == b'\n'));
    std::iter::from_fn(move || split.as_mut()?.next())
}

/// Split `line` into `N` fields like `IFS=$'\t' read -r f1 ... fN`.
///
/// Missing fields are empty, and the last field keeps any further tabs
/// between its words.
pub(crate) fn fields<const N: usize>(line: &[u8]) -> [&[u8]; N] {
    let mut out = [&line[..0]; N];
    let mut rest = trim_tabs_start(line);
    for (index, slot) in out.iter_mut().enumerate() {
        if index + 1 == N {
            *slot = trim_tabs_end(rest);
            break;
        }
        let end = rest.iter().position(|b| *b == b'\t').unwrap_or(rest.len());
        *slot = &rest[..end];
        rest = trim_tabs_start(&rest[end..]);
    }
    out
}

/// The key and value of a two-field record line, or `None` unless both are
/// present and nothing follows them (Bash's `-n $key && -n $value && -z
/// $extra`).
pub(crate) fn key_value(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let [key, value, extra] = fields::<3>(line);
    (!key.is_empty() && !value.is_empty() && extra.is_empty()).then_some((key, value))
}

/// The schema version every runtime record carries in its `version` line.
pub(crate) const VERSION: &[u8] = b"1";

/// Why [`ordered`] rejected a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Malformed {
    /// A line is not exactly a key and a value.
    Record,
    /// A key is not the one expected at its position.
    Schema,
}

/// The values of a record whose lines must carry `keys` in order,
/// rejecting a malformed line or key as soon as it is seen (as Bash did,
/// before any identity comparison). A short record yields fewer values;
/// callers check the count as part of the binding.
pub(crate) fn ordered<'a>(bytes: &'a [u8], keys: &[&[u8]]) -> Result<Vec<&'a [u8]>, Malformed> {
    let mut values = Vec::with_capacity(keys.len());
    for (index, line) in lines(bytes).enumerate() {
        let (key, value) = key_value(line).ok_or(Malformed::Record)?;
        if keys.get(index) != Some(&key) {
            return Err(Malformed::Schema);
        }
        values.push(value);
    }
    Ok(values)
}

/// A record of `keys` and `values`, one `KEY<tab>VALUE` line each, so the
/// writer and [`ordered`] share one key table.
pub(crate) fn render(keys: &[&[u8]], values: &[&[u8]]) -> Vec<u8> {
    assert_eq!(keys.len(), values.len(), "one value per key");
    let mut out = Vec::new();
    for (key, value) in keys.iter().zip(values) {
        out.extend_from_slice(key);
        out.push(b'\t');
        out.extend_from_slice(value);
        out.push(b'\n');
    }
    out
}

/// Whether `text` matches `^NAME\.[A-Za-z0-9]+$`, the shape of a random
/// runtime name such as a generation nonce.
pub(crate) fn is_nonce(text: &[u8], name: &[u8]) -> bool {
    text.strip_prefix(name)
        .and_then(|rest| rest.strip_prefix(b"."))
        .is_some_and(|suffix| !suffix.is_empty() && suffix.iter().all(u8::is_ascii_alphanumeric))
}

fn trim_tabs_start(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| *b != b'\t')
        .unwrap_or(bytes.len());
    &bytes[start..]
}

fn trim_tabs_end(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().rposition(|b| *b != b'\t').map_or(0, |i| i + 1);
    &bytes[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(bytes: &[u8]) -> Vec<&[u8]> {
        lines(bytes).collect()
    }

    #[test]
    fn empty_input_has_no_lines() {
        assert!(collect(b"").is_empty());
    }

    #[test]
    fn terminated_lines_split_at_newlines() {
        assert_eq!(collect(b"a\nb\n"), [&b"a"[..], b"b"]);
    }

    #[test]
    fn unterminated_final_line_is_kept() {
        assert_eq!(collect(b"a\nb"), [&b"a"[..], b"b"]);
    }

    #[test]
    fn interior_empty_lines_are_kept() {
        assert_eq!(collect(b"a\n\nb\n"), [&b"a"[..], b"", b"b"]);
    }

    #[test]
    fn lone_newline_is_one_empty_line() {
        assert_eq!(collect(b"\n"), [&b""[..]]);
    }

    #[test]
    fn fields_split_at_single_tabs() {
        assert_eq!(fields::<3>(b"a\tb"), [&b"a"[..], b"b", b""]);
    }

    #[test]
    fn runs_of_tabs_are_one_separator() {
        assert_eq!(fields::<3>(b"a\t\tb"), [&b"a"[..], b"b", b""]);
    }

    #[test]
    fn leading_tabs_are_trimmed() {
        assert_eq!(fields::<3>(b"\ta\tb"), [&b"a"[..], b"b", b""]);
    }

    #[test]
    fn trailing_tabs_are_trimmed() {
        assert_eq!(fields::<3>(b"a\tb\t\t"), [&b"a"[..], b"b", b""]);
    }

    #[test]
    fn last_field_keeps_the_rest_of_the_line() {
        assert_eq!(fields::<3>(b"a\tb\tc\t\td"), [&b"a"[..], b"b", b"c\t\td"]);
    }

    #[test]
    fn other_whitespace_is_not_a_separator() {
        assert_eq!(fields::<2>(b"a b\tc\r"), [&b"a b"[..], b"c\r"]);
    }

    #[test]
    fn key_value_accepts_two_fields() {
        assert_eq!(
            key_value(b"phase\trunning"),
            Some((&b"phase"[..], &b"running"[..]))
        );
    }

    #[test]
    fn key_value_rejects_a_missing_value() {
        assert_eq!(key_value(b"phase\t"), None);
    }

    #[test]
    fn key_value_rejects_an_extra_field() {
        assert_eq!(key_value(b"phase\trunning\tx"), None);
    }

    #[test]
    fn key_value_rejects_an_empty_line() {
        assert_eq!(key_value(b""), None);
    }

    #[test]
    fn nonce_is_the_name_a_dot_and_alphanumerics() {
        assert!(is_nonce(b"generation.Ab3", b"generation"));
    }

    #[test]
    fn nonce_needs_a_suffix() {
        assert!(!is_nonce(b"generation.", b"generation"));
    }

    #[test]
    fn nonce_suffix_is_alphanumeric_only() {
        assert!(!is_nonce(b"generation.a-b", b"generation"));
    }

    #[test]
    fn nonce_name_must_end_at_the_dot() {
        assert!(!is_nonce(b"generationx.ab", b"generation"));
    }

    #[test]
    fn nonce_needs_the_expected_name() {
        assert!(!is_nonce(b"other.ab", b"generation"));
    }
}
