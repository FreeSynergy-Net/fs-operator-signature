//! Pattern: Specification – the shapes of the texts a claim writes into a signature: a purpose is a lower-case word, a notation name is
//! `name@domain` (RFC 9580 section 5.2.3.24: user notations live in a domain the author controls).
//!
//! # Guarantees
//! 1. Only ASCII passes; a notation name can never start with `!` (that would ask a verifier to treat the notation as critical).

/// `true` for a lower-case word of letters and digits, inner single hyphens allowed (`package`, `release-index`), at most `max` bytes.
pub(crate) fn is_word(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

fn is_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// `true` for `name@domain`: a name of ASCII letters, digits, `.`, `-`, `_`; one `@`; a domain of at least two labels; at most `max` bytes.
pub(crate) fn is_notation_name(text: &str, max: usize) -> bool {
    let Some((name, domain)) = text.split_once('@') else {
        return false;
    };
    let name_ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    let labels: Vec<&str> = domain.split('.').collect();
    text.len() <= max && name_ok && labels.len() >= 2 && labels.iter().all(|l| is_label(l))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_purpose_is_a_lower_case_word() {
        for good in ["package", "release-index", "a1"] {
            assert!(is_word(good, 64), "{good}");
        }
        for bad in [
            "",
            "Package",
            "-a",
            "a-",
            "a--b",
            "a b",
            "a_b",
            "ä",
            &"a".repeat(65),
        ] {
            assert!(!is_word(bad, 64), "{bad}");
        }
    }

    #[test]
    fn a_notation_name_is_name_at_domain() {
        for good in ["purpose@freesynergy.net", "a.b_c-d@x.example.org"] {
            assert!(is_notation_name(good, 255), "{good}");
        }
        for bad in [
            "",
            "purpose",
            "!purpose@freesynergy.net",
            "@freesynergy.net",
            "purpose@net",
            "purpose@a@b.net",
            "purpose@-a.net",
            "purpose@a..net",
            "pur pose@a.net",
        ] {
            assert!(!is_notation_name(bad, 255), "{bad}");
        }
        assert!(!is_notation_name("a@b.net", 6));
    }
}
