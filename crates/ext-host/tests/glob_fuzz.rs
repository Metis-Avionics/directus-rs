//! Bounded-fuzz battery for the glob matcher (unhappy-path audit
//! 2026-12-19). The matcher (`scope::glob_match`, exercised here through
//! the public `UrlScope`) is a capability boundary: url/fs/mail patterns
//! decide what an extension may touch. Before this file it had only
//! hand-picked rows + one exponential-pattern regression; no arbitrary
//! pattern/candidate property executed in any gate.
//!
//! Oracle: an independent naive recursive matcher (exponential, tiny
//! inputs only) implementing the documented `glob-to-regexp` default
//! semantics — `*`/`**` any run, `?` one char, all else literal,
//! full-match. The production iterative matcher must agree everywhere.

use directus_ext_host::scope::UrlScope;
use proptest::prelude::*;

/// Naive oracle: direct transcription of the documented semantics.
fn oracle(pattern: &[char], candidate: &[char]) -> bool {
    match pattern.first() {
        None => candidate.is_empty(),
        Some('*') => {
            // Collapse the star run, then try every consumption length.
            let rest = &pattern[pattern.iter().take_while(|c| **c == '*').count()..];
            (0..=candidate.len()).any(|eat| oracle(rest, &candidate[eat..]))
        }
        Some('?') => !candidate.is_empty() && oracle(&pattern[1..], &candidate[1..]),
        Some(literal) => {
            candidate.first() == Some(literal) && oracle(&pattern[1..], &candidate[1..])
        }
    }
}

fn small_glob_text() -> impl Strategy<Value = String> {
    // Alphabet biased to the metacharacters and path shapes that matter.
    prop::collection::vec(
        prop::sample::select(vec!['a', 'b', '/', '*', '?', '.', '-']),
        0..12,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// Production matcher == naive oracle on arbitrary small patterns.
    #[test]
    fn glob_match_agrees_with_naive_oracle(
        pattern in small_glob_text(),
        candidate in small_glob_text(),
    ) {
        let expected = oracle(
            &pattern.chars().collect::<Vec<_>>(),
            &candidate.chars().collect::<Vec<_>>(),
        );
        prop_assert_eq!(
            UrlScope::new(&pattern).matches(&candidate),
            expected,
            "pattern={:?} candidate={:?}", pattern, candidate
        );
    }

    /// A literal pattern (no metacharacters) matches only itself —
    /// no pattern can widen into a prefix/substring match by accident.
    #[test]
    fn literal_pattern_matches_only_itself(
        pattern in "[a-z/.-]{0,20}",
        candidate in "[a-z/.-]{0,20}",
    ) {
        prop_assert_eq!(
            UrlScope::new(&pattern).matches(&candidate),
            pattern == candidate
        );
    }

    /// Arbitrary unicode never panics the matcher (char-boundary safety).
    #[test]
    fn arbitrary_unicode_never_panics(pattern in "\\PC{0,30}", candidate in "\\PC{0,30}") {
        let _ = UrlScope::new(&pattern).matches(&candidate);
    }
}

/// The pathological star pattern stays polynomial at larger scale than the
/// unit regression (bounded soak of the matcher itself): 60 stars against
/// a 400-char non-match must complete inside the test, not hang the gate.
#[test]
fn pathological_star_pattern_completes_at_scale() {
    let pattern = "*a".repeat(60) + "b";
    let candidate = "a".repeat(400);
    assert!(!UrlScope::new(&pattern).matches(&candidate));
    assert!(UrlScope::new(&pattern).matches(&format!("{candidate}b")));
}
