use std::cmp::Ordering;

// The standard 29-letter Swedish alphabet.
// Unlike English (26 letters), Swedish adds 'å', 'ä', and 'ö' at the end.
// Because those three characters take multiple bytes in UTF-8, we work with
// Rust `char` values and numeric indices (0..29) rather than byte offsets.
const ALPHABET: [char; 29] = [
    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
    'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'å', 'ä', 'ö',
];

// Expected percentage frequency of each letter in typical Swedish prose,
// aligned index-for-index with ALPHABET above.
// Notice that 'a', 'e', 't', 'n', and 'r' dominate, while 'q', 'w', and 'z'
// rarely appear.
const SWEDISH_FREQ: [f64; 29] = [
    10.04, 1.31, 1.71, 4.90, 9.85, 1.81, 3.44, 2.85, 5.01, 0.90, 3.24, 4.81,
    3.55, 8.45, 4.06, 1.57, 0.01, 7.88, 5.32, 8.89, 1.86, 2.55, 0.06, 0.11,
    0.49, 0.04, 1.66, 2.10, 1.50,
];

// High-frequency standalone Swedish words used as a sanity check to rank
// full candidate decryptions once key shifts have been guessed.
const COMMON_SWEDISH_WORDS: [&str; 12] = [
    "och", "att", "det", "som", "för", "på", "är", "med", "en", "ett", "av", "den",
];

/// Converts a character into its 0..29 index in the Swedish alphabet.
/// Returns `None` for spaces, punctuation, digits, or non-Swedish symbols.
fn char_to_idx(c: char) -> Option<usize> {
    // `to_lowercase()` returns an iterator because some Unicode characters
    // expand into multiple lowercase chars; `.next()?` grabs the first one.
    let lower = c.to_lowercase().next()?;
    ALPHABET.iter().position(|&a| a == lower)
}

/// Converts a 0..29 index back into its lowercase Swedish `char`.
/// Uses `% 29` so wrap-around arithmetic never panics on out-of-bounds indices.
fn idx_to_char(idx: usize) -> char {
    ALPHABET[idx % 29]
}

/// Computes the Index of Coincidence (IoC) for a slice of letter indices.
///
/// IoC measures the probability that two letters picked at random from `slice`
/// are identical:
/// - Random/uniform 29-letter text has an IoC around 1 / 29 ≈ 0.0345.
/// - Natural Swedish text has a noticeably higher IoC (around 0.058–0.065)
///   because letters like 'a', 'e', and 't' repeat frequently.
fn index_of_coincidence(slice: &[usize]) -> f64 {
    let n = slice.len();
    // We need at least 2 letters to form a pair.
    if n < 2 {
        return 0.0;
    }

    // Tally how many times each of the 29 letters appears in this slice.
    let mut counts = [0usize; 29];
    for &idx in slice {
        counts[idx] += 1;
    }

    // Number of matching letter pairs: sum of c * (c - 1) over all letters.
    let numerator: usize = counts.iter().map(|&c| c * c.saturating_sub(1)).sum();
    // Total number of ordered pairs we could draw from `n` letters.
    let denominator = n * (n - 1);

    numerator as f64 / denominator as f64
}

/// Estimates the most likely Vigenère key lengths, returning the top `top_n`
/// candidates sorted from highest average IoC to lowest.
///
/// How it works:
/// If the true key has length L, then every L-th letter in the ciphertext was
/// encrypted with the *exact same* key letter (a simple Caesar shift).
/// Splitting the text into L columns therefore makes each column look like
/// shifted Swedish text—giving a high IoC. Wrong key lengths mix different
/// shifts together, flattening the distribution and lowering the IoC.
fn top_key_lengths(cipher_indices: &[usize], max_len: usize, top_n: usize) -> Vec<(usize, f64)> {
    // Don't test key lengths longer than half the ciphertext, since columns
    // would only have 1 letter each and couldn't produce a meaningful IoC.
    let upper = max_len.min(cipher_indices.len() / 2).max(1);
    let mut scored = Vec::new();

    for key_len in 1..=upper {
        let mut sum_ioc = 0.0;
        let mut active_cols = 0;

        // Build each of the `key_len` interleaved columns:
        // offset 0 -> indices 0, key_len, 2*key_len, ...
        // offset 1 -> indices 1, key_len + 1, 2*key_len + 1, ...
        for offset in 0..key_len {
            let col: Vec<usize> = cipher_indices
                .iter()
                .skip(offset)
                .step_by(key_len)
                .copied()
                .collect();

            if col.len() >= 2 {
                sum_ioc += index_of_coincidence(&col);
                active_cols += 1;
            }
        }

        if active_cols > 0 {
            let avg_ioc = sum_ioc / active_cols as f64;
            scored.push((key_len, avg_ioc));
        }
    }

    // Sort descending by average IoC so the strongest candidates come first.
    scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(Ordering::Equal));
    scored.truncate(top_n);
    scored
}

/// Finds the single best Caesar shift (0..29) for one ciphertext column
/// by minimizing the chi-squared (χ²) statistic against Swedish letter frequencies.
fn solve_shift(column: &[usize]) -> usize {
    let n = column.len() as f64;
    let mut best_shift = 0;
    let mut best_chi2 = f64::INFINITY;

    // Try every possible key letter (shift 0 = 'a', shift 1 = 'b', ..., shift 28 = 'ö').
    for shift in 0..29 {
        let mut counts = [0usize; 29];

        // Reverse the Caesar shift on every letter in this column and count
        // the resulting candidate plaintext letters.
        // Adding 29 before `% 29` avoids negative numbers when `c < shift`.
        for &c in column {
            let plain_idx = (c + 29 - shift) % 29;
            counts[plain_idx] += 1;
        }

        // Compute χ² = Σ ((Observed - Expected)² / Expected) across all 29 letters.
        // A lower score means the decrypted column's letter counts closely
        // match standard Swedish proportions.
        let mut chi2 = 0.0;
        for i in 0..29 {
            let observed = counts[i] as f64;
            // `.max(0.001)` prevents division by zero on very rare letters in short columns.
            let expected = (n * (SWEDISH_FREQ[i] / 100.0)).max(0.001);
            let diff = observed - expected;
            chi2 += (diff * diff) / expected;
        }

        if chi2 < best_chi2 {
            best_chi2 = chi2;
            best_shift = shift;
        }
    }

    best_shift
}

/// Decrypts `ciphertext` using `key_indices`, preserving original letter casing
/// as well as spaces, punctuation, and newlines.
fn decrypt(ciphertext: &str, key_indices: &[usize]) -> String {
    if key_indices.is_empty() {
        return ciphertext.to_string();
    }

    let mut out = String::with_capacity(ciphertext.len());
    // `k_pos` advances *only* on valid Swedish letters so spaces and punctuation
    // do not throw the repeating key out of alignment.
    let mut k_pos = 0;

    for c in ciphertext.chars() {
        if let Some(c_idx) = char_to_idx(c) {
            let shift = key_indices[k_pos % key_indices.len()];
            let p_idx = (c_idx + 29 - shift) % 29;
            let mut ch = idx_to_char(p_idx);

            // Restore uppercase if the ciphertext character was uppercase.
            if c.is_uppercase() {
                ch = ch.to_uppercase().next().unwrap_or(ch);
            }

            out.push(ch);
            k_pos += 1;
        } else {
            // Non-alphabet characters pass through untouched.
            out.push(c);
        }
    }

    out
}

/// Counts how many common Swedish words appear in a candidate decryption.
/// This helps distinguish the true key length from multiples (e.g., length 3 vs 6)
/// or noisy IoC runners-up.
fn swedish_word_hits(text: &str) -> usize {
    let lower = text.to_lowercase();
    lower
        // Split on anything that isn't a letter (spaces, commas, periods, etc.).
        .split(|c: char| !c.is_alphabetic())
        .filter(|word| !word.is_empty() && COMMON_SWEDISH_WORDS.contains(word))
        .count()
}

fn main() {
    // Replace this string with your own Swedish Vigenère ciphertext.
    let ciphertext = "Vörppäp wän äwäpwä äw wäpwäp.";

    // Strip punctuation/spaces and convert all Swedish letters to 0..29 indices
    // so statistical analysis runs cleanly on pure letter positions.
    let cipher_indices: Vec<usize> = ciphertext.chars().filter_map(char_to_idx).collect();

    // Step 1: Find the top 3 most plausible key lengths (up to length 20).
    let candidates = top_key_lengths(&cipher_indices, 20, 3);

    // Step 2: For each candidate key length, solve each column independently,
    // reconstruct the full key, decrypt the message, and score readability.
    for (key_len, ioc) in candidates {
        let mut key_indices = Vec::with_capacity(key_len);
        let mut key_str = String::with_capacity(key_len);

        for offset in 0..key_len {
            let col: Vec<usize> = cipher_indices
                .iter()
                .skip(offset)
                .step_by(key_len)
                .copied()
                .collect();

            let shift = solve_shift(&col);
            key_indices.push(shift);
            key_str.push(idx_to_char(shift));
        }

        let decrypted = decrypt(ciphertext, &key_indices);
        let word_hits = swedish_word_hits(&decrypted);

        println!(
            "key_len={key_len} (IoC={ioc:.4}, key='{key_str}', word_hits={word_hits}):\n  {decrypted}\n"
        );
    }
}
