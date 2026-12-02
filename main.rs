const ALPHABET: [char; 29] = [
    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
    'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'å', 'ä', 'ö',
];

// Approximate letter frequencies in Swedish (%) in ALPHABET order (a..=ö)
const SWEDISH_FREQ: [f64; 29] = [
    10.04, 1.31, 1.71, 4.90, 9.85, 1.81, 3.44, 2.85, 5.01, 0.90, 3.24, 4.81,
    3.55, 8.45, 4.06, 1.57, 0.01, 7.88, 5.32, 8.89, 1.86, 2.55, 0.06, 0.11,
    0.49, 0.04, 1.66, 2.10, 1.50,
];

fn char_to_idx(c: char) -> Option<usize> {
    let lower = c.to_lowercase().next()?;
    ALPHABET.iter().position(|&a| a == lower)
}

fn idx_to_char(idx: usize) -> char {
    ALPHABET[idx % 29]
}

fn index_of_coincidence(slice: &[usize]) -> f64 {
    let n = slice.len();
    if n < 2 {
        return 0.0;
    }

    let mut counts = [0usize; 29];
    for &idx in slice {
        counts[idx] += 1;
    }

    let numerator: usize = counts.iter().map(|&c| c * c.saturating_sub(1)).sum();
    let denominator = n * (n - 1);
    numerator as f64 / denominator as f64
}

fn estimate_key_length(cipher_indices: &[usize], max_len: usize) -> usize {
    let upper = max_len.min(cipher_indices.len() / 2).max(1);
    let mut best_len = 1;
    let mut best_ioc = -1.0;

    for key_len in 1..=upper {
        let mut sum_ioc = 0.0;
        let mut active_cols = 0;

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
            if avg_ioc > best_ioc {
                best_ioc = avg_ioc;
                best_len = key_len;
            }
        }
    }

    best_len
}

fn solve_shift(column: &[usize]) -> usize {
    let n = column.len() as f64;
    let mut best_shift = 0;
    let mut best_chi2 = f64::INFINITY;

    for shift in 0..29 {
        let mut counts = [0usize; 29];
        for &c in column {
            let plain_idx = (c + 29 - shift) % 29;
            counts[plain_idx] += 1;
        }

        let mut chi2 = 0.0;
        for i in 0..29 {
            let observed = counts[i] as f64;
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

fn encrypt(plaintext: &str, key: &str) -> String {
    let key_indices: Vec<usize> = key.chars().filter_map(char_to_idx).collect();
    if key_indices.is_empty() {
        return plaintext.to_string();
    }

    let mut out = String::with_capacity(plaintext.len());
    let mut k_pos = 0;

    for c in plaintext.chars() {
        if let Some(p_idx) = char_to_idx(c) {
            let shift = key_indices[k_pos % key_indices.len()];
            let c_idx = (p_idx + shift) % 29;
            let mut ch = idx_to_char(c_idx);
            if c.is_uppercase() {
                ch = ch.to_uppercase().next().unwrap_or(ch);
            }
            out.push(ch);
            k_pos += 1;
        } else {
            out.push(c);
        }
    }

    out
}

fn decrypt(ciphertext: &str, key_indices: &[usize]) -> String {
    if key_indices.is_empty() {
        return ciphertext.to_string();
    }

    let mut out = String::with_capacity(ciphertext.len());
    let mut k_pos = 0;

    for c in ciphertext.chars() {
        if let Some(c_idx) = char_to_idx(c) {
            let shift = key_indices[k_pos % key_indices.len()];
            let p_idx = (c_idx + 29 - shift) % 29;
            let mut ch = idx_to_char(p_idx);
            if c.is_uppercase() {
                ch = ch.to_uppercase().next().unwrap_or(ch);
            }
            out.push(ch);
            k_pos += 1;
        } else {
            out.push(c);
        }
    }

    out
}

fn crack_swedish_vigenere(ciphertext: &str, max_key_len: usize) -> (String, String) {
    let cipher_indices: Vec<usize> = ciphertext.chars().filter_map(char_to_idx).collect();
    if cipher_indices.is_empty() {
        return (String::new(), ciphertext.to_string());
    }

    let key_len = estimate_key_length(&cipher_indices, max_key_len);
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

    let plaintext = decrypt(ciphertext, &key_indices);
    (key_str, plaintext)
}

fn main() {
    let sample = "Sommaren i Stockholm bjuder på ljusa kvällar, båtutflykter i skärgården \
                  och långa promenader längs vattnet. När hösten kommer blir luften klarare \
                  och staden får ett helt annat lugn.";

    let key = "älg";
    let ciphertext = encrypt(sample, key);
    let (found_key, decrypted) = crack_swedish_vigenere(&ciphertext, 12);

    println!("Ciphertext:\n{ciphertext}\n");
    println!("Recovered key: {found_key}");
    println!("Decrypted:\n{decrypted}");
}
