use crate::constant_time_eq;

/// One-time codes a user keeps for when their phone is gone. Each code logs in once.
///
/// Store them encrypted, as `Encrypted<Vec<String>>`, and show them to the user once.
///
/// ```
/// use laravel_two_factor::RecoveryCodes;
///
/// let mut codes = RecoveryCodes::generate(8);
/// let first = codes[0].clone();
///
/// assert!(RecoveryCodes::redeem(&mut codes, &first));
/// assert!(!RecoveryCodes::redeem(&mut codes, &first));
/// assert_eq!(codes.len(), 8);
/// ```
#[derive(Clone, Copy, Debug)]
pub struct RecoveryCodes;

impl RecoveryCodes {
    /// `count` new codes, each two groups of ten random letters and digits, such as
    /// `x8Rk2QpL0a-Vb7Tz1MnE4c`.
    ///
    /// # Panics
    ///
    /// Panics when the operating system can't provide random bytes.
    #[must_use]
    pub fn generate(count: usize) -> Vec<String> {
        (0..count).map(|_| Self::code()).collect()
    }

    /// Whether `code` is one of `codes`. A code that is replaces itself with a new one, so it
    /// can't log in again and the user keeps the same number of codes. Surrounding spaces are
    /// ignored.
    ///
    /// # Panics
    ///
    /// Panics when the operating system can't provide random bytes.
    pub fn redeem(codes: &mut [String], code: &str) -> bool {
        let code = code.trim();
        // Compare with every code, so the time taken doesn't tell which one matched.
        let found = codes.iter().enumerate().fold(None, |found, (index, candidate)| {
            found.or(constant_time_eq(candidate.as_bytes(), code.as_bytes()).then_some(index))
        });

        match found {
            Some(index) => {
                codes[index] = Self::code();
                true
            }
            None => false,
        }
    }

    fn code() -> String {
        format!("{}-{}", laravel::str::random(10), laravel::str::random(10))
    }
}
