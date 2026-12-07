/// Makes the codes, as PHP's `OneTimePasswordGenerator`.
pub trait OneTimePasswordGenerator: Send + Sync + 'static {
    /// A new code of `number_of_characters` characters, the configured `password_length`.
    ///
    /// # Errors
    ///
    /// Fails when the operating system can't provide random bytes.
    fn generate(&self, number_of_characters: usize) -> laravel::Result<String>;
}

/// Makes codes of random digits, leading zeros included, such as `042318`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NumericOneTimePasswordGenerator;

impl OneTimePasswordGenerator for NumericOneTimePasswordGenerator {
    fn generate(&self, number_of_characters: usize) -> laravel::Result<String> {
        (0..number_of_characters)
            .map(|_| random_digit().map(|digit| char::from(b'0' + digit)))
            .collect()
    }
}

/// A uniformly random digit: bytes of 250 and up are drawn again, so no digit comes up more often.
fn random_digit() -> laravel::Result<u8> {
    loop {
        let mut byte = [0];
        getrandom::fill(&mut byte).map_err(|_| laravel::Error::from(crate::Error::Random))?;
        if byte[0] < 250 {
            return Ok(byte[0] % 10);
        }
    }
}
