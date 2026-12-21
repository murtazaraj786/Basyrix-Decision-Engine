//! The signed UTC millisecond boundary shared with the Cloudflare JavaScript Date API.
//! Calendar calculations and timezone database handling are intentionally out of scope.

use core::fmt;

/// Largest absolute integer millisecond value supported by JavaScript Date (ECMA-262 TimeClip).
pub const MAX_UNIX_MILLIS: i64 = 8_640_000_000_000_000;

/// A signed count of milliseconds since the Unix epoch, representable exactly by JavaScript Date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixMillis(i64);

/// Returned for an invalid JavaScript Date or an out-of-range timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidUnixMillis;

impl fmt::Display for InvalidUnixMillis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected an integer Unix millisecond value in the JavaScript Date range")
    }
}

impl std::error::Error for InvalidUnixMillis {}

impl UnixMillis {
    /// Convert a JavaScript Date value, rejecting invalid dates rather than interpreting NaN as zero.
    pub fn from_js_number(value: f64) -> Result<Self, InvalidUnixMillis> {
        let limit = MAX_UNIX_MILLIS as f64;
        if !(-limit..=limit).contains(&value) || value.fract() != 0.0 {
            return Err(InvalidUnixMillis);
        }
        Ok(Self(value as i64))
    }

    /// Return the signed Unix millisecond count.
    pub const fn as_i64(self) -> i64 {
        self.0
    }

    /// Convert losslessly to the JavaScript numeric timestamp.
    pub fn as_js_number(self) -> f64 {
        self.0 as f64
    }
}

impl TryFrom<i64> for UnixMillis {
    type Error = InvalidUnixMillis;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        if (-MAX_UNIX_MILLIS..=MAX_UNIX_MILLIS).contains(&value) {
            Ok(Self(value))
        } else {
            Err(InvalidUnixMillis)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_milliseconds_and_exact_boundary_round_trips() {
        for n in [-MAX_UNIX_MILLIS, -1, 0, 1, MAX_UNIX_MILLIS] {
            let millis = UnixMillis::try_from(n).unwrap();
            assert_eq!(millis.as_i64(), n);
            assert_eq!(UnixMillis::from_js_number(millis.as_js_number()), Ok(millis));
        }
    }

    #[test]
    fn rejects_invalid_values_at_both_boundaries() {
        for n in [i64::MIN, -MAX_UNIX_MILLIS - 1, MAX_UNIX_MILLIS + 1, i64::MAX] {
            assert_eq!(UnixMillis::try_from(n), Err(InvalidUnixMillis));
        }
        for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.5, -0.5, (MAX_UNIX_MILLIS + 1) as f64, (-MAX_UNIX_MILLIS - 1) as f64] {
            assert_eq!(UnixMillis::from_js_number(n), Err(InvalidUnixMillis));
        }
    }
}
