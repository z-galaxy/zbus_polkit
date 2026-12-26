#![deny(rust_2018_idioms)]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/z-galaxy/.github/31f87483e16c7d74742d71533dc560c043ded93c/data/logo.svg"
)]
#![doc = include_str!("../README.md")]

mod error;
pub use error::*;

pub mod policykit1;
