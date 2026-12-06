#![cfg_attr(
    feature = "nightly-tco",
    feature(explicit_tail_calls, rust_preserve_none_cc)
)]
#![cfg_attr(feature = "nightly-tco", allow(incomplete_features))]

mod hash;
pub mod precompile;
pub mod trie;
pub mod tx;
pub mod vm;
pub mod word;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub enum Fork {
    Frontier,
    Homestead,
    Tangerine,
    Spurious,
    Byzantium,
    Constantinople,
    Petersburg,
    Istanbul,
    Berlin,
    London,
    Paris,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
}

impl std::str::FromStr for Fork {
    type Err = String;
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        use Fork::*;
        Ok(match name.to_ascii_lowercase().as_str() {
            "frontier" => Frontier,
            "homestead" | "dao" => Homestead,
            "tangerinewhistle" | "eip150" => Tangerine,
            "spuriousdragon" | "eip158" => Spurious,
            "byzantium" => Byzantium,
            "constantinople" => Constantinople,
            "constantinoplefix" | "petersburg" => Petersburg,
            "istanbul" | "muirglacier" => Istanbul,
            "berlin" => Berlin,
            "london" | "arrowglacier" | "grayglacier" => London,
            "paris" | "merge" => Paris,
            "shanghai" => Shanghai,
            "cancun" => Cancun,
            "prague" => Prague,
            "osaka" => Osaka,
            _ => return Err(format!("unknown hardfork {name}")),
        })
    }
}
