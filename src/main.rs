//! Command line front end for the selector library.

use std::env;
use std::process::ExitCode;

use selector_core::{canonicalize, selector_hex, VERSION};

const USAGE: &str = "\
keccak-selector - compute 4-byte selectors from function signatures

usage:
  keccak-selector [options] <signature>...

options:
  --no-0x        print bare hex without the 0x prefix
  --canonical    print the canonical signature after the selector
  -h, --help     show this help text
  -V, --version  print the version

examples:
  keccak-selector \"transfer(address,uint256)\"
  keccak-selector --canonical \"balanceOf(address)\"
";

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    let mut plain = false;
    let mut with_canonical = false;
    let mut signatures = Vec::new();

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(());
            }
            "-V" | "--version" => {
                println!("keccak-selector {VERSION}");
                return Ok(());
            }
            "--no-0x" => plain = true,
            "--canonical" => with_canonical = true,
            other if other.starts_with('-') && other.len() > 1 => {
                return Err(format!("unknown option `{other}`"));
            }
            other => signatures.push(other.to_string()),
        }
    }

    if signatures.is_empty() {
        return Err("no signatures given, try --help".to_string());
    }

    for signature in signatures {
        let canonical = canonicalize(&signature).map_err(|err| format!("{signature}: {err}"))?;
        let mut hex = selector_hex(&canonical).map_err(|err| format!("{signature}: {err}"))?;
        if plain {
            hex = hex.trim_start_matches("0x").to_string();
        }
        if with_canonical {
            println!("{hex}  {canonical}");
        } else {
            println!("{hex}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::run;

    #[test]
    fn rejects_unknown_options() {
        assert!(run(vec!["--bogus".to_string()]).is_err());
    }

    #[test]
    fn requires_at_least_one_signature() {
        assert!(run(Vec::new()).is_err());
    }

    #[test]
    fn accepts_known_signature() {
        assert!(run(vec!["transfer(address,uint256)".to_string()]).is_ok());
    }
}
