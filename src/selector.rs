//! Parsing and canonicalisation of human-written Solidity signatures.

use std::fmt;

use crate::keccak::keccak256;

#[derive(Debug, PartialEq, Eq)]
pub enum SelectorError {
    Empty,
    MissingArguments,
    UnbalancedParens,
    InvalidName(String),
    EmptyArgument(usize),
}

impl fmt::Display for SelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SelectorError::Empty => write!(f, "signature is empty"),
            SelectorError::MissingArguments => write!(f, "signature has no argument list"),
            SelectorError::UnbalancedParens => write!(f, "argument list has unbalanced parentheses"),
            SelectorError::InvalidName(name) => write!(f, "`{name}` is not a valid function name"),
            SelectorError::EmptyArgument(index) => write!(f, "argument {index} is empty"),
        }
    }
}

impl std::error::Error for SelectorError {}

fn strip_spaces(value: &str) -> String {
    value.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Return the canonical form of a signature: no whitespace, comma separated
/// arguments, nested tuples preserved as written.
pub fn canonicalize(raw: &str) -> Result<String, SelectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SelectorError::Empty);
    }

    let open = trimmed.find('(').ok_or(SelectorError::MissingArguments)?;
    let name = trimmed[..open].trim();
    let valid = !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        && !name.chars().next().unwrap().is_ascii_digit();
    if !valid {
        return Err(SelectorError::InvalidName(name.to_string()));
    }
    if !trimmed.ends_with(')') {
        return Err(SelectorError::UnbalancedParens);
    }

    let inner = &trimmed[open + 1..trimmed.len() - 1];
    let mut depth = 0i32;
    for ch in inner.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return Err(SelectorError::UnbalancedParens);
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(SelectorError::UnbalancedParens);
    }

    let mut parts = Vec::new();
    let mut current = String::new();
    let mut level = 0i32;
    for ch in inner.chars() {
        match ch {
            '(' => {
                level += 1;
                current.push(ch);
            }
            ')' => {
                level -= 1;
                current.push(ch);
            }
            ',' if level == 0 => parts.push(std::mem::take(&mut current)),
            _ => current.push(ch),
        }
    }
    parts.push(current);

    if parts.len() == 1 && parts[0].trim().is_empty() {
        parts.clear();
    }

    let mut normalized = Vec::with_capacity(parts.len());
    for (index, part) in parts.iter().enumerate() {
        let value = strip_spaces(part);
        if value.is_empty() {
            return Err(SelectorError::EmptyArgument(index));
        }
        normalized.push(value);
    }

    Ok(format!("{name}({})", normalized.join(",")))
}

/// Compute the raw 4-byte selector for a signature.
pub fn selector(signature: &str) -> Result<[u8; 4], SelectorError> {
    let canonical = canonicalize(signature)?;
    let digest = keccak256(canonical.as_bytes());
    Ok([digest[0], digest[1], digest[2], digest[3]])
}

/// Compute the 0x-prefixed hex selector for a signature.
pub fn selector_hex(signature: &str) -> Result<String, SelectorError> {
    let bytes = selector(signature)?;
    Ok(format!(
        "0x{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_selectors() {
        assert_eq!(selector_hex("transfer(address,uint256)").unwrap(), "0xa9059cbb");
        assert_eq!(selector_hex("balanceOf(address)").unwrap(), "0x70a08231");
        assert_eq!(selector_hex("approve(address,uint256)").unwrap(), "0x095ea7b3");
    }

    #[test]
    fn canonicalizes_spacing() {
        assert_eq!(
            canonicalize(" transfer ( address , uint256 ) ").unwrap(),
            "transfer(address,uint256)"
        );
    }

    #[test]
    fn keeps_nested_tuples() {
        let canonical = canonicalize("swap((address,uint256),bytes)").unwrap();
        assert_eq!(canonical, "swap((address,uint256),bytes)");
        assert_eq!(selector_hex("swap((address,uint256),bytes)").unwrap().len(), 10);
    }

    #[test]
    fn rejects_broken_input() {
        assert_eq!(canonicalize("   "), Err(SelectorError::Empty));
        assert_eq!(canonicalize("transfer"), Err(SelectorError::MissingArguments));
        assert_eq!(canonicalize("transfer(address"), Err(SelectorError::UnbalancedParens));
        assert_eq!(canonicalize("transfer(address,)"), Err(SelectorError::EmptyArgument(1)));
        assert!(matches!(canonicalize("9lives()"), Err(SelectorError::InvalidName(_))));
    }
}
