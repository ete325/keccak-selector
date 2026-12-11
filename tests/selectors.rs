use selector_core::{canonicalize, selector, selector_hex, SelectorError};

#[test]
fn known_mainnet_selectors() {
    assert_eq!(selector_hex("transfer(address,uint256)").unwrap(), "0xa9059cbb");
    assert_eq!(selector_hex("balanceOf(address)").unwrap(), "0x70a08231");
    assert_eq!(selector("approve(address,uint256)").unwrap(), [0x09, 0x5e, 0xa7, 0xb3]);
}

#[test]
fn whitespace_does_not_change_the_selector() {
    let compact = selector_hex("transfer(address,uint256)").unwrap();
    let spaced = selector_hex("transfer( address , uint256 )").unwrap();
    assert_eq!(compact, spaced);
}

#[test]
fn broken_signatures_report_errors() {
    assert_eq!(canonicalize(""), Err(SelectorError::Empty));
    assert_eq!(canonicalize("transfer"), Err(SelectorError::MissingArguments));
    assert_eq!(canonicalize("transfer(address"), Err(SelectorError::UnbalancedParens));
    assert_eq!(canonicalize("transfer(address,)"), Err(SelectorError::EmptyArgument(1)));
}
