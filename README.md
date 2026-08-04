# keccak-selector

Compute 4-byte Ethereum function selectors offline. Keccak-256 is implemented in plain Rust with an empty dependency list, so the tool builds on a stock toolchain.

```console
$ cargo run --quiet -- "transfer(address,uint256)"
0xa9059cbb
```

Run the test suite with `cargo test`.
