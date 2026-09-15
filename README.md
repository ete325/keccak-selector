# keccak-selector

Compute 4-byte Ethereum function selectors without leaving the terminal. Keccak-256 is implemented in plain Rust with an empty dependency list, so the tool builds on a stock toolchain and works offline.

```console
$ cargo run --quiet -- "transfer(address,uint256)"
0xa9059cbb
```

Signatures are normalised before hashing: whitespace is dropped and nested tuple arguments keep their structure. Pass several signatures in one call, add `--canonical` to see the normalised form, or `--no-0x` to get bare hex for ABI tooling.

Run the test suite with `cargo test`.
