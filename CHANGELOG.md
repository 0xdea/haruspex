# Changelog for haruspex

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Update copyright notice.
- Update dependencies.

## [1.2.1] - 2026-12-03

### Changed

- Host documentation on docs.rs instead of GitHub Pages.
- Raise the minimum supported Rust version to 1.100.
- Enable Cargo lints and fail CI on their warnings.
- Allow `unwrap`, `expect`, `panic!`, and indexing in tests via `clippy.toml`.
- Update documentation.
- Update dependencies.

## [1.2.0] - 2026-11-06

### Added

- Add `NameMode` and `NameMode::apply` to set how names are displayed in an IDB's pseudocode.
- Add `HaruspexError::IdaConfig`, returned when an IDA configuration directive can't be applied.
- Add the `garble_names` test binary and integration tests for names that aren't valid C identifiers.

### Changed

- Update idalib to v0.11.1, for `IDB::modify_ida_config`.
- Make `sanitize_filename` an allowlist of letters and digits of any script, printable ASCII characters, and spaces
  (except reserved characters), so that Unicode format characters that IDA 9.5 keeps in names (e.g., bidirectional
  isolates and zero-width spaces) no longer reach output file names and printed paths. Other non-ASCII characters that
  aren't letters or digits (e.g., emoji) are now replaced too.
- Mark the `linker_messages` suppression as permanent.
- Update other dependencies.
- Update documentation.

### Fixed

- Garble names that IDA 9.5 wraps in backticks in the pseudocode written by the haruspex CLI (e.g., `#memcpy` becomes
  `_memcpy`, as on IDA 9.4), so static analysis tools can parse it again. Library users need to call
  `NameMode::Garbled.apply` themselves. Some demangled Rust names (e.g., trait implementations such as
  `<char as core::fmt::Display>::fmt`) and types (e.g., `&str`) still keep their backticks.

## [1.1.0] - 2026-11-02

### Changed

- Update idalib to v0.11.0 to support IDA 9.5.
- Update other dependencies.
- Mention a missing decompiler license in `DecompilerUnavailable`'s error message, since a missing license usually
  returns `DecompilerUnavailable` instead of `LicenseUnavailable` with idalib v0.11.0.
- Update documentation.

### Fixed

- Fall back to uncached builds in CI when sccache fails to start.

## [1.0.0] - 2026-10-07

### Added

- Declare the minimum supported Rust version (1.91) in `Cargo.toml`.
- Add `decompile`, which tells apart functions that can't be decompiled from errors that affect all functions.
- Add `DumpedFunction`, returned by `decompile_to_file` with the paths of the files written.
- Add `DumpedFunction::copy_to`, which copies a function's output files elsewhere without decompiling it again, and
  tracks the copies.
- Add `ArgHintsMode::apply` to set the argument name hints mode of an IDB's decompiler.
- Add `function_name`, which returns a function's name or `[no name]` if it has none.
- Add the `no_functions` test binary and an integration test for binaries without functions.
- Add the `no_decompiler` test binary and an integration test for binaries without a decompiler.
- Add tests for output directories that can't be created and type definitions files that can't be written.
- Add integration tests for the CLI output, missing binaries, and invalid arguments, and check that no IDB file is left
  behind.

### Changed

- **Breaking:** `decompile_to_file` returns `Ok(None)` for a function that can't be decompiled, so its errors are never
  about decompiling the function itself; it also creates the parent directory of its output file.
- **Breaking:** replace `HaruspexError`'s variants with `DecompilerUnavailable`, `DecompilerConfig`,
  `LicenseUnavailable`, `Decompile`, `OutputDirExists`, `OutputDirCreate`, `FileWrite`, and `FileCopy`, which carry the
  failing address or path and chain the underlying error.
- **Breaking:** make `ArgHintsMode::directive` private, in favor of `ArgHintsMode::apply`.
- **Breaking:** `prepare_output_dir` returns `HaruspexError` and no longer prints progress messages.
- **Breaking:** `output_path_for_function` takes a function's name and address instead of the function, so that callers
  that also print the name get it only once.
- **Breaking:** `sanitize_filename` truncates names to 64 bytes on a char boundary, instead of 64 chars, so that output
  filenames stay within the usual 255-byte limit.
- **Breaking:** `sanitize_filename` also replaces control chars, which are invalid in Windows filenames.
- Remove an unreachable license check on type definitions from `decompile_to_file`.
- Print `[-] No type definitions found` instead of `[!] Failed` for binaries without type definitions, and print the
  cause when formatting them fails.
- Escape non-printable chars in the function names that `run` prints, since names come from the analyzed binary.
- Print one stdout line per decompiled function, naming its `.h` file when there is one, and report how many functions
  were skipped in the final summary.
- Split the integration test harness into independent scenarios and checks.
- Lowercase error messages.
- Exclude `CLAUDE.md` from the published package.
- Improve code style.
- Update documentation.
- Update dependencies.

### Fixed

- Remove the output directory when `run` fails, including when no functions were decompiled.
- Call `idalib::force_batch_mode` in the integration test harness.

### Removed

- **Breaking:** remove `dump_func_pseudocode_to_file`, `dump_cfunc_pseudocode_to_file`, `dump_func_types_to_file`,
  `dump_cfunc_types_to_file`, and `dump_all_types_to_file` from the public API; use `decompile_to_file` instead, or
  `decompile` to find out why a function can't be decompiled.

## [0.10.1] - 2026-09-21

### Added

- Add global and per-function type definition extraction as [requested](https://github.com/0xdea/haruspex/issues/3).
- Display elapsed time in the `run` function.
- Add some unit and integration tests.

### Changed

- Move informational messages to `stderr`.
- Use `CARGO_BIN_NAME` instead of `CARGO_PKG_NAME` for the program name.

## [0.10.0] - 2026-09-18

### Added

- Add functionality to disable the new argument name hints in the Hex-Rays decompiler.
- Add unit test to verify argument name hints mode directives.
- Add a regression test to check that argument name hints are not present in the extracted pseudocode.
- Add an integration test to check naming and decompilation functionalities.
- Add credits section to `README.md`.

### Changed

- Update idalib to v0.10.1 to support IDA 9.4.
- Update other dependencies.
- Use `AsRef<Path>` bounds for all public functions that take a `Path` argument.
- Enable all clippy restriction lints and fix any resulting issues.
- Improve doctests that return a `Result`.
- Use the `--locked` flag for all suitable `cargo` commands.
- Improve comments.
- Improve unit test names.
- Improve CI.
- Update documentation.

### Fixed

- Allow linker messages to prevent Windows build from failing.

## [0.9.3] - 2026-06-01

### Added

- Add unit tests for helper functions.

### Changed

- Extract `sanitize_filename` helper function.
- Make `prepare_output_dir`, `output_path_for_function`, and `sanitize_filename` public.

## [0.9.2] - 2026-05-31

### Added

- Add integration tests for existing output directory and pseudocode sanity check.

### Changed

- Extract `prepare_output_dir` and `output_path_for_function` helper functions.
- Use workspace lints and add some lints in the `clippy::restriction` category.
- Improve documentation.
- Update dependencies.
- Fix some zizmor lints and update CI accordingly.
- Update `mozilla-actions/sccache-action` in CI.

## [0.9.1] - 2026-04-24

### Changed

- Compatibility release for IDA 9.3sp2.
- Update documentation.
- Update dependencies.

## [0.9.0] - 2026-04-15

### Added

- Add `semver-checks` to GitHub workflows to enforce semantic versioning.

### Changed

- Update idalib to v0.9.0 to support IDA 9.3sp1.
- Update IDA plugin stub and metadata.
- Improve integration tests and documentation.
- Update other dependencies.

### Fixed

- Fix CHANGELOG link in `README.md`.
- Fix doc workflow.

### Security

- Pin action references to hashes and disable credential persistence in GitHub workflows.

## [0.8.1] - 2026-03-14

### Changed

- Update idalib to v0.8.1 to fix Windows cross-compiling [bug](https://github.com/idalib-rs/idalib/issues/60).
- Update other dependencies.
- Update documentation.
- Small stylistic changes.

## [0.8.0] - 2026-02-20

### Added

- Enable some lints in the `clippy::restriction` category.

### Changed

- Apply idalib-rust-style guidelines.
- Optimize release profile options.
- Improve doc comments.
- Update documentation.
- Update idalib to v0.8.0 and update other dependencies.

## [0.7.5] - 2026-02-02

### Added

- Introduce the `AUTHORS` constant.

### Changed

- Use a local counter instead of a global atomic
- Improve command line parsing, error handling, and usage messages.
- Improve tests and documentation.
- Update links to the idalib-rs repository.
- Update copyright notice.
- Update dependencies.

### Fixed

- Replace `<no name>` with `[no name]` to avoid using reserved chars.

## [0.7.4] - 2025-12-05

### Changed

- Use idiomatic `anyhow` macros for early returns.
- Replace `static` with `const` where appropriate.
- Improve tests.
- Include `README.md` as the crate documentation to avoid writing it twice.
- Update dependencies.

### Fixed

- Update `urls` in `ida-plugin.json`.

## [0.7.3] - 2025-11-15

### Added

- Add an `ida-plugin-stub.py` as a workaround for this [issue](https://github.com/HexRaysSA/ida-hcli/issues/114).

### Changed

- Update `ida-plugin.json` to comply with the
  new [IDA Plugin Repository](https://hcli.docs.hex-rays.com/reference/packaging-your-existing-plugin/).
- Improve documentation.
- Update dependencies.

## [0.7.2] - 2025-10-13

### Changed

- Improve documentation.
- Update dependencies.

## [0.7.1] - 2025-09-17

### Changed

- Update idalib to v0.7.2 and update other dependencies.

## [0.7.0] - 2025-09-15

### Changed

- Switch to idalib v0.7 and update other dependencies.
- Update documentation.
- Improve output messages.
- Update build and doc GitHub workflows.

## [0.6.2] - 2025-07-18

### Changed

- Update dependencies.

### Fixed

- Update LLVM version in Windows build action.

## [0.6.1] - 2025-06-13

### Added

- Add `ida-plugin.json` for <https://plugins.hex-rays.com/>.

### Changed

- Disable debug info to improve compile time.
- Update dependencies.

## [0.6.0] - 2025-05-23

### Added

- Add contents read permission to build CI.

### Changed

- Switch to idalib v0.6 and update other dependencies.
- Improve documentation.

### Fixed

- Address new clippy lints.

## [0.5.7] - 2025-05-09

### Changed

- Update dependencies.

### Fixed

- Update `sccache-action` version.

## [0.5.6] - 2025-03-29

### Added

- Add `security` category to Cargo.toml.

### Changes

- Improve documentation.
- Update dependencies.

## [0.5.5] - 2025-03-27

### Added

- Add some filesystem integration tests.

### Changed

- Use `impl AsRef<Path>` as `filepath` type in `decompile_to_file` to simplify the public API.
- Refactor the integration test directory structure.
- Update dependencies.

## [0.5.4] - 2025-03-21

### Fixed

- Fix typo in documentation.

## [0.5.3] - 2025-03-20

### Changed

- Improve documentation.

### Fixed

- Truncate filenames to handle filesystem limits.
- Handle reserved characters in Windows filenames.
- Fix typo in documentation.

## [0.5.2] - 2025-03-19

### Changed

- Port to the `windows` family and update documentation.
- Update documentation to clarify LLVM/Clang requirement.
- Update dependencies.

## [0.5.1] - 2025-03-10

### Changed

- Update dependencies.
- Add doc-tests for function `decompile_to_file`.
- Add `missing_docs` lint and improve documentation.
- Avoid generating documentation for private items.
- Improve CI effectiveness and performance.

## [0.5.0] - 2025-03-03

### Changed

- Follow idalib major version from now on.
- Switch to idalib v0.5.1 and update other dependencies.
- Update documentation and add a compatibility matrix.
- Make CI more robust for future IDA SDK updates.

### Removed

- Remove the target file check that is no longer necessary.

## [0.4.2] - 2025-02-28

### Changed

- Bump Rust edition to 2024 and update dependencies and CI.
- Switch to idalib v0.4.1 and update other dependencies.
- Improve error handling.
- Improve CI speed by removing redundant tasks.

## [0.4.1] - 2025-02-24

### Changed

- Update dependencies.
- Improve documentation.

## [0.4.0] - 2025-02-16

### Changed

- Make function name unwrapping logic more robust.

### Fixed

- Avoid decompiling functions with the `thunk` attribute, which also fixes a decompiler bug.

## [0.3.2] - 2025-02-13

### Changed

- Refactor code to avoid unwrapping Options.
- Update dependencies.
- Improve documentation.

## [0.3.1] - 2025-02-03

### Changed

- Use `UpperHex` in output file name.
- Update dependencies.

## [0.3.0] - 2025-01-17

### Changed

- Disable compilation on non-unix target families.

## [0.2.0] - 2025-01-14

### Changed

- Change custom error names.
- Update dependencies.
- Improve documentation.

## [0.1.4] - 2024-12-20

### Added

- Document Linux as a supported platform and specify that Windows was not tested.

### Changed

- Bump to IDA 9.0.241217 (9.0sp1).
- Switch to idalib v0.4 and update other dependencies.

## [0.1.3] - 2024-12-16

### Changed

- Update dependencies.

### Fixed

- Emit a warning in case the build script cannot find an IDA installation.
- Document the `IDADIR` optional environment variable.

## [0.1.2] - 2024-12-04

### Changed

- Switch to thiserror v2.0 and update other dependencies.

### Fixed

- Switch to idalib v0.3 and improve Hex-Rays decompiler license handling.

## [0.1.1] - 2024-11-29

### Added

- Expose `decompile_to_file` to decompile a function and save its pseudocode to file.

### Changed

- Change output directory's extension from `hpx` to `dec`.
- Update doc workflow to include dependencies.

### Fixed

- Replace `/` with `_` in function name when generating output file name.

## [0.1.0] - 2024-11-22

- First release to be published to [crates.io](https://crates.io/).

[unreleased]: https://github.com/0xdea/haruspex/compare/v1.2.1...HEAD
[1.2.1]: https://github.com/0xdea/haruspex/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/0xdea/haruspex/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/0xdea/haruspex/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/0xdea/haruspex/compare/v0.10.1...v1.0.0
[0.10.1]: https://github.com/0xdea/haruspex/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/0xdea/haruspex/compare/v0.9.3...v0.10.0
[0.9.3]: https://github.com/0xdea/haruspex/compare/v0.9.2...v0.9.3
[0.9.2]: https://github.com/0xdea/haruspex/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/0xdea/haruspex/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/0xdea/haruspex/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/0xdea/haruspex/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/0xdea/haruspex/compare/v0.7.5...v0.8.0
[0.7.5]: https://github.com/0xdea/haruspex/compare/v0.7.4...v0.7.5
[0.7.4]: https://github.com/0xdea/haruspex/compare/v0.7.3...v0.7.4
[0.7.3]: https://github.com/0xdea/haruspex/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/0xdea/haruspex/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/0xdea/haruspex/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/0xdea/haruspex/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/0xdea/haruspex/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/0xdea/haruspex/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/0xdea/haruspex/compare/v0.5.7...v0.6.0
[0.5.7]: https://github.com/0xdea/haruspex/compare/v0.5.6...v0.5.7
[0.5.6]: https://github.com/0xdea/haruspex/compare/v0.5.5...v0.5.6
[0.5.5]: https://github.com/0xdea/haruspex/compare/v0.5.4...v0.5.5
[0.5.4]: https://github.com/0xdea/haruspex/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/0xdea/haruspex/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/0xdea/haruspex/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/0xdea/haruspex/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/0xdea/haruspex/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/0xdea/haruspex/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/0xdea/haruspex/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/0xdea/haruspex/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/0xdea/haruspex/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/0xdea/haruspex/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/0xdea/haruspex/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/0xdea/haruspex/compare/v0.1.4...v0.2.0
[0.1.4]: https://github.com/0xdea/haruspex/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/0xdea/haruspex/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/0xdea/haruspex/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/0xdea/haruspex/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/0xdea/haruspex/releases/tag/v0.1.0
