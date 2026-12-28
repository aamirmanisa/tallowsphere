//! `tallow doctor` must answer from the binary, not from the build machine's
//! disk (issue #103).

use super::*;
use std::path::Path;

fn checkout() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn module<'a>(report: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    report["modules"]
        .as_array()
        .expect("modules array")
        .iter()
        .find(|m| m["module"] == name)
        .unwrap_or_else(|| panic!("{name} is a registered module"))
}

#[test]
fn embedded_sources_are_the_sources_this_binary_was_built_from() {
    let on_disk = SourceTree::from_dir(checkout()).expect("a checkout has the sources");
    // Not assert_eq!: a mismatch would print nine megabytes twice.
    assert!(
        *engine_sources() == on_disk,
        "the archive in the binary differs from the checkout; build.rs must \
         rerun when any packed file changes"
    );
}

/// Each report is a function of the tree it is given. Take a file away and the
/// answer changes, although that file is still on this machine's disk: that is
/// what makes the answer the same where there is no checkout at all.
#[test]
fn reports_read_the_tree_they_are_given_and_not_the_disk() {
    let sources = engine_sources();

    assert!(stdlib_declaration_contains(sources, "json", "parse"));
    let no_decl = sources.clone().without("stdlib/json.tl");
    assert!(!stdlib_declaration_contains(&no_decl, "json", "parse"));

    assert!(stdlib_surface_has_tests(sources, "json"));
    let no_json = sources.clone().without("src/stdlib/json.rs");
    assert!(!stdlib_surface_has_tests(&no_json, "json"));

    let report = build_capabilities_report(sources, false).expect("full report");
    assert_eq!(module(&report, "decimal")["status"], "real");
    assert_eq!(module(&report, "decimal")["source_file"], "src/stdlib/decimal.rs");
    let no_decimal = sources.clone().without("src/stdlib/decimal.rs");
    let partial = build_capabilities_report(&no_decimal, false).expect("report without decimal");
    assert!(module(&partial, "decimal")["source_file"].is_null());

    let no_router = sources.clone().without("src/stdlib/mod.rs");
    let err = build_capabilities_report(&no_router, false).expect_err("no router, no report");
    assert!(err.contains("src/stdlib/mod.rs"), "{err}");
}

#[test]
fn cargo_check_applies_to_checkouts_only() {
    let dir = tempfile::tempdir().expect("temp dir");
    assert_eq!(check_cargo_metadata(dir.path()), CargoCheck::NoCheckout);
    assert_eq!(
        check_cargo_metadata(&dir.path().join("gone")),
        CargoCheck::NoCheckout
    );
    std::fs::write(dir.path().join("Cargo.toml"), "this is not a manifest").expect("write");
    assert_eq!(check_cargo_metadata(dir.path()), CargoCheck::Fails);
    assert_eq!(check_cargo_metadata(checkout()), CargoCheck::Resolves);
}

#[test]
fn cargo_feature_list_matches_the_manifest() {
    let text = std::fs::read_to_string(checkout().join("Cargo.toml")).expect("Cargo.toml");
    let manifest: toml::Table = text.parse().expect("Cargo.toml parses");
    let declared: Vec<&str> = manifest["features"]
        .as_table()
        .expect("[features]")
        .keys()
        .map(String::as_str)
        .filter(|name| *name != "default")
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let reported: Vec<&str> = cargo_features().into_keys().collect();
    assert_eq!(reported, declared);
}

#[test]
fn call_support_tells_real_functions_from_unknown_ones() {
    assert_eq!(
        call_support("fs", "cdc_offsets", "\"f\", 2, 4, 8"),
        (true, true)
    );
    assert_eq!(
        call_support("decimal", "decimal_add", "\"1\", \"2\", 2"),
        (true, true)
    );
    for module in ["fs", "decimal", "crypto"] {
        assert_eq!(
            call_support(module, "no_such_function", "\"1\""),
            (false, false),
            "{module}"
        );
    }
}

#[test]
fn build_facts_report_optional_features_as_compiled() {
    let build = build_facts();
    let capabilities = &build["capabilities"];
    for name in ["fs.cdc_offsets", "decimal"] {
        assert_eq!(capabilities[name]["compiled_in"], true, "{name}");
        assert_eq!(capabilities[name]["native"], true, "{name}");
    }
    assert_eq!(capabilities["zk"]["compiled_in"], cfg!(feature = "zk"));
    assert_eq!(capabilities["fhe"]["compiled_in"], cfg!(feature = "fhe"));
    let native = &capabilities["native_codegen"];
    assert_eq!(native["compiled_in"], true);
    // Exactly one of the two says what happened to clang.
    assert_ne!(native["clang"].is_null(), native["clang_problem"].is_null());
    assert_eq!(
        native["usable_here"],
        !native["clang"].is_null() && !native["runtime_library"].is_null()
    );
}
