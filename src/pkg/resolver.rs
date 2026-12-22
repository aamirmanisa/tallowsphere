use anyhow::Result;
use pubgrub::{
    DependencyConstraints, DependencyProvider, Dependencies, DefaultStringReporter,
    PackageResolutionStatistics, PubGrubError, Ranges, Reporter,
};
use semver::Version;
use std::cell::RefCell;
use std::collections::HashMap;

use crate::pkg::manifest::Manifest;
use crate::pkg::semver_req::VersionReq;

/// Version set type used throughout the resolver.
pub type SemverRanges = Ranges<Version>;

/// Trait for providing package version information to the resolver.
pub trait PackageRegistry {
    /// Return all available versions for a package, sorted ascending.
    fn available_versions(&self, package: &str) -> Result<Vec<Version>>;
    /// Return the dependencies of a specific package version.
    fn dependencies(&self, package: &str, version: &Version) -> Result<HashMap<String, VersionReq>>;
}

/// In-memory registry for testing. Stores packages with their versions and dependencies.
#[derive(Debug, Default)]
pub struct InMemoryRegistry {
    /// package_name -> version -> dependencies (dep_name -> version_req)
    packages: HashMap<String, HashMap<Version, HashMap<String, VersionReq>>>,
}

impl InMemoryRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a package version with its dependencies.
    pub fn add_package(&mut self, name: &str, version: Version, deps: HashMap<String, VersionReq>) {
        self.packages
            .entry(name.to_string())
            .or_default()
            .insert(version, deps);
    }
}

impl PackageRegistry for InMemoryRegistry {
    fn available_versions(&self, package: &str) -> Result<Vec<Version>> {
        match self.packages.get(package) {
            Some(versions) => {
                let mut v: Vec<Version> = versions.keys().cloned().collect();
                v.sort();
                Ok(v)
            }
            None => Ok(vec![]),
        }
    }

    fn dependencies(&self, package: &str, version: &Version) -> Result<HashMap<String, VersionReq>> {
        match self.packages.get(package).and_then(|vs| vs.get(version)) {
            Some(deps) => Ok(deps.clone()),
            None => Ok(HashMap::new()),
        }
    }
}

/// Error type surfaced by `TallowProvider` when the underlying registry fails.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RegistryError(String);

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RegistryError {}

/// PubGrub DependencyProvider implementation wrapping a PackageRegistry.
struct TallowProvider<'a> {
    registry: &'a dyn PackageRegistry,
    root_package: String,
    root_version: Version,
    root_deps: HashMap<String, VersionReq>,
    versions_cache: RefCell<HashMap<String, std::result::Result<Vec<Version>, RegistryError>>>,
    deps_cache: RefCell<
        HashMap<(String, Version), std::result::Result<HashMap<String, VersionReq>, RegistryError>>,
    >,
}

impl<'a> TallowProvider<'a> {
    fn new(
        registry: &'a dyn PackageRegistry,
        root_package: String,
        root_version: Version,
        root_deps: HashMap<String, VersionReq>,
    ) -> Self {
        Self {
            registry,
            root_package,
            root_version,
            root_deps,
            versions_cache: RefCell::new(HashMap::new()),
            deps_cache: RefCell::new(HashMap::new()),
        }
    }

    fn cached_versions(&self, package: &str) -> std::result::Result<Vec<Version>, RegistryError> {
        if let Some(cached) = self.versions_cache.borrow().get(package) {
            return cached.clone();
        }
        let result = self
            .registry
            .available_versions(package)
            .map_err(|e| RegistryError(e.to_string()));
        self.versions_cache
            .borrow_mut()
            .insert(package.to_string(), result.clone());
        result
    }

    fn cached_dependencies(
        &self,
        package: &str,
        version: &Version,
    ) -> std::result::Result<HashMap<String, VersionReq>, RegistryError> {
        let key = (package.to_string(), version.clone());
        if let Some(cached) = self.deps_cache.borrow().get(&key) {
            return cached.clone();
        }
        let result = self
            .registry
            .dependencies(package, version)
            .map_err(|e| RegistryError(e.to_string()));
        self.deps_cache.borrow_mut().insert(key, result.clone());
        result
    }
}

impl DependencyProvider for TallowProvider<'_> {
    type P = String;
    type V = Version;
    type VS = SemverRanges;
    type M = String;
    type Err = RegistryError;
    type Priority = u64;

    fn prioritize(
        &self,
        package: &String,
        range: &SemverRanges,
        _stats: &PackageResolutionStatistics,
    ) -> Self::Priority {
        // Higher priority = resolved sooner.
        // Packages with fewer matching versions should be prioritized (more constrained).
        if package == &self.root_package {
            return u64::MAX; // Root always first
        }
        match self.cached_versions(package) {
            Ok(versions) => {
                let matching = versions.iter().filter(|v| range.contains(v)).count();
                // Fewer matches = higher priority (invert count)
                u64::MAX - matching as u64
            }
            // Prioritize failing packages so choose_version surfaces the error immediately.
            Err(_) => u64::MAX,
        }
    }

    fn choose_version(
        &self,
        package: &String,
        range: &SemverRanges,
    ) -> std::result::Result<Option<Version>, RegistryError> {
        if package == &self.root_package {
            if range.contains(&self.root_version) {
                return Ok(Some(self.root_version.clone()));
            }
            return Ok(None);
        }

        let versions = self.cached_versions(package)?;
        // Return highest compatible version
        let chosen = versions.into_iter().rev().find(|v| range.contains(v));
        Ok(chosen)
    }

    fn get_dependencies(
        &self,
        package: &String,
        version: &Version,
    ) -> std::result::Result<Dependencies<String, SemverRanges, String>, RegistryError> {
        let deps = if package == &self.root_package && version == &self.root_version {
            self.root_deps.clone()
        } else {
            self.cached_dependencies(package, version)?
        };

        let mut constraints = DependencyConstraints::default();
        for (dep_name, version_req) in deps {
            constraints.insert(dep_name, version_req.to_pubgrub_range());
        }

        Ok(Dependencies::Available(constraints))
    }
}

/// Resolve all dependencies for a manifest against a registry.
///
/// Returns a map of package_name -> resolved_version for all transitive dependencies.
/// On conflict, returns a human-readable error explaining the dependency chain.
pub fn resolve_dependencies(
    manifest: &Manifest,
    registry: &dyn PackageRegistry,
) -> Result<HashMap<String, Version>> {
    let root_deps: HashMap<String, VersionReq> = manifest.dependencies.iter()
        .map(|(name, spec)| (name.clone(), spec.parsed.clone()))
        .collect();

    let provider = TallowProvider::new(
        registry,
        manifest.name.clone(),
        manifest.version.clone(),
        root_deps,
    );

    match pubgrub::resolve(&provider, manifest.name.clone(), manifest.version.clone()) {
        Ok(solution) => {
            let mut result = HashMap::new();
            for (pkg, version) in solution {
                if pkg != manifest.name {
                    result.insert(pkg, version);
                }
            }
            Ok(result)
        }
        Err(PubGrubError::NoSolution(mut derivation_tree)) => {
            derivation_tree.collapse_no_versions();
            let report = DefaultStringReporter::report(&derivation_tree);
            Err(anyhow::anyhow!("Dependency resolution failed:\n{}", report))
        }
        Err(PubGrubError::ErrorInShouldCancel(e)) => {
            Err(anyhow::anyhow!("Resolution cancelled: {:?}", e))
        }
        Err(PubGrubError::ErrorChoosingVersion { package, source }) => {
            Err(anyhow::anyhow!("Error choosing version for {}: {}", package, source))
        }
        Err(PubGrubError::ErrorRetrievingDependencies {
            package,
            version,
            source,
        }) => {
            Err(anyhow::anyhow!(
                "Error retrieving dependencies for {} {}: {}",
                package,
                version,
                source
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pkg::manifest::DependencySpec;
    use crate::pkg::semver_req::parse_version_req;

    struct CountingRegistry {
        inner: InMemoryRegistry,
        version_calls: RefCell<HashMap<String, usize>>,
        dep_calls: RefCell<HashMap<(String, Version), usize>>,
        fail_versions: HashMap<String, String>,
        fail_deps: HashMap<(String, Version), String>,
    }

    impl CountingRegistry {
        fn new(inner: InMemoryRegistry) -> Self {
            Self {
                inner,
                version_calls: RefCell::new(HashMap::new()),
                dep_calls: RefCell::new(HashMap::new()),
                fail_versions: HashMap::new(),
                fail_deps: HashMap::new(),
            }
        }

        fn version_call_count(&self, package: &str) -> usize {
            *self.version_calls.borrow().get(package).unwrap_or(&0)
        }

        fn dep_call_count(&self, package: &str, version: &Version) -> usize {
            *self
                .dep_calls
                .borrow()
                .get(&(package.to_string(), version.clone()))
                .unwrap_or(&0)
        }
    }

    impl PackageRegistry for CountingRegistry {
        fn available_versions(&self, package: &str) -> Result<Vec<Version>> {
            *self
                .version_calls
                .borrow_mut()
                .entry(package.to_string())
                .or_insert(0) += 1;
            if let Some(msg) = self.fail_versions.get(package) {
                return Err(anyhow::anyhow!("{}", msg));
            }
            self.inner.available_versions(package)
        }

        fn dependencies(
            &self,
            package: &str,
            version: &Version,
        ) -> Result<HashMap<String, VersionReq>> {
            *self
                .dep_calls
                .borrow_mut()
                .entry((package.to_string(), version.clone()))
                .or_insert(0) += 1;
            if let Some(msg) = self
                .fail_deps
                .get(&(package.to_string(), version.clone()))
            {
                return Err(anyhow::anyhow!("{}", msg));
            }
            self.inner.dependencies(package, version)
        }
    }

    fn make_manifest(name: &str, version: &str, deps: &[(&str, &str)]) -> Manifest {
        let mut dependencies = HashMap::new();
        for (dep, req) in deps {
            dependencies.insert(
                dep.to_string(),
                DependencySpec {
                    version_req_raw: req.to_string(),
                    parsed: parse_version_req(req).expect("valid version req"),
                    path: None,
                },
            );
        }
        Manifest {
            name: name.to_string(),
            version: Version::parse(version).expect("valid semver"),
            author: None,
            license: None,
            dependencies,
            workspace: None,
            licenses: None,
            policy: None,
            registries: Vec::new(),
        }
    }

    #[test]
    fn caches_versions_and_dependencies_across_resolution() {
        let mut mem = InMemoryRegistry::new();
        mem.add_package(
            "a",
            Version::parse("1.0.0").unwrap(),
            HashMap::from([("c".to_string(), parse_version_req("^1.0").unwrap())]),
        );
        mem.add_package(
            "b",
            Version::parse("1.0.0").unwrap(),
            HashMap::from([("c".to_string(), parse_version_req("^1.0").unwrap())]),
        );
        mem.add_package("c", Version::parse("1.0.0").unwrap(), HashMap::new());
        mem.add_package("c", Version::parse("1.1.0").unwrap(), HashMap::new());
        mem.add_package("c", Version::parse("2.0.0").unwrap(), HashMap::new());

        let registry = CountingRegistry::new(mem);
        let manifest = make_manifest("app", "0.1.0", &[("a", "^1.0"), ("b", "^1.0")]);

        let resolved = resolve_dependencies(&manifest, &registry).expect("resolution succeeds");
        assert_eq!(resolved.get("a"), Some(&Version::parse("1.0.0").unwrap()));
        assert_eq!(resolved.get("b"), Some(&Version::parse("1.0.0").unwrap()));
        assert_eq!(resolved.get("c"), Some(&Version::parse("1.1.0").unwrap()));

        assert_eq!(registry.version_call_count("a"), 1);
        assert_eq!(registry.version_call_count("b"), 1);
        assert_eq!(registry.version_call_count("c"), 1);
        assert_eq!(
            registry.dep_call_count("a", &Version::parse("1.0.0").unwrap()),
            1
        );
        assert_eq!(
            registry.dep_call_count("b", &Version::parse("1.0.0").unwrap()),
            1
        );
        assert_eq!(
            registry.dep_call_count("c", &Version::parse("1.1.0").unwrap()),
            1
        );
    }

    #[test]
    fn caches_repeated_provider_queries() {
        let mut mem = InMemoryRegistry::new();
        let v1 = Version::parse("1.0.0").unwrap();
        mem.add_package("lib", v1.clone(), HashMap::new());
        let registry = CountingRegistry::new(mem);

        let provider = TallowProvider::new(
            &registry,
            "app".to_string(),
            Version::parse("0.1.0").unwrap(),
            HashMap::new(),
        );
        let range = parse_version_req("^1.0").unwrap().to_pubgrub_range();
        let pkg = "lib".to_string();

        let _ = provider.prioritize(&pkg, &range, &PackageResolutionStatistics::default());
        let _ = provider.prioritize(&pkg, &range, &PackageResolutionStatistics::default());
        assert_eq!(provider.choose_version(&pkg, &range).unwrap(), Some(v1.clone()));
        assert_eq!(provider.choose_version(&pkg, &range).unwrap(), Some(v1.clone()));
        assert_eq!(registry.version_call_count("lib"), 1);

        let _ = provider.get_dependencies(&pkg, &v1).unwrap();
        let _ = provider.get_dependencies(&pkg, &v1).unwrap();
        assert_eq!(registry.dep_call_count("lib", &v1), 1);
    }

    #[test]
    fn propagates_available_versions_error() {
        let mut registry = CountingRegistry::new(InMemoryRegistry::new());
        registry
            .fail_versions
            .insert("a".to_string(), "network down".to_string());
        let manifest = make_manifest("app", "0.1.0", &[("a", "^1.0")]);

        let err = resolve_dependencies(&manifest, &registry).expect_err("should propagate error");
        let msg = err.to_string();
        assert!(msg.contains("Error choosing version for a"), "got: {msg}");
        assert!(msg.contains("network down"), "got: {msg}");
        assert_eq!(registry.version_call_count("a"), 1);
    }

    #[test]
    fn propagates_dependencies_error() {
        let mut mem = InMemoryRegistry::new();
        let v1 = Version::parse("1.0.0").unwrap();
        mem.add_package("a", v1.clone(), HashMap::new());
        let mut registry = CountingRegistry::new(mem);
        registry
            .fail_deps
            .insert(("a".to_string(), v1.clone()), "corrupt metadata".to_string());
        let manifest = make_manifest("app", "0.1.0", &[("a", "^1.0")]);

        let err = resolve_dependencies(&manifest, &registry).expect_err("should propagate error");
        let msg = err.to_string();
        assert!(
            msg.contains("Error retrieving dependencies for a 1.0.0"),
            "got: {msg}"
        );
        assert!(msg.contains("corrupt metadata"), "got: {msg}");
        assert_eq!(registry.dep_call_count("a", &v1), 1);
    }
}
