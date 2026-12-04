//! Node URL conversions and module loading through the canonical delivered-source
//! runtime. Public fixtures are shared verbatim with the Node reference runner.

use super::*;

#[derive(serde::Deserialize)]
struct Fixture {
    name: String,
    files: BTreeMap<String, String>,
    expected: Vec<String>,
}

#[test]
fn shared_node_url_conversion_fixtures_execute_in_both_profiles() {
    let fixtures: Vec<Fixture> =
        serde_json::from_str(include_str!("../fixtures/node_url_conversions.json"))
            .expect("shared node:url conversion fixture schema");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for fixture in &fixtures {
            let modules = fixture
                .files
                .iter()
                .map(|(name, source)| {
                    (
                        name.as_str(),
                        definition(
                            if name.ends_with(".cjs") {
                                ModuleSyntax::CommonJs
                            } else {
                                ModuleSyntax::EsModule
                            },
                            source,
                        ),
                    )
                })
                .collect();
            let locations = fixture
                .files
                .keys()
                .map(|name| {
                    (
                        format!("{ID_PREFIX}{ROOT}/{name}"),
                        ModuleSourceLocation {
                            filename: PathBuf::from(format!("{ROOT}/{name}")),
                            url: format!("file://{ROOT}/{name}"),
                        },
                    )
                })
                .collect();
            let resolver = Arc::new(OpaqueResolver::new(modules).with_native_builtins());
            let source = entry(&resolver, "entry.mjs", ModuleSyntax::EsModule);
            let installed = ExecutionModuleResolver::new(
                &source.module.record.id,
                resolver,
                Arc::new(AllowAllPolicy),
            )
            .with_source_locations(locations);
            let result = orchestrator(lane, ModuleSyntax::EsModule)
                .execute_resolved_entry_with_resolver(&package(), &source, installed)
                .unwrap_or_else(|error| panic!("{lane:?} {}: {error}", fixture.name));
            assert_eq!(
                lines(&result),
                fixture
                    .expected
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                "{lane:?}: {}",
                fixture.name
            );
        }
    }
}
