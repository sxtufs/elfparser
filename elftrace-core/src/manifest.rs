//! The facts an APK's AndroidManifest.xml states: identity, SDK range,
//! permissions, exported components and the application flags that change how
//! the package behaves at install or launch time.

use crate::axml::{self, Element, Value};

/// What the manifest declares. Every field is optional because hostile or
/// hand-built packages routinely omit required ones.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Manifest {
    pub package: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<i64>,
    pub min_sdk: Option<i64>,
    pub target_sdk: Option<i64>,
    pub compile_sdk: Option<i64>,
    pub label: Option<String>,
    pub icon: Option<String>,
    /// The resource id `android:label` / `android:icon` name, when the
    /// manifest uses a reference instead of a literal. `apk::manifest` uses
    /// them to resolve the text through `resources.arsc`.
    pub label_ref: Option<u32>,
    pub icon_ref: Option<u32>,
    pub debuggable: Option<bool>,
    pub allow_backup: Option<bool>,
    pub extract_native_libs: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    /// Declared permissions (`uses-permission` and `uses-permission-sdk-23`).
    pub permissions: Vec<String>,
    /// Hardware/software features the package asks for (`uses-feature`).
    pub features: Vec<String>,
    pub activities: Vec<String>,
    pub services: Vec<String>,
    pub receivers: Vec<String>,
    pub providers: Vec<String>,
    /// The activity that owns the MAIN/LAUNCHER intent filter.
    pub launcher: Option<String>,
    /// Shared native libraries the package loads (`uses-native-library`).
    pub shared_libraries: Vec<String>,
}

fn reference(value: Option<&Value>) -> Option<u32> {
    match value {
        Some(Value::Reference(id)) => Some(*id),
        _ => None,
    }
}

fn component_name(raw: &str, package: Option<&str>) -> String {
    match (raw.strip_prefix('.'), package) {
        (Some(rest), Some(pkg)) => format!("{pkg}.{rest}"),
        _ => raw.to_string(),
    }
}

fn collects_launcher(element: &Element) -> bool {
    let names = |wanted_action: &str, wanted_category: &str| {
        element.children_named("intent-filter").any(|filter| {
            let action = filter
                .children_named("action")
                .any(|a| a.text("name").as_deref() == Some(wanted_action));
            let category = filter
                .children_named("category")
                .any(|c| c.text("name").as_deref() == Some(wanted_category));
            action && category
        })
    };
    names(
        "android.intent.action.MAIN",
        "android.intent.category.LAUNCHER",
    )
}

fn components(application: &Element, tag: &str, package: Option<&str>) -> Vec<String> {
    application
        .children_named(tag)
        .filter_map(|component| component.text("name"))
        .map(|name| component_name(&name, package))
        .collect()
}

/// Build the manifest facts from a parsed binary-XML tree.
pub fn from_element(root: &Element) -> Manifest {
    let mut manifest = Manifest::default();
    if root.name != "manifest" {
        return manifest;
    }
    manifest.package = root.text("package");
    manifest.version_name = root.text("versionName");
    manifest.version_code = root.integer("versionCode");
    manifest.compile_sdk = root.integer("compileSdkVersion");

    for sdk in root.children_named("uses-sdk") {
        manifest.min_sdk = sdk.integer("minSdkVersion");
        manifest.target_sdk = sdk.integer("targetSdkVersion");
    }
    for permission in root
        .children_named("uses-permission")
        .chain(root.children_named("uses-permission-sdk-23"))
    {
        if let Some(name) = permission.text("name") {
            manifest.permissions.push(name);
        }
    }
    for feature in root.children_named("uses-feature") {
        if let Some(name) = feature.text("name") {
            manifest.features.push(name);
        }
    }
    manifest.permissions.sort();
    manifest.permissions.dedup();
    manifest.features.sort();
    manifest.features.dedup();

    let Some(application) = root.children_named("application").next() else {
        return manifest;
    };
    manifest.label = application.text("label");
    manifest.icon = application.text("icon");
    manifest.label_ref = reference(application.attribute("label"));
    manifest.icon_ref = reference(application.attribute("icon"));
    manifest.debuggable = application.boolean("debuggable");
    manifest.allow_backup = application.boolean("allowBackup");
    manifest.extract_native_libs = application.boolean("extractNativeLibs");
    manifest.uses_cleartext_traffic = application.boolean("usesCleartextTraffic");

    let package = manifest.package.as_deref();
    manifest.activities = components(application, "activity", package);
    manifest.services = components(application, "service", package);
    manifest.receivers = components(application, "receiver", package);
    manifest.providers = components(application, "provider", package);
    manifest.launcher = application
        .children_named("activity")
        .find(|activity| collects_launcher(activity))
        .and_then(|activity| activity.text("name"))
        .map(|name| component_name(&name, package));
    manifest.shared_libraries = application
        .children_named("uses-native-library")
        .filter_map(|library| library.text("name"))
        .collect();
    manifest
}

/// Parse AndroidManifest.xml bytes (binary XML, as every built APK stores it).
pub fn parse(bytes: &[u8]) -> Result<Manifest, String> {
    if !axml::looks_binary(bytes) {
        return Err(
            "AndroidManifest.xml is not binary XML (a plain-text manifest is not supported)"
                .to_string(),
        );
    }
    let root = axml::parse(bytes)?;
    Ok(from_element(&root))
}
