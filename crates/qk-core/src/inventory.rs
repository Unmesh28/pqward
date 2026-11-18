//! Combining cryptographic inventories (CycloneDX 1.6 CBOMs) into one.
//!
//! An inventory made by scanning the network says what servers actually
//! negotiate. One made from source code, by a tool such as CBOMkit, says what
//! the code calls. Neither knows what the other knows; merged, they are one list.
//!
//! The merge is by reference, not by meaning. Two components with the same
//! `bom-ref` and the same content are one component. The same `bom-ref` with
//! different content is an error: choosing one would silently drop what the
//! other said. Nothing is matched by name, so "AES" from one tool and "AES" from
//! another stay two entries. The inputs are untrusted: nothing here panics on
//! any JSON.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Map, Value};

/// The one format version this release merges.
const SPEC_VERSION: &str = "1.6";
/// Longest description of one source written into the merged document.
const SOURCE_TEXT_LIMIT: usize = 1024;
/// Top-level sections that are carried into the merged document, or replaced.
const HANDLED: [&str; 9] = [
    "$schema",
    "bomFormat",
    "specVersion",
    "serialNumber",
    "version",
    "metadata",
    "components",
    "services",
    "dependencies",
];
/// Parts of `metadata` that are carried over, or replaced.
const HANDLED_METADATA: [&str; 4] = ["timestamp", "tools", "component", "properties"];

/// One inventory to merge, checked by [`parse_inventory`].
#[derive(Debug, Clone)]
pub struct InventorySource {
    /// What to call it in messages and in the merged document: a file name.
    pub name: String,
    document: Map<String, Value>,
}

/// The result of a merge.
#[derive(Debug, Clone)]
pub struct MergedInventory {
    pub document: Value,
    /// Things the person merging should know, such as sections left out.
    pub notes: Vec<String>,
}

/// Read one inventory. The bytes must be a CycloneDX 1.6 JSON document whose
/// components, services and dependencies have the shapes the format gives them.
pub fn parse_inventory(name: &str, bytes: &[u8]) -> Result<InventorySource, String> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|error| format!("{name} is not JSON ({error})"))?;
    let not_cyclonedx =
        || format!("{name} is not a CycloneDX inventory: it has no `bomFormat` of \"CycloneDX\"");
    let Value::Object(document) = value else {
        return Err(not_cyclonedx());
    };
    if document.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
        return Err(not_cyclonedx());
    }
    match document.get("specVersion").and_then(Value::as_str) {
        Some(SPEC_VERSION) => {}
        Some(other) => {
            return Err(format!(
                "{name} is CycloneDX version {other:?}; this release merges version {SPEC_VERSION} only"
            ))
        }
        None => {
            return Err(format!(
                "{name} does not say which CycloneDX version it is; this release merges version {SPEC_VERSION} only"
            ))
        }
    }

    let wrong = |what: &str| format!("{name}: {what}");
    if let Some(metadata) = document.get("metadata") {
        let Some(metadata) = metadata.as_object() else {
            return Err(wrong("`metadata` is not an object"));
        };
        if let Some(component) = metadata.get("component") {
            check_parts(std::slice::from_ref(component), "metadata.component")
                .map_err(|what| wrong(&what))?;
        }
    }
    for section in ["components", "services"] {
        if let Some(parts) = document.get(section) {
            let parts = parts
                .as_array()
                .ok_or_else(|| wrong(&format!("`{section}` is not a list")))?;
            check_parts(parts, section).map_err(|what| wrong(&what))?;
        }
    }
    if let Some(dependencies) = document.get("dependencies") {
        let entries = dependencies
            .as_array()
            .ok_or_else(|| wrong("`dependencies` is not a list"))?;
        for entry in entries {
            let fields = entry
                .as_object()
                .ok_or_else(|| wrong("an entry in `dependencies` is not an object"))?;
            if !fields.get("ref").is_some_and(Value::is_string) {
                return Err(wrong("an entry in `dependencies` has no `ref`"));
            }
            for list in ["dependsOn", "provides"] {
                let well_formed = match fields.get(list) {
                    None => true,
                    Some(Value::Array(items)) => items.iter().all(Value::is_string),
                    Some(_) => false,
                };
                if !well_formed {
                    return Err(wrong(&format!(
                        "a `{list}` in `dependencies` is not a list of references"
                    )));
                }
            }
        }
    }
    Ok(InventorySource {
        name: name.to_string(),
        document,
    })
}

/// Components or services, and the components nested in them: each an object,
/// each `bom-ref` a string. Nesting depth is bounded by the JSON parser.
fn check_parts(parts: &[Value], section: &str) -> Result<(), String> {
    for part in parts {
        let Some(fields) = part.as_object() else {
            return Err(format!("an entry in `{section}` is not an object"));
        };
        if fields
            .get("bom-ref")
            .is_some_and(|value| !value.is_string())
        {
            return Err(format!("a `bom-ref` in `{section}` is not text"));
        }
        if let Some(nested) = fields.get("components") {
            let nested = nested
                .as_array()
                .ok_or_else(|| format!("a nested `components` in `{section}` is not a list"))?;
            check_parts(nested, section)?;
        }
    }
    Ok(())
}

/// The four lists a merged inventory is built from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Component = 0,
    Service = 1,
    ToolComponent = 2,
    ToolService = 3,
}

/// Where a reference was first used.
#[derive(Clone, Copy)]
enum Place {
    /// The reference of an entry in one of the four lists.
    Entry(Kind, usize),
    /// Somewhere inside an entry, which is compared as a whole.
    Inside,
}

struct Seen {
    source: usize,
    place: Place,
}

#[derive(Default)]
struct Dependency {
    depends_on: Vec<String>,
    provides: Vec<String>,
    known: HashSet<(bool, String)>,
}

struct Merger<'a> {
    sources: &'a [InventorySource],
    /// Components, services, tool components and tool services, by [`Kind`].
    lists: [Vec<Value>; 4],
    references: HashMap<String, Seen>,
    /// Entries without a reference, by their text, so an exact repeat is dropped.
    unreferenced: HashSet<String>,
    dependency_order: Vec<String>,
    dependencies: HashMap<String, Dependency>,
}

/// The text of a value with the fields of every object in one fixed order, so
/// that two entries that say the same thing have the same text.
fn canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(fields) => {
            let mut names: Vec<&String> = fields.keys().collect();
            names.sort_unstable();
            out.push('{');
            for name in names {
                out.push_str(&Value::String(name.clone()).to_string());
                out.push(':');
                if let Some(field) = fields.get(name) {
                    canonical(field, out);
                }
                out.push(',');
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for item in items {
                canonical(item, out);
                out.push(',');
            }
            out.push(']');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

/// Every `bom-ref` defined anywhere inside a value: its own, and those of
/// nested components and services, of evidence, and of anything else the format
/// lets carry one. Fields that point at a reference have other names
/// (`ref`, `dependsOn`, `algorithmRef`), so they are not picked up. Depth is
/// bounded by the JSON parser.
fn references_in<'v>(value: &'v Value, found: &mut Vec<&'v str>) {
    match value {
        Value::Object(fields) => {
            for (name, field) in fields {
                match field {
                    Value::String(reference) if name == "bom-ref" => found.push(reference),
                    other => references_in(other, found),
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                references_in(item, found);
            }
        }
        _ => {}
    }
}

impl Merger<'_> {
    fn conflict(&self, reference: &str, first: usize, second: usize) -> String {
        let name = |index: usize| self.sources.get(index).map_or("?", |s| s.name.as_str());
        format!(
            "the reference {reference:?} is used for different things in {} and {}. Nothing was merged: remove or rename one of them",
            name(first),
            name(second)
        )
    }

    /// Add an entry from `source` to one of the lists, unless it is already there.
    fn add(&mut self, part: &Value, source: usize, kind: Kind) -> Result<(), String> {
        let own = part.get("bom-ref").and_then(Value::as_str);
        if let Some(seen) = own.and_then(|reference| self.references.get(reference)) {
            let same = match seen.place {
                Place::Entry(seen_kind, index) => {
                    seen_kind == kind && self.lists[kind as usize].get(index) == Some(part)
                }
                Place::Inside => false,
            };
            if same {
                return Ok(());
            }
            return Err(self.conflict(own.unwrap_or_default(), seen.source, source));
        }
        if own.is_none() {
            let mut text = String::from(match kind {
                Kind::Component => "c",
                Kind::Service => "s",
                Kind::ToolComponent => "t",
                Kind::ToolService => "u",
            });
            canonical(part, &mut text);
            if !self.unreferenced.insert(text) {
                return Ok(());
            }
        }

        let mut inside = Vec::new();
        references_in(part, &mut inside);
        let mut within = HashSet::new();
        for reference in &inside {
            if let Some(seen) = self.references.get(*reference) {
                return Err(self.conflict(reference, seen.source, source));
            }
            if !within.insert(*reference) {
                return Err(self.conflict(reference, source, source));
            }
        }
        let list = &mut self.lists[kind as usize];
        let index = list.len();
        list.push(part.clone());
        // An entry's own reference is the first one found in it only if it is a
        // direct field; compare by identity of the text, not by position.
        let mut own_placed = false;
        for reference in inside {
            let place = if !own_placed && Some(reference) == own {
                own_placed = true;
                Place::Entry(kind, index)
            } else {
                Place::Inside
            };
            self.references
                .insert(reference.to_string(), Seen { source, place });
        }
        Ok(())
    }

    fn depend(&mut self, entry: &Value) {
        let Some(reference) = entry.get("ref").and_then(Value::as_str) else {
            return;
        };
        if !self.dependencies.contains_key(reference) {
            self.dependency_order.push(reference.to_string());
        }
        let dependency = self.dependencies.entry(reference.to_string()).or_default();
        for (provides, key) in [(false, "dependsOn"), (true, "provides")] {
            for item in entry
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if dependency.known.insert((provides, item.to_string())) {
                    let list = if provides {
                        &mut dependency.provides
                    } else {
                        &mut dependency.depends_on
                    };
                    list.push(item.to_string());
                }
            }
        }
    }
}

/// The tools named in one inventory's metadata, in the current form: components
/// and services. The older list form is restated as components.
fn tools_of(metadata: Option<&Map<String, Value>>) -> (Vec<Value>, Vec<Value>) {
    let objects = |value: Option<&Value>| -> Vec<Value> {
        value
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|entry| entry.is_object())
            .cloned()
            .collect()
    };
    match metadata.and_then(|metadata| metadata.get("tools")) {
        Some(Value::Object(tools)) => (
            objects(tools.get("components")),
            objects(tools.get("services")),
        ),
        Some(Value::Array(legacy)) => {
            let components = legacy
                .iter()
                .filter_map(|tool| {
                    let name = tool.get("name")?.as_str()?;
                    let mut component = json!({ "type": "application", "name": name });
                    if let Some(version) = tool.get("version").and_then(Value::as_str) {
                        component["version"] = json!(version);
                    }
                    if let Some(vendor) = tool.get("vendor").and_then(Value::as_str) {
                        component["publisher"] = json!(vendor);
                    }
                    Some(component)
                })
                .collect();
            (components, Vec::new())
        }
        _ => (Vec::new(), Vec::new()),
    }
}

/// One line saying where a source came from: its name, when it was made, and
/// the properties its own metadata carries (CBOMkit puts the repository and
/// commit there). Cut at a fixed length.
fn describe_source(source: &InventorySource) -> String {
    let metadata = source.document.get("metadata").and_then(Value::as_object);
    let mut text = source.name.clone();
    if let Some(made) = metadata
        .and_then(|metadata| metadata.get("timestamp"))
        .and_then(Value::as_str)
    {
        text.push_str("; made ");
        text.push_str(made);
    }
    for property in metadata
        .and_then(|metadata| metadata.get("properties"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let (Some(name), Some(value)) = (
            property.get("name").and_then(Value::as_str),
            property.get("value").and_then(Value::as_str),
        ) {
            text.push_str(&format!("; {name}={value}"));
        }
        if text.len() > SOURCE_TEXT_LIMIT {
            break;
        }
    }
    if text.len() > SOURCE_TEXT_LIMIT {
        let mut end = SOURCE_TEXT_LIMIT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// A BOM-Link to a source, `urn:cdx:<serial>/<version>`, when it has a serial
/// number of the usual form.
fn bom_link(source: &InventorySource) -> Option<String> {
    let serial = source.document.get("serialNumber")?.as_str()?;
    let uuid = serial.strip_prefix("urn:uuid:")?;
    let well_formed = uuid.len() == 36
        && uuid.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        });
    if !well_formed {
        return None;
    }
    let version = source
        .document
        .get("version")
        .and_then(Value::as_u64)
        .filter(|version| *version >= 1)
        .unwrap_or(1);
    Some(format!("urn:cdx:{uuid}/{version}"))
}

/// Merge inventories into a new one. `tool_version`, `serial` and `timestamp`
/// are passed in, so the result is a pure function of its inputs.
pub fn merge_inventories(
    sources: &[InventorySource],
    tool_version: &str,
    serial: &str,
    timestamp: &str,
) -> Result<MergedInventory, String> {
    let mut merger = Merger {
        sources,
        lists: [Vec::new(), Vec::new(), Vec::new(), Vec::new()],
        references: HashMap::new(),
        unreferenced: HashSet::new(),
        dependency_order: Vec::new(),
        dependencies: HashMap::new(),
    };
    // This tool is listed first. It has no reference, so it cannot conflict.
    let this_tool = json!({
        "type": "application",
        "name": "quantumkit",
        "version": tool_version,
    });
    merger.add(&this_tool, usize::MAX, Kind::ToolComponent)?;
    let mut merged_from = Vec::new();
    let mut links: Vec<Value> = Vec::new();
    let mut notes = Vec::new();

    for (index, source) in sources.iter().enumerate() {
        let document = &source.document;
        let metadata = document.get("metadata").and_then(Value::as_object);

        // What the inventory is about becomes one more entry: a merged
        // inventory is about several things, not one.
        if let Some(subject) = metadata.and_then(|metadata| metadata.get("component")) {
            merger.add(subject, index, Kind::Component)?;
        }
        for (section, kind) in [("components", Kind::Component), ("services", Kind::Service)] {
            for part in document
                .get(section)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                merger.add(part, index, kind)?;
            }
        }
        for entry in document
            .get("dependencies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            merger.depend(entry);
        }

        // Tools go through the same check as everything else: named once
        // however many inventories name them, and a reference of theirs is as
        // much a reference as any other.
        let (components, services) = tools_of(metadata);
        for tool in &components {
            merger.add(tool, index, Kind::ToolComponent)?;
        }
        for tool in &services {
            merger.add(tool, index, Kind::ToolService)?;
        }

        merged_from.push(json!({
            "name": "quantumkit:merged-from",
            "value": describe_source(source),
        }));
        if let Some(url) = bom_link(source) {
            if !links.iter().any(|link| link["url"] == url.as_str()) {
                links.push(json!({ "type": "bom", "url": url, "comment": source.name }));
            }
        }

        let mut left_out: Vec<String> = document
            .keys()
            .filter(|key| !HANDLED.contains(&key.as_str()))
            .map(|key| format!("`{key}`"))
            .collect();
        left_out.extend(
            metadata
                .into_iter()
                .flat_map(Map::keys)
                .filter(|key| !HANDLED_METADATA.contains(&key.as_str()))
                .map(|key| format!("`metadata.{key}`")),
        );
        if !left_out.is_empty() {
            notes.push(format!(
                "{} has {}, which a merge does not carry over",
                source.name,
                left_out.join(", ")
            ));
        }
    }

    let dependencies: Vec<Value> = merger
        .dependency_order
        .iter()
        .filter_map(|reference| {
            let dependency = merger.dependencies.get(reference)?;
            let mut entry = json!({ "ref": reference });
            if !dependency.depends_on.is_empty() {
                entry["dependsOn"] = json!(dependency.depends_on);
            }
            if !dependency.provides.is_empty() {
                entry["provides"] = json!(dependency.provides);
            }
            Some(entry)
        })
        .collect();

    let [components, services, tool_components, tool_services] = merger.lists;
    let mut tools = json!({ "components": tool_components });
    if !tool_services.is_empty() {
        tools["services"] = json!(tool_services);
    }
    let mut document = json!({
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": tools,
            "properties": merged_from,
        },
        "components": components,
        "dependencies": dependencies,
    });
    if !services.is_empty() {
        document["services"] = json!(services);
    }
    if !links.is_empty() {
        document["externalReferences"] = json!(links);
    }
    Ok(MergedInventory { document, notes })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERIAL: &str = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79";
    const TIME: &str = "2026-11-18T12:00:00Z";

    fn source(name: &str, document: Value) -> InventorySource {
        parse_inventory(name, document.to_string().as_bytes()).unwrap()
    }

    fn base() -> Value {
        json!({ "bomFormat": "CycloneDX", "specVersion": "1.6" })
    }

    fn merged(sources: &[InventorySource]) -> MergedInventory {
        merge_inventories(sources, "9.9.9", SERIAL, TIME).unwrap()
    }

    #[test]
    fn an_empty_inventory_merges_into_an_empty_one() {
        let result = merged(&[source("a.json", base()), source("b.json", base())]);
        assert_eq!(result.document["components"], json!([]));
        assert_eq!(result.document["dependencies"], json!([]));
        assert_eq!(result.document["serialNumber"], SERIAL);
        assert_eq!(result.document["metadata"]["timestamp"], TIME);
        assert!(result.document.get("services").is_none());
        assert!(result.document.get("externalReferences").is_none());
        assert!(result.notes.is_empty());
    }

    #[test]
    fn a_link_is_made_only_from_a_well_formed_serial_number() {
        let link = |serial: Value, version: Value| {
            let mut document = base();
            document["serialNumber"] = serial;
            document["version"] = version;
            bom_link(&source("a.json", document))
        };
        assert_eq!(
            link(json!(SERIAL), json!(3)).as_deref(),
            Some("urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/3")
        );
        assert_eq!(
            link(json!(SERIAL), json!("three")).as_deref(),
            Some("urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1")
        );
        assert_eq!(
            link(json!("3e671687-395b-41f5-a30f-a58921a69b79"), json!(1)),
            None
        );
        assert_eq!(link(json!("urn:uuid:not-a-uuid"), json!(1)), None);
        assert_eq!(
            link(
                json!("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b7/x"),
                json!(1)
            ),
            None
        );
        assert_eq!(link(json!(7), json!(1)), None);
    }

    #[test]
    fn the_description_of_a_source_is_cut_at_the_limit_on_a_character_boundary() {
        let mut document = base();
        document["metadata"] = json!({
            "timestamp": TIME,
            "properties": [
                { "name": "note", "value": "é".repeat(2000) },
                { "name": "never", "value": "reached" },
            ],
        });
        let text = describe_source(&source("a.json", document));
        assert!(text.len() <= SOURCE_TEXT_LIMIT);
        assert!(text.starts_with("a.json; made 2026-11-18T12:00:00Z; note=é"));
        assert!(!text.contains("never"));
    }

    #[test]
    fn a_reference_used_twice_inside_one_inventory_is_an_error() {
        let mut document = base();
        document["components"] = json!([
            { "type": "library", "name": "x", "bom-ref": "same" },
            { "type": "library", "name": "y", "bom-ref": "same" },
        ]);
        let error =
            merge_inventories(&[source("a.json", document)], "1", SERIAL, TIME).unwrap_err();
        assert!(error.contains("\"same\""), "{error}");
    }

    #[test]
    fn a_tool_and_a_component_sharing_a_reference_is_an_error() {
        let mut document = base();
        document["metadata"] = json!({
            "tools": { "components": [{ "type": "application", "name": "scanner", "bom-ref": "x" }] },
        });
        document["components"] = json!([{ "type": "library", "name": "lib", "bom-ref": "x" }]);
        let error =
            merge_inventories(&[source("a.json", document)], "1", SERIAL, TIME).unwrap_err();
        assert!(error.contains("\"x\""), "{error}");
    }

    #[test]
    fn the_same_tool_named_by_two_inventories_is_listed_once() {
        let tool =
            json!({ "type": "application", "name": "scanner", "version": "2", "bom-ref": "t" });
        let with_tool = |name: &str| {
            let mut document = base();
            document["metadata"] = json!({ "tools": { "components": [tool.clone()] } });
            source(name, document)
        };
        let result = merged(&[with_tool("a.json"), with_tool("b.json")]);
        let tools = result.document["metadata"]["tools"]["components"]
            .as_array()
            .unwrap();
        assert_eq!(tools.len(), 2, "{tools:?}");
        assert_eq!(tools[1], tool);
    }

    /// Two inventories that each use the reference "x", for different things,
    /// in the place `put` chooses.
    fn conflicting(put: impl Fn(&mut Value, &str)) -> String {
        let mut first = base();
        put(&mut first, "one meaning");
        let mut second = base();
        put(&mut second, "another meaning");
        merge_inventories(
            &[source("a.json", first), source("b.json", second)],
            "1",
            SERIAL,
            TIME,
        )
        .expect_err("one reference with two meanings was merged")
    }

    #[test]
    fn a_reference_is_tracked_wherever_the_format_lets_one_be_defined() {
        // A service inside a service.
        let error = conflicting(|document, meaning| {
            document["services"] = json!([{
                "name": "outer",
                "services": [{ "bom-ref": "x", "name": meaning }],
            }]);
        });
        assert!(error.contains("\"x\""), "{error}");

        // A tool.
        let error = conflicting(|document, meaning| {
            document["metadata"] = json!({
                "tools": { "components": [{ "type": "application", "bom-ref": "x", "name": meaning }] },
            });
        });
        assert!(error.contains("\"x\""), "{error}");

        // A place in the source code where something was found.
        let error = conflicting(|document, meaning| {
            document["components"] = json!([{
                "type": "library",
                "name": "lib",
                "evidence": { "occurrences": [{ "bom-ref": "x", "location": meaning }] },
            }]);
        });
        assert!(error.contains("\"x\""), "{error}");

        // And across kinds: a nested service in one, a component in the other.
        let mut first = base();
        first["services"] =
            json!([{ "name": "outer", "services": [{ "bom-ref": "x", "name": "s" }] }]);
        let mut second = base();
        second["components"] = json!([{ "type": "library", "bom-ref": "x", "name": "c" }]);
        assert!(merge_inventories(
            &[source("a.json", first), source("b.json", second)],
            "1",
            SERIAL,
            TIME
        )
        .is_err());
    }

    #[test]
    fn entries_without_a_reference_are_the_same_whatever_order_their_fields_are_in() {
        let first = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"lib","version":"1"}]}"#;
        let second = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"version":"1","name":"lib","type":"library"}]}"#;
        let result = merged(&[
            parse_inventory("a.json", first.as_bytes()).unwrap(),
            parse_inventory("b.json", second.as_bytes()).unwrap(),
        ]);
        assert_eq!(result.document["components"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn many_tools_do_not_take_forever() {
        // 40,000 distinct tools took 98 seconds when each was compared with all
        // the ones before it.
        let tools: Vec<Value> = (0..40_000)
            .map(|n| json!({ "type": "application", "name": format!("tool-{n}") }))
            .collect();
        let mut document = base();
        document["metadata"] = json!({ "tools": { "components": tools } });
        let input = source("a.json", document);
        let started = std::time::Instant::now();
        let result = merged(&[input.clone(), input]);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
        assert_eq!(
            result.document["metadata"]["tools"]["components"]
                .as_array()
                .unwrap()
                .len(),
            40_001
        );
    }

    #[test]
    fn metadata_that_is_not_carried_over_is_named() {
        let mut document = base();
        document["metadata"] = json!({ "authors": [{ "name": "someone" }], "timestamp": TIME });
        document["compositions"] = json!([]);
        let result = merged(&[source("a.json", document)]);
        assert_eq!(result.notes.len(), 1);
        assert!(
            result.notes[0].contains("`compositions`"),
            "{:?}",
            result.notes
        );
        assert!(
            result.notes[0].contains("`metadata.authors`"),
            "{:?}",
            result.notes
        );
    }

    #[test]
    fn nothing_panics_on_json_of_the_wrong_shape() {
        for text in [
            "null",
            "{}",
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":7}"#,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":[]}}"#,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":7,"properties":7}}"#,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"components":7}]}"#,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","services":[7]}"#,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","dependencies":[{"ref":"a","provides":[7]}]}"#,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":[7,{"name":7},{"name":"t","version":7}]}}"#,
        ] {
            if let Ok(parsed) = parse_inventory("x.json", text.as_bytes()) {
                let _ = merge_inventories(&[parsed.clone(), parsed], "1", SERIAL, TIME);
            }
        }
    }
}
