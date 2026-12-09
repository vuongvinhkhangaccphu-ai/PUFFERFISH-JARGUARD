use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Instant;

use crate::models::{
    ClassDetail, ClassDiffEntry, ClassDiffStatus, DecodedString, DiffReport, Finding, ScanReport,
};

pub fn diff_reports(old_report: &ScanReport, new_report: &ScanReport) -> DiffReport {
    let started = Instant::now();

    let old_classes: HashMap<&str, &ClassDetail> = old_report
        .classes
        .iter()
        .map(|c| (c.name.as_str(), c))
        .collect();
    let new_classes: HashMap<&str, &ClassDetail> = new_report
        .classes
        .iter()
        .map(|c| (c.name.as_str(), c))
        .collect();

    let old_finding_keys: HashSet<String> = old_report
        .findings
        .iter()
        .map(|f| f.dedup_key())
        .collect();
    let new_finding_keys: HashSet<String> = new_report
        .findings
        .iter()
        .map(|f| f.dedup_key())
        .collect();

    let new_findings: Vec<Finding> = new_report
        .findings
        .iter()
        .filter(|f| !old_finding_keys.contains(&f.dedup_key()))
        .cloned()
        .collect();

    let resolved_findings: Vec<Finding> = old_report
        .findings
        .iter()
        .filter(|f| !new_finding_keys.contains(&f.dedup_key()))
        .cloned()
        .collect();

    // Group new findings by class name for class-level diff rows
    let mut new_findings_by_class: HashMap<&str, Vec<Finding>> = HashMap::new();
    for f in &new_findings {
        new_findings_by_class
            .entry(f.class_name.as_str())
            .or_default()
            .push(f.clone());
    }

    let mut all_class_names: BTreeSet<&str> = BTreeSet::new();
    all_class_names.extend(old_classes.keys().copied());
    all_class_names.extend(new_classes.keys().copied());

    let mut class_diffs: Vec<ClassDiffEntry> = Vec::new();
    let mut added_classes_count = 0usize;
    let mut removed_classes_count = 0usize;
    let mut modified_classes_count = 0usize;
    let mut unchanged_classes_count = 0usize;

    for name in all_class_names {
        match (old_classes.get(name), new_classes.get(name)) {
            (None, Some(new_cls)) => {
                added_classes_count += 1;
                let added_methods: Vec<String> = new_cls
                    .methods
                    .iter()
                    .map(|m| format!("{}{}", m.name, m.descriptor))
                    .collect();
                let added_calls = collect_notable_calls(new_cls);
                let added_strings = new_cls.constant_strings.iter().take(40).cloned().collect();
                let cls_findings = new_findings_by_class
                    .get(name)
                    .cloned()
                    .unwrap_or_default();

                class_diffs.push(ClassDiffEntry {
                    class_name: name.to_string(),
                    is_shaded: new_cls.is_shaded,
                    status: ClassDiffStatus::Added,
                    added_methods,
                    removed_methods: Vec::new(),
                    modified_methods: Vec::new(),
                    added_calls,
                    removed_calls: Vec::new(),
                    added_strings,
                    added_decoded_strings: new_cls.decoded_strings.clone(),
                    new_findings: cls_findings,
                });
            }
            (Some(old_cls), None) => {
                removed_classes_count += 1;
                let removed_methods: Vec<String> = old_cls
                    .methods
                    .iter()
                    .map(|m| format!("{}{}", m.name, m.descriptor))
                    .collect();
                class_diffs.push(ClassDiffEntry {
                    class_name: name.to_string(),
                    is_shaded: old_cls.is_shaded,
                    status: ClassDiffStatus::Removed,
                    added_methods: Vec::new(),
                    removed_methods,
                    modified_methods: Vec::new(),
                    added_calls: Vec::new(),
                    removed_calls: collect_notable_calls(old_cls),
                    added_strings: Vec::new(),
                    added_decoded_strings: Vec::new(),
                    new_findings: Vec::new(),
                });
            }
            (Some(old_cls), Some(new_cls)) => {
                let (
                    added_methods,
                    removed_methods,
                    modified_methods,
                    added_calls,
                    removed_calls,
                    added_strings,
                    added_decoded_strings,
                ) = compare_class_details(old_cls, new_cls);

                let cls_findings = new_findings_by_class
                    .get(name)
                    .cloned()
                    .unwrap_or_default();

                let changed = !added_methods.is_empty()
                    || !removed_methods.is_empty()
                    || !modified_methods.is_empty()
                    || !added_calls.is_empty()
                    || !removed_calls.is_empty()
                    || !added_strings.is_empty()
                    || !added_decoded_strings.is_empty()
                    || !cls_findings.is_empty();

                if changed {
                    modified_classes_count += 1;
                    class_diffs.push(ClassDiffEntry {
                        class_name: name.to_string(),
                        is_shaded: new_cls.is_shaded,
                        status: ClassDiffStatus::Modified,
                        added_methods,
                        removed_methods,
                        modified_methods,
                        added_calls,
                        removed_calls,
                        added_strings,
                        added_decoded_strings,
                        new_findings: cls_findings,
                    });
                } else {
                    unchanged_classes_count += 1;
                }
            }
            (None, None) => {}
        }
    }

    // Sort class diffs: those with new findings first, then primary before shaded, then Added -> Modified -> Removed
    class_diffs.sort_by(|a, b| {
        b.new_findings
            .len()
            .cmp(&a.new_findings.len())
            .then_with(|| a.is_shaded.cmp(&b.is_shaded))
            .then_with(|| status_rank(a.status).cmp(&status_rank(b.status)))
            .then_with(|| a.class_name.cmp(&b.class_name))
    });

    DiffReport {
        old_metadata: old_report.metadata.clone(),
        new_metadata: new_report.metadata.clone(),
        old_risk_score: old_report.risk_score,
        new_risk_score: new_report.risk_score,
        score_delta: new_report.risk_score as i32 - old_report.risk_score as i32,
        added_classes_count,
        removed_classes_count,
        modified_classes_count,
        unchanged_classes_count,
        new_findings,
        resolved_findings,
        class_diffs,
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

fn status_rank(s: ClassDiffStatus) -> u8 {
    match s {
        ClassDiffStatus::Added => 0,
        ClassDiffStatus::Modified => 1,
        ClassDiffStatus::Removed => 2,
    }
}

#[allow(clippy::type_complexity)]
fn compare_class_details(
    old_cls: &ClassDetail,
    new_cls: &ClassDetail,
) -> (
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Vec<DecodedString>,
) {
    let old_methods: HashMap<String, _> = old_cls
        .methods
        .iter()
        .map(|m| (format!("{}{}", m.name, m.descriptor), m))
        .collect();
    let new_methods: HashMap<String, _> = new_cls
        .methods
        .iter()
        .map(|m| (format!("{}{}", m.name, m.descriptor), m))
        .collect();

    let mut added_methods = Vec::new();
    let mut removed_methods = Vec::new();
    let mut modified_methods = Vec::new();

    for (sig, new_m) in &new_methods {
        match old_methods.get(sig) {
            None => added_methods.push(sig.clone()),
            Some(old_m) => {
                let old_call_sigs: HashSet<String> =
                    old_m.calls.iter().map(|c| c.signature()).collect();
                let new_call_sigs: HashSet<String> =
                    new_m.calls.iter().map(|c| c.signature()).collect();
                if old_m.instruction_count != new_m.instruction_count
                    || old_call_sigs != new_call_sigs
                    || old_m.strings_referenced != new_m.strings_referenced
                {
                    modified_methods.push(sig.clone());
                }
            }
        }
    }

    for sig in old_methods.keys() {
        if !new_methods.contains_key(sig) {
            removed_methods.push(sig.clone());
        }
    }

    added_methods.sort();
    removed_methods.sort();
    modified_methods.sort();

    let old_calls: HashSet<String> = collect_notable_calls(old_cls).into_iter().collect();
    let new_calls: HashSet<String> = collect_notable_calls(new_cls).into_iter().collect();

    let mut added_calls: Vec<String> = new_calls.difference(&old_calls).cloned().collect();
    let mut removed_calls: Vec<String> = old_calls.difference(&new_calls).cloned().collect();
    added_calls.sort();
    removed_calls.sort();

    let old_strings: HashSet<&str> = old_cls.constant_strings.iter().map(|s| s.as_str()).collect();
    let mut added_strings: Vec<String> = new_cls
        .constant_strings
        .iter()
        .filter(|s| !old_strings.contains(s.as_str()))
        .take(50)
        .cloned()
        .collect();
    added_strings.sort();

    let old_decoded: HashSet<&str> = old_cls
        .decoded_strings
        .iter()
        .map(|d| d.decoded.as_str())
        .collect();
    let added_decoded_strings: Vec<DecodedString> = new_cls
        .decoded_strings
        .iter()
        .filter(|d| !old_decoded.contains(d.decoded.as_str()))
        .cloned()
        .collect();

    (
        added_methods,
        removed_methods,
        modified_methods,
        added_calls,
        removed_calls,
        added_strings,
        added_decoded_strings,
    )
}

fn collect_notable_calls(cls: &ClassDetail) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();
    for m in &cls.methods {
        for c in &m.calls {
            set.insert(c.signature());
        }
    }
    set.into_iter().collect()
}
