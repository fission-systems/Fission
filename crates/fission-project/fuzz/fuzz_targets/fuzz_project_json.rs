#![no_main]

use fission_project::Project;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(16384)];
    if let Ok(project) = Project::from_json_bytes(data, "fuzz") {
        let canonical = project.to_json_text().unwrap();
        let decoded = Project::from_json_bytes(canonical.as_bytes(), "fuzz").unwrap();
        assert_eq!(decoded.to_json_text().unwrap(), canonical);
    }
});
