pub(crate) fn strip_warnings(code: &str) -> String {
    code.lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with("WARNING:")
                && !trimmed.starts_with("NOTICE:")
                && !trimmed.starts_with("/* WARNING")
                && !trimmed.starts_with("// WARNING")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn strip_inferred_structs(code: &str) -> String {
    let mut result = String::new();
    let mut brace_depth = 0usize;
    let mut in_struct_block = false;
    for line in code.lines() {
        let trimmed = line.trim();
        if !in_struct_block
            && (trimmed.starts_with("typedef struct")
                || trimmed.starts_with("// Inferred Structure"))
        {
            if trimmed.starts_with("// Inferred Structure") || !trimmed.contains('{') {
                if trimmed.ends_with(';') || !trimmed.starts_with("typedef struct") {
                    continue;
                }
            }
            let opens = line.bytes().filter(|&b| b == b'{').count();
            let closes = line.bytes().filter(|&b| b == b'}').count();
            brace_depth = opens.saturating_sub(closes);
            if brace_depth > 0 || !trimmed.ends_with(';') {
                in_struct_block = true;
            }
            continue;
        }
        if in_struct_block {
            let opens = line.bytes().filter(|&b| b == b'{').count();
            let closes = line.bytes().filter(|&b| b == b'}').count();
            brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
            if brace_depth == 0 && trimmed.ends_with(';') {
                in_struct_block = false;
            }
            continue;
        }
        result.push_str(line);
        result.push('\n');
    }
    result
}

#[cfg(test)]
mod tests {
    use super::strip_inferred_structs;

    #[test]
    fn strips_nested_union_aggregate_typedef_completely() {
        let code = "\
typedef struct fission_agg8 {
    union {
        struct {
            uint field_0;
        };
        struct __attribute__((packed)) {
            unsigned char _pad_0[2];
            uint field_2;
        };
        unsigned char _storage[8];
    };
} fission_agg8;
int main(void) { return 0; }
";
        let stripped = strip_inferred_structs(code);
        assert_eq!(stripped, "int main(void) { return 0; }\n");
    }
}
