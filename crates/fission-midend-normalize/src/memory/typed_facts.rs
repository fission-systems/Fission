use super::partition::{
    MemoryAccessKind, MemoryEscapeClass,
    collect_partitioned_memory_accesses_with_structured_accesses,
    type_byte_size_with_pointer_bytes,
};
use crate::analysis::defuse::DefinitionDependencyMap;
use crate::prelude::*;
use fission_midend_core::wave_stats::{
    add_object_root_fact_promotions, add_surface_fact_promotions, add_typed_fact_conflicts,
    add_typed_fact_evidences,
};
use fission_signatures::win_types::WindowsStructures;
use indexmap::IndexMap;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub(super) struct TypedAccessFacts {
    pub(super) ty: NirType,
    pub(super) loads: usize,
    pub(super) stores: usize,
}

impl Default for TypedAccessFacts {
    fn default() -> Self {
        Self {
            ty: NirType::Unknown,
            loads: 0,
            stores: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct TypedObjectFacts {
    pub(super) object: ObjectFact,
    pub(super) accesses: BTreeMap<u32, TypedAccessFacts>,
    pub(super) shape: TypedObjectShape,
    pub(super) resolved_struct_name: Option<String>,
}

impl Default for TypedObjectFacts {
    fn default() -> Self {
        Self {
            object: ObjectFact {
                root: 0,
                storage_class: StorageClass::Unknown,
                escaped: false,
                interval_set: Vec::new(),
                type_hint: None,
            },
            accesses: BTreeMap::new(),
            shape: TypedObjectShape {
                fields: Vec::new(),
                array_runs: Vec::new(),
                opaque_ranges: Vec::new(),
                confidence: 0,
            },
            resolved_struct_name: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct TypedFactInventory {
    pub(super) store: TypedFactStore,
    pub(super) objects: IndexMap<String, TypedObjectFacts>,
}

fn merge_field_ty(current: &NirType, candidate: &NirType, pointer_bytes: u32) -> NirType {
    if *current == NirType::Unknown {
        return candidate.clone();
    }
    if *candidate == NirType::Unknown {
        return current.clone();
    }
    let cur_w = type_byte_size_with_pointer_bytes(current, pointer_bytes).unwrap_or(0);
    let cand_w = type_byte_size_with_pointer_bytes(candidate, pointer_bytes).unwrap_or(0);
    if cand_w > cur_w {
        candidate.clone()
    } else {
        current.clone()
    }
}

fn infer_storage_class(binding: &PreHirBinding) -> StorageClass {
    match binding.origin {
        Some(NirBindingOrigin::ParamIndex(_)) => StorageClass::Param,
        Some(
            NirBindingOrigin::StackOffset(_)
            | NirBindingOrigin::DerivedFromStackOffset(_)
            | NirBindingOrigin::HomeSlot(_)
            | NirBindingOrigin::OutgoingArgSlot(_)
            | NirBindingOrigin::ReturnScaffold,
        ) => StorageClass::StackLocal,
        _ => StorageClass::Unknown,
    }
}

fn stable_name_root(name: &str) -> ObjectRootId {
    let mut hash = 0i64;
    for byte in name.bytes() {
        hash = hash.wrapping_mul(131).wrapping_add(i64::from(byte));
    }
    hash.saturating_neg().saturating_sub(1)
}

fn object_root_id(binding: &PreHirBinding) -> ObjectRootId {
    match binding.origin {
        Some(NirBindingOrigin::ParamIndex(index)) => 1_000_000 + index as i64,
        Some(NirBindingOrigin::StackOffset(offset))
        | Some(NirBindingOrigin::HomeSlot(offset))
        | Some(NirBindingOrigin::OutgoingArgSlot(offset))
        | Some(NirBindingOrigin::DerivedFromStackOffset(offset)) => offset,
        Some(NirBindingOrigin::ReturnScaffold) => 2_000_000,
        Some(NirBindingOrigin::VaRegion) => 3_000_000,
        Some(NirBindingOrigin::Temp)
        | Some(NirBindingOrigin::TempPreserved)
        | Some(NirBindingOrigin::EntryFloatRegister { .. }) => stable_name_root(&binding.name),
        None => stable_name_root(&binding.name),
    }
}

fn candidate_struct_name(
    surface_type_name: Option<&str>,
    structures: &WindowsStructures,
) -> Option<String> {
    let type_name = surface_type_name?.trim();
    if structures.get(type_name).is_some() {
        return Some(type_name.to_string());
    }
    for prefix in ["LP", "P"] {
        if let Some(candidate) = type_name.strip_prefix(prefix)
            && structures.get(candidate).is_some()
        {
            return Some(candidate.to_string());
        }
    }
    None
}

fn infer_struct_name_from_offsets(
    accesses: &BTreeMap<u32, TypedAccessFacts>,
    inferred_size: u32,
    is_64bit: bool,
    structures: &WindowsStructures,
) -> (Option<String>, usize) {
    let accessed_offsets: crate::HashSet<u32> = accesses.keys().copied().collect();

    // Collect candidates where every accessed offset maps to a declared field.
    // Score each by how many struct fields are NOT covered by the accesses (extra_fields).
    // The struct with the fewest extra fields is the most specific match.
    // `with_size` is the size-indexed form of the filter this used to open
    // with: iterate everything, discard every struct whose width-appropriate
    // size is not exactly `inferred_size`. With the packed corpus that filter
    // would have to decode all 22,674 entries per call.
    let mut candidates: Vec<(String, usize)> = structures
        .with_size(is_64bit, inferred_size)
        .into_iter()
        .filter_map(|def| {
            let name = &def.name;
            let all_match = accessed_offsets.iter().all(|offset| {
                def.fields.iter().any(|field| {
                    let fo = if is_64bit {
                        field.offset_64 as u32
                    } else {
                        field.offset_32 as u32
                    };
                    fo == *offset
                })
            });
            if !all_match {
                return None;
            }
            // Count struct fields whose offset is NOT in the access set (extra).
            let extra = def
                .fields
                .iter()
                .filter(|f| {
                    let fo = if is_64bit {
                        f.offset_64 as u32
                    } else {
                        f.offset_32 as u32
                    };
                    !accessed_offsets.contains(&fo)
                })
                .count();
            Some((name.clone(), extra))
        })
        .collect();

    if candidates.is_empty() {
        return (None, 0);
    }

    // Keep only the most-specific tier (fewest extra fields).
    let min_extra = candidates.iter().map(|(_, e)| *e).min().unwrap_or(0);
    candidates.retain(|(_, e)| *e == min_extra);

    let conflict_count = candidates.len().saturating_sub(1);
    if candidates.len() == 1 {
        (Some(candidates.remove(0).0), conflict_count)
    } else {
        (None, conflict_count)
    }
}

fn allows_ambient_windows_struct_inference(func: &PreHirFunction) -> bool {
    // `X86_32` also covers 32-bit Linux; without a target-OS fact the
    // Windows struct catalog only applies to the Win64 ABI.
    func.is_64bit && func.calling_convention == CallingConvention::WindowsX64
}

pub(super) fn inferred_aggregate_size(
    accesses: &BTreeMap<u32, TypedAccessFacts>,
    pointer_bytes: u32,
) -> Option<u32> {
    let mut max_end = 0u32;
    for (&offset, facts) in accesses {
        let width = type_byte_size_with_pointer_bytes(&facts.ty, pointer_bytes)
            .unwrap_or(1)
            .max(1);
        max_end = max_end.max(offset.saturating_add(width));
    }
    (max_end > 0).then_some(max_end)
}

pub(super) fn should_infer_aggregate(accesses: &BTreeMap<u32, TypedAccessFacts>) -> bool {
    if accesses.len() >= 2 {
        return true;
    }
    accesses.keys().any(|offset| *offset != 0)
}

/// Convert a direct C pointer-element add back to the byte offset used by
/// object-layout facts. `PtrOffset` is already byte-based, while a surviving
/// `Binary(Add/Sub)` on a concrete `T *` is an element count (`p + 2` means
/// `2 * sizeof(T)`).
fn object_layout_byte_offset(
    access: &super::partition::PartitionedMemoryAccess,
    binding: &PreHirBinding,
    pointer_bytes: u32,
) -> Option<u32> {
    if access.const_offset < 0 {
        return None;
    }

    fn strip_casts(expr: &PreHirExpr) -> &PreHirExpr {
        match expr {
            PreHirExpr::Cast { expr, .. } => strip_casts(expr),
            _ => expr,
        }
    }

    let direct_element_offset = match strip_casts(&access.ptr) {
        PreHirExpr::Binary { op, lhs, rhs, .. } if matches!(lhs.as_ref(), PreHirExpr::Var(name) if name == &binding.name) =>
        {
            let PreHirExpr::Const(value, _) = rhs.as_ref() else {
                return Some(access.const_offset as u32);
            };
            match op {
                PreHirBinaryOp::Add => Some(*value),
                PreHirBinaryOp::Sub => value.checked_neg(),
                _ => None,
            }
        }
        _ => None,
    };

    let Some(element_offset) = direct_element_offset else {
        return Some(access.const_offset as u32);
    };
    if element_offset != access.const_offset || element_offset < 0 {
        return Some(access.const_offset as u32);
    }
    let NirType::Ptr(pointee) = &binding.ty else {
        return Some(access.const_offset as u32);
    };
    let Some(element_size) =
        type_byte_size_with_pointer_bytes(pointee, pointer_bytes).filter(|size| *size > 1)
    else {
        return Some(access.const_offset as u32);
    };
    element_offset
        .checked_mul(i64::from(element_size))
        .and_then(|offset| u32::try_from(offset).ok())
}

pub(super) fn collect_typed_fact_inventory(
    func: &PreHirFunction,
    record_stats: bool,
) -> TypedFactInventory {
    let structures = WindowsStructures::try_new().ok();
    let tracked = func
        .locals
        .iter()
        .chain(func.params.iter())
        .filter(|binding| matches!(binding.ty, NirType::Ptr(_)))
        .map(|binding| (binding.name.clone(), binding.clone()))
        .collect::<IndexMap<_, _>>();

    if tracked.is_empty() {
        return TypedFactInventory::default();
    }

    let pointer_bytes = if func.is_64bit { 8 } else { 4 };
    let dependencies = DefinitionDependencyMap::build(&func.body);
    let tracked_roots = tracked.keys().cloned().collect::<crate::HashSet<_>>();
    // The roots are the same for every access, so the closure over the
    // identity dependencies is built for the first access that asks and read
    // by the rest, instead of once per access.
    let identity = std::cell::OnceCell::new();
    let mut inventory = TypedFactInventory::default();

    for access in
        collect_partitioned_memory_accesses_with_structured_accesses(&func.body, func.is_64bit)
    {
        // Fixed aggregate fields are inferred only from constant byte offsets.
        // Keep runtime-indexed array accesses out of the structure shape even
        // though the partition collector records their element stride.
        if access.stride.is_some() {
            continue;
        }
        let PreHirExpr::Var(name) = &access.base else {
            continue;
        };
        if !tracked.contains_key(name.as_str()) {
            continue;
        }
        let Some(access_binding) = tracked.get(name.as_str()) else {
            continue;
        };
        let Some(byte_offset) = object_layout_byte_offset(&access, access_binding, pointer_bytes)
        else {
            continue;
        };
        let mut identity_roots = identity
            .get_or_init(|| dependencies.identity_reachability(&tracked_roots))
            .roots_reaching(name)
            .into_iter()
            .collect::<Vec<_>>();
        if identity_roots.is_empty() {
            identity_roots.push(name.clone());
        }
        identity_roots.sort_unstable();

        for key in identity_roots {
            let Some(binding) = tracked.get(key.as_str()) else {
                continue;
            };
            let entry = inventory
                .objects
                .entry(key.clone())
                .or_insert_with(|| TypedObjectFacts {
                    object: ObjectFact {
                        root: object_root_id(binding),
                        storage_class: infer_storage_class(binding),
                        escaped: false,
                        interval_set: Vec::new(),
                        type_hint: binding.surface_type_name.clone(),
                    },
                    accesses: BTreeMap::new(),
                    shape: TypedObjectShape {
                        fields: Vec::new(),
                        array_runs: Vec::new(),
                        opaque_ranges: Vec::new(),
                        confidence: 0,
                    },
                    resolved_struct_name: None,
                });
            let facts = entry.accesses.entry(byte_offset).or_default();
            facts.ty = merge_field_ty(&facts.ty, &access.access_ty, pointer_bytes);
            match access.kind {
                MemoryAccessKind::Load => facts.loads += 1,
                MemoryAccessKind::Store => facts.stores += 1,
            }
            let interval_end = byte_offset.saturating_add(
                type_byte_size_with_pointer_bytes(&access.access_ty, pointer_bytes)
                    .unwrap_or(1)
                    .max(1),
            );
            entry.object.interval_set.push((byte_offset, interval_end));
            let escape = access.partition_key().escape_class != MemoryEscapeClass::NonEscaping;
            entry.object.escaped |= escape;
            inventory.store.evidences.push(FactEvidence {
                source: FactEvidenceSource::Partition,
                confidence: if escape { 96 } else { 160 },
                kind: FactEvidenceKind::ObjectRoot,
                subject: format!("{key}@0x{byte_offset:x}"),
            });
        }
    }

    let mut typed_fact_conflicts = 0usize;
    for (binding_name, facts) in &mut inventory.objects {
        facts.object.interval_set.sort_unstable();
        facts.object.interval_set.dedup();

        if let Some(type_hint) = facts.object.type_hint.as_ref() {
            inventory.store.evidences.push(FactEvidence {
                source: FactEvidenceSource::ExplicitType,
                confidence: 224,
                kind: FactEvidenceKind::TypedShape,
                subject: format!("{binding_name}:{type_hint}"),
            });
        }

        let inferred_size =
            inferred_aggregate_size(&facts.accesses, pointer_bytes).unwrap_or_default();
        let resolved_struct_name = structures
            .as_ref()
            .and_then(|structures| {
                candidate_struct_name(facts.object.type_hint.as_deref(), structures)
                    .map(|name| (Some(name), 0usize))
                    .or_else(|| {
                        allows_ambient_windows_struct_inference(func).then(|| {
                            infer_struct_name_from_offsets(
                                &facts.accesses,
                                inferred_size,
                                func.is_64bit,
                                structures,
                            )
                        })
                    })
            })
            .unwrap_or((None, 0));
        facts.resolved_struct_name = resolved_struct_name.0;
        typed_fact_conflicts += resolved_struct_name.1;

        let mut named_fields = false;
        let mut name_by_offset = BTreeMap::<u32, String>::new();
        if let Some(struct_name) = facts.resolved_struct_name.as_ref()
            && let Some(structures) = structures.as_ref()
            && let Some(struct_def) = structures.get(struct_name)
        {
            let struct_size = if func.is_64bit {
                struct_def.size_64 as u32
            } else {
                struct_def.size_32 as u32
            };
            if struct_size == inferred_size {
                for field in &struct_def.fields {
                    let offset = if func.is_64bit {
                        field.offset_64 as u32
                    } else {
                        field.offset_32 as u32
                    };
                    name_by_offset.insert(offset, field.name.clone());
                }
            }
        }

        facts.shape.fields = facts
            .accesses
            .iter()
            .map(|(&offset, access)| {
                let name = name_by_offset
                    .get(&offset)
                    .cloned()
                    .unwrap_or_else(|| format!("field_{offset:x}"));
                named_fields |= name_by_offset.contains_key(&offset);
                StructField {
                    offset,
                    ty: access.ty.clone(),
                    name,
                }
            })
            .collect();
        facts.shape.confidence = if named_fields {
            224
        } else if facts.accesses.len() >= 2 {
            160
        } else {
            96
        };
        if facts.shape.fields.is_empty() && inferred_size > 0 {
            facts.shape.opaque_ranges.push((0, inferred_size));
        }

        inventory
            .store
            .object_facts
            .insert(binding_name.clone(), facts.object.clone());

        if facts.object.type_hint.is_some() || facts.resolved_struct_name.is_some() {
            let preferred_type = if inferred_size > 0 && should_infer_aggregate(&facts.accesses) {
                NirType::Ptr(Box::new(NirType::Aggregate {
                    size: inferred_size,
                    fields: facts.shape.fields.clone(),
                }))
            } else {
                tracked
                    .get(binding_name.as_str())
                    .map(|binding| binding.ty.clone())
                    .unwrap_or(NirType::Unknown)
            };
            let reason = facts
                .resolved_struct_name
                .as_ref()
                .map(|name| format!("struct:{name}"))
                .or_else(|| {
                    facts
                        .object
                        .type_hint
                        .as_ref()
                        .map(|hint| format!("surface:{hint}"))
                })
                .unwrap_or_else(|| "fact".to_string());
            inventory.store.surface_facts.insert(
                binding_name.clone(),
                SurfaceFact {
                    binding: binding_name.clone(),
                    preferred_name: binding_name.clone(),
                    preferred_type,
                    reason,
                },
            );
            inventory.store.evidences.push(FactEvidence {
                source: if facts.resolved_struct_name.is_some() {
                    FactEvidenceSource::StructuralInference
                } else {
                    FactEvidenceSource::ExplicitType
                },
                confidence: facts.shape.confidence,
                kind: FactEvidenceKind::SurfaceBinding,
                subject: binding_name.clone(),
            });
        }
    }

    if record_stats {
        add_typed_fact_evidences(inventory.store.evidences.len());
        add_typed_fact_conflicts(typed_fact_conflicts);
        add_object_root_fact_promotions(inventory.store.object_facts.len());
        add_surface_fact_promotions(inventory.store.surface_facts.len());
    }

    inventory
}

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent

    #[test]
    fn typed_fact_inventory_keeps_escaped_root_coarse() {
        let func = PreHirFunction {
            name: "escaped".to_string(),
            int_param_offsets: Vec::new(),
            params: vec![PreHirBinding {
                name: "param_1".to_string(),
                ty: NirType::Ptr(Box::new(NirType::Unknown)),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![],
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: vec![PreHirStmt::Expr(
                PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::PtrOffset {
                        base: Box::new(PreHirExpr::Var("param_1".to_string())),
                        offset: 4,
                    }),
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
                Default::default(),
            )],
            ..Default::default()
        };
        let inventory = collect_typed_fact_inventory(&func, false);
        let facts = inventory.objects.get("param_1").expect("object facts");
        assert!(facts.object.escaped);
    }

    #[test]
    fn typed_fact_inventory_does_not_rebase_a_redefined_cursor_onto_its_formal() {
        let byte = NirType::Int {
            bits: 8,
            signed: false,
        };
        let binding = |name: &str, origin| PreHirBinding {
            name: name.into(),
            ty: NirType::Ptr(Box::new(byte.clone())),
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        };
        let copy = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("cursor".into()),
            rhs: PreHirExpr::Var("formal".into()),
        };
        let access = PreHirStmt::Expr(
            PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::PtrOffset {
                    base: Box::new(PreHirExpr::Var("cursor".into())),
                    offset: 1,
                }),
                ty: byte.clone(),
            },
            Default::default(),
        );
        let mut func = PreHirFunction {
            params: vec![binding("formal", NirBindingOrigin::ParamIndex(0))],
            locals: vec![binding("cursor", NirBindingOrigin::Temp)],
            body: vec![copy, access],
            ..Default::default()
        };
        assert!(
            collect_typed_fact_inventory(&func, false)
                .objects
                .contains_key("formal")
        );
        func.body.insert(
            1,
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("cursor".into()),
                rhs: PreHirExpr::PtrOffset {
                    base: Box::new(PreHirExpr::Var("cursor".into())),
                    offset: 1,
                },
            },
        );
        let inventory = collect_typed_fact_inventory(&func, false);
        assert!(!inventory.objects.contains_key("formal"));
        assert!(inventory.objects["cursor"].accesses.contains_key(&1));
    }

    #[test]
    fn typed_fact_inventory_prefers_explicit_surface_type() {
        let func = PreHirFunction {
            name: "rect".to_string(),
            int_param_offsets: Vec::new(),
            params: vec![PreHirBinding {
                name: "param_1".to_string(),
                ty: NirType::Ptr(Box::new(NirType::Unknown)),
                surface_type_name: Some("LPRECT".to_string()),
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![],
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: vec![
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 0,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 8,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    },
                    Default::default(),
                ),
            ],
            ..Default::default()
        };
        let inventory = collect_typed_fact_inventory(&func, false);
        let facts = inventory.objects.get("param_1").expect("object facts");
        assert_eq!(facts.resolved_struct_name.as_deref(), Some("RECT"));
        assert!(inventory.store.surface_facts.contains_key("param_1"));
    }

    #[test]
    fn typed_fact_inventory_does_not_apply_ambient_windows_shapes_to_aarch64() {
        let func = PreHirFunction {
            name: "anonymous_aarch64_shape".to_string(),
            int_param_offsets: Vec::new(),
            params: vec![PreHirBinding {
                name: "param_1".to_string(),
                ty: NirType::Ptr(Box::new(NirType::Unknown)),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            body: vec![
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 0,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 12,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
            ],
            calling_convention: CallingConvention::AArch64,
            is_64bit: true,
            ..Default::default()
        };

        let inventory = collect_typed_fact_inventory(&func, false);
        let facts = inventory.objects.get("param_1").expect("object facts");
        assert_eq!(facts.resolved_struct_name, None);
        assert!(!inventory.store.surface_facts.contains_key("param_1"));
    }

    #[test]
    fn typed_fact_inventory_uses_target_pointer_width_for_intervals_and_pointer_scale() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ptr_u8 = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let ptr_ptr_u8 = NirType::Ptr(Box::new(ptr_u8.clone()));

        for (is_64bit, pointer_bytes, expected_ptr_end, expected_scaled_offset) in
            [(false, 4u32, 100u32, 8u32), (true, 8u32, 104u32, 16u32)]
        {
            let func = PreHirFunction {
                name: "pointer_width_facts".to_string(),
                params: vec![
                    PreHirBinding {
                        name: "param_1".to_string(),
                        ty: ptr_u8.clone(),
                        surface_type_name: None,
                        origin: Some(NirBindingOrigin::ParamIndex(0)),
                        initializer: None,
                    },
                    PreHirBinding {
                        name: "pp".to_string(),
                        ty: ptr_ptr_u8.clone(),
                        surface_type_name: None,
                        origin: Some(NirBindingOrigin::ParamIndex(1)),
                        initializer: None,
                    },
                ],
                body: vec![
                    PreHirStmt::Expr(
                        PreHirExpr::Load {
                            ptr: Box::new(PreHirExpr::PtrOffset {
                                base: Box::new(PreHirExpr::Var("param_1".to_string())),
                                offset: 0x58,
                            }),
                            ty: u32_ty.clone(),
                        },
                        Default::default(),
                    ),
                    PreHirStmt::Expr(
                        PreHirExpr::Load {
                            ptr: Box::new(PreHirExpr::PtrOffset {
                                base: Box::new(PreHirExpr::Var("param_1".to_string())),
                                offset: 0x60,
                            }),
                            ty: ptr_u8.clone(),
                        },
                        Default::default(),
                    ),
                    PreHirStmt::Expr(
                        PreHirExpr::Load {
                            ptr: Box::new(PreHirExpr::Binary {
                                op: PreHirBinaryOp::Add,
                                lhs: Box::new(PreHirExpr::Var("pp".to_string())),
                                rhs: Box::new(PreHirExpr::Const(2, u32_ty.clone())),
                                ty: ptr_ptr_u8.clone(),
                            }),
                            ty: ptr_u8.clone(),
                        },
                        Default::default(),
                    ),
                ],
                is_64bit,
                ..Default::default()
            };

            let inventory = collect_typed_fact_inventory(&func, false);
            let p1 = inventory.objects.get("param_1").expect("param_1 facts");
            assert_eq!(
                p1.object.interval_set,
                vec![(0x58, 0x5c), (0x60, expected_ptr_end)]
            );
            assert_eq!(
                inferred_aggregate_size(&p1.accesses, pointer_bytes),
                Some(expected_ptr_end)
            );

            let pp = inventory.objects.get("pp").expect("pp facts");
            assert!(
                pp.accesses.contains_key(&expected_scaled_offset),
                "expected offset {expected_scaled_offset} for is_64bit={is_64bit}, got {:?}",
                pp.accesses.keys().collect::<Vec<_>>()
            );
        }
    }
}
