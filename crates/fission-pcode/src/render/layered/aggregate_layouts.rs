//! Recovered aggregate layouts, shapes and member agreement.

use super::*;

/// One recovered aggregate size in a function: the fields every reference
/// contributed, and whether a whole-object copy (`AggregateCopy`) names it.
#[derive(Debug, Default, Clone, PartialEq)]
pub(super) struct AggregateLayout {
    pub(super) fields: BTreeMap<u32, (String, NirType)>,
    pub(super) copied: bool,
}

/// The aggregate definitions of one function.
///
/// Layouts are keyed by byte size and a variant number. Almost always a size
/// has one layout (variant 0, `struct sN`) and every reference of that size
/// contributes its fields to it. Two references of one size whose members
/// disagree (same offset, different name or type) cannot share a definition:
/// merging them would keep one member and silently drop the other, leaving
/// the output to reference a member its own typedef does not declare. Such
/// references get their own variant (`struct sN_variant_2`, ...).
#[derive(Debug, Default, PartialEq)]
pub(super) struct AggregateLayouts {
    pub(super) layouts: BTreeMap<(u32, u32), AggregateLayout>,
    /// (size, exact field set of a reference) -> the variant it prints as.
    pub(super) variants: AggregateVariantTable,
}

impl AggregateLayouts {
    pub(super) fn has_conflicting_layouts(&self) -> bool {
        self.layouts.keys().any(|&(_, variant)| variant > 0)
    }

    /// Whether some layout recovered a member: without one there is nothing
    /// for a field-less reference to adopt.
    fn any_has_members(&self) -> bool {
        self.layouts
            .values()
            .any(|layout| !layout.fields.is_empty())
    }

    /// The layout a reference that recovered no fields of its own prints as.
    fn field_less_layout(&self, size: u32) -> Option<&AggregateLayout> {
        let variant = self
            .variants
            .get(&(size, AggregateShapeKey::new()))
            .copied()
            .unwrap_or(0);
        self.layouts.get(&(size, variant))
    }
}

pub(super) type Members = BTreeMap<u32, (String, NirType)>;

/// What the references of one exact field set contributed.
#[derive(Debug, Default)]
pub(super) struct ShapeContribution {
    pub(super) fields: Members,
    /// Members recovered by field accesses through an element of this shape.
    pub(super) accessed: Members,
    /// Names the body reads members of this shape by, as (offset, name).
    pub(super) read: AccessedNames,
}

/// Every aggregate reference of a function, grouped by exact field set and
/// not yet merged: merging is decided afterwards, over the whole function, so
/// it cannot depend on the order the references were met in.
#[derive(Debug, Default)]
pub(super) struct AggregateShapes {
    pub(super) shapes: BTreeMap<(u32, AggregateShapeKey), ShapeContribution>,
    pub(super) copied: BTreeSet<u32>,
    /// The recovered type of each parameter and local, to tell which shape a
    /// member read through a variable belongs to.
    pub(super) var_types: HashMap<String, NirType>,
    /// Pairs of shapes the function treats as one value: an assignment, a
    /// return, an argument of the same callee, the arms of a select, a pointer
    /// cast, a copy carried through casts. Such a pair is joined into one
    /// layout only when the join loses and narrows no member the body uses
    /// (see `ResolvedComponent::can_join`); two layouts that really disagree
    /// stay two; the printed types then differ, so `insert_variant_casts` spells
    /// them as a pointer cast to the expected type at an assignment, a local
    /// initializer, a return, the arms of a select, the second operand of a
    /// binary operation, and the arguments of a call of the function to itself
    /// (call arguments of other functions are left alone: an extern prototype
    /// already falls back). The edges are a set:
    /// call arguments and linked variables star around their smallest node, the
    /// rest are pairs, and they are joined sorted, so the result does not
    /// depend on statement order.
    pub(super) flows: Vec<(ShapeNode, ShapeNode)>,
    pub(super) return_type: Option<NirType>,
    /// Per (callee, argument index, pointer depth): the shapes passed there.
    /// They are one value, joined as a star around the smallest node, so the
    /// edges do not depend on which call came first.
    pub(super) call_arguments: BTreeMap<(String, usize, usize), BTreeSet<ShapeNode>>,
    /// Pairs of variables one value is copied between, through casts: the
    /// carrier may be an integer (`p = (long)q; r = (T *)p`), which has no
    /// shape of its own but still hands the pointer on.
    pub(super) var_links: Vec<(String, String)>,
    /// The members the body reads through each variable whose type recovered
    /// no members (see `give_fieldless_references_their_reads`).
    pub(super) var_reads: BTreeMap<String, Members>,
}

pub(super) type ShapeNode = (u32, AggregateShapeKey);

impl AggregateShapes {
    /// The type `expr` has where it is used.
    pub(super) fn flow_type(&self, expr: &HirExpr) -> NirType {
        match expr {
            HirExpr::Var(name) => self
                .var_types
                .get(name)
                .cloned()
                .unwrap_or(NirType::Unknown),
            other => expr_type(other),
        }
    }

    pub(super) fn lvalue_type(&self, lhs: &HirLValue) -> NirType {
        match lhs {
            HirLValue::Var(name) => self
                .var_types
                .get(name)
                .cloned()
                .unwrap_or(NirType::Unknown),
            HirLValue::Deref { ty, .. } | HirLValue::FieldAccess { ty, .. } => ty.clone(),
            HirLValue::Index { elem_ty, .. } => elem_ty.clone(),
        }
    }

    /// Record that a value of type `a` is used as a value of type `b`.
    pub(super) fn flow(&mut self, a: &NirType, b: &NirType) {
        match (a, b) {
            (NirType::Ptr(a), NirType::Ptr(b)) => self.flow(a, b),
            (
                NirType::Aggregate {
                    size: a_size,
                    fields: a_fields,
                },
                NirType::Aggregate {
                    size: b_size,
                    fields: b_fields,
                },
            ) if a_size == b_size => {
                self.add_type(*a_size, a_fields);
                self.add_type(*b_size, b_fields);
                self.flows.push((
                    (*a_size, aggregate_shape_key(a_fields)),
                    (*b_size, aggregate_shape_key(b_fields)),
                ));
            }
            _ => {}
        }
    }

    /// Record that `lhs` is assigned the value of variable `rhs`, however many
    /// casts it passes through.
    pub(super) fn link(&mut self, lhs: &HirLValue, rhs: &HirExpr) {
        let HirLValue::Var(target) = lhs else {
            return;
        };
        let mut value = rhs;
        while let HirExpr::Cast { expr, .. } = value {
            value = expr;
        }
        if let HirExpr::Var(source) = value {
            self.var_links.push((target.clone(), source.clone()));
        }
    }

    pub(super) fn flow_argument(&mut self, target: &str, index: usize, ty: &NirType) {
        let mut depth = 0;
        let mut current = ty;
        while let NirType::Ptr(inner) = current {
            depth += 1;
            current = inner;
        }
        if let NirType::Aggregate { size, fields } = current {
            self.add_type(*size, fields);
            self.call_arguments
                .entry((target.to_string(), index, depth))
                .or_default()
                .insert((*size, aggregate_shape_key(fields)));
        }
    }

    /// Edges from the smallest node of each size to the others.
    fn star(flows: &mut Vec<(ShapeNode, ShapeNode)>, nodes: &BTreeSet<ShapeNode>) {
        let mut first: BTreeMap<u32, &ShapeNode> = BTreeMap::new();
        for node in nodes {
            match first.get(&node.0) {
                Some(min) => flows.push(((*min).clone(), node.clone())),
                None => {
                    first.insert(node.0, node);
                }
            }
        }
    }

    pub(super) fn add_type(&mut self, size: u32, fields: &[StructField]) -> &mut ShapeContribution {
        let entry = self
            .shapes
            .entry((size, aggregate_shape_key(fields)))
            .or_default();
        for f in fields {
            entry
                .fields
                .entry(f.offset)
                .or_insert_with(|| (f.name.clone(), f.ty.clone()));
        }
        entry
    }

    /// Variables copied between one another are one value: the pointer shapes
    /// among a class of linked variables are one layout, whatever carried them.
    fn join_linked_variables(&mut self) {
        let mut parent: BTreeMap<String, String> = BTreeMap::new();
        fn root(parent: &BTreeMap<String, String>, name: &str) -> String {
            let mut current = name.to_string();
            while let Some(next) = parent.get(&current) {
                current = next.clone();
            }
            current
        }
        for (a, b) in &self.var_links {
            let (ra, rb) = (root(&parent, a), root(&parent, b));
            if ra != rb {
                let (low, high) = if ra < rb { (ra, rb) } else { (rb, ra) };
                parent.insert(high, low);
            }
        }
        let mut classes: BTreeMap<String, BTreeSet<ShapeNode>> = BTreeMap::new();
        for name in self.var_links.iter().flat_map(|(a, b)| [a, b]) {
            let mut ty = self.var_types.get(name);
            while let Some(NirType::Ptr(inner)) = ty {
                ty = Some(inner);
            }
            if let Some(NirType::Aggregate { size, fields }) = ty {
                classes
                    .entry(root(&parent, name))
                    .or_default()
                    .insert((*size, aggregate_shape_key(fields)));
            }
        }
        for nodes in classes.into_values() {
            Self::star(&mut self.flows, &nodes);
        }
        for nodes in std::mem::take(&mut self.call_arguments).into_values() {
            Self::star(&mut self.flows, &nodes);
        }
    }

    /// Cluster the shapes of each size into layouts.
    ///
    /// Shapes the function treats as one value (see `flows`) are joined into
    /// one component when the join loses or narrows no member the body uses
    /// (`ResolvedComponent::can_join`); shapes that really disagree stay in
    /// separate components. Components are then
    /// visited fullest first (most members, then by key) and join the first
    /// layout they agree with. The result is a function of the shape set and
    /// the flows alone, and the plain `struct sN` is the layout that says the
    /// most.
    pub(super) fn resolve(mut self) -> AggregateLayouts {
        self.join_linked_variables();
        // Joins are decided one edge at a time against what the components
        // hold by then, so the edges go in a canonical order: the result is
        // then a function of the set of edges, not of statement order.
        for (a, b) in &mut self.flows {
            if *b < *a {
                std::mem::swap(a, b);
            }
        }
        self.flows.sort();
        self.flows.dedup();
        fn find(parent: &BTreeMap<ShapeNode, ShapeNode>, node: &ShapeNode) -> ShapeNode {
            let mut current = node.clone();
            while let Some(next) = parent.get(&current) {
                current = next.clone();
            }
            current
        }
        // One component per shape, then the flow edges join the components
        // whose join loses nothing the body uses.
        let mut components: BTreeMap<ShapeNode, ResolvedComponent> = BTreeMap::new();
        for (node, shape) in self.shapes {
            let size = node.0;
            let mut effective = shape.fields;
            for (offset, member) in shape.accessed {
                merge_member(size, &mut effective, offset, member);
            }
            components.insert(
                node.clone(),
                ResolvedComponent {
                    keys: vec![node.1],
                    members: effective,
                    read: shape.read,
                },
            );
        }
        let mut parent: BTreeMap<ShapeNode, ShapeNode> = BTreeMap::new();
        for (a, b) in &self.flows {
            let (ra, rb) = (find(&parent, a), find(&parent, b));
            if ra == rb || ra.0 != rb.0 {
                continue;
            }
            let (low, high) = if ra < rb { (ra, rb) } else { (rb, ra) };
            let size = low.0;
            let joinable = match (components.get(&low), components.get(&high)) {
                (Some(low), Some(high)) => low.can_join(size, high),
                _ => false,
            };
            if joinable && let Some(high_component) = components.remove(&high) {
                if let Some(low_component) = components.get_mut(&low) {
                    low_component.join(size, high_component);
                }
                parent.insert(high, low);
            }
        }
        // size -> its components.
        let mut by_size: BTreeMap<u32, Vec<ResolvedComponent>> = BTreeMap::new();
        for size in &self.copied {
            by_size.entry(*size).or_default();
        }
        for (node, component) in components {
            by_size.entry(node.0).or_default().push(component);
        }
        let mut out = AggregateLayouts::default();
        for (size, components) in by_size {
            let mut components = components;
            components.sort_by(|a, b| {
                b.members
                    .len()
                    .cmp(&a.members.len())
                    .then_with(|| a.keys.cmp(&b.keys))
            });
            let mut groups: Vec<AggregateLayout> = Vec::new();
            let mut group_reads: Vec<AccessedNames> = Vec::new();
            for component in components {
                if component.members.is_empty() {
                    continue;
                }
                let index = groups
                    .iter()
                    .zip(&group_reads)
                    .position(|(group, group_read)| {
                        members_agree(
                            size,
                            &group.fields,
                            group_read,
                            &component.members,
                            &component.read,
                        )
                    })
                    .unwrap_or_else(|| {
                        groups.push(AggregateLayout::default());
                        group_reads.push(AccessedNames::new());
                        groups.len() - 1
                    });
                group_reads[index].extend(component.read);
                for (offset, member) in component.members {
                    merge_member(size, &mut groups[index].fields, offset, member);
                }
                for key in component.keys {
                    out.variants.insert((size, key), index as u32);
                }
            }
            if groups.is_empty() {
                groups.push(AggregateLayout::default());
            }
            if self.copied.contains(&size) {
                groups[0].copied = true;
            }
            for (index, group) in groups.into_iter().enumerate() {
                // A field-less reference adopts the layout's merged fields; it
                // then has to print as that layout.
                let adopted: Vec<StructField> = group
                    .fields
                    .iter()
                    .map(|(offset, (name, ty))| StructField {
                        offset: *offset,
                        ty: ty.clone(),
                        name: name.clone(),
                    })
                    .collect();
                if !adopted.is_empty() {
                    out.variants
                        .entry((size, aggregate_shape_key(&adopted)))
                        .or_insert(index as u32);
                }
                out.layouts.insert((size, index as u32), group);
            }
        }
        out
    }
}

/// The shapes joined by value flow, with the members they share.
pub(super) struct ResolvedComponent {
    keys: Vec<AggregateShapeKey>,
    members: Members,
    read: AccessedNames,
}

impl ResolvedComponent {
    /// Whether the body reads or writes the member at `offset` by its name.
    fn accessed(&self, offset: u32, member: &(String, NirType)) -> bool {
        self.read.contains(&(offset, member.0.clone()))
    }

    /// Whether joining `other` into `self` loses or narrows no member the body
    /// uses: where both sides use the member at an offset by name, the two
    /// have to be the same member (name, type, and, for a size-only member,
    /// extent). A member only one side uses simply wins over the other's.
    fn can_join(&self, size: u32, other: &Self) -> bool {
        other
            .members
            .iter()
            .all(|(offset, member)| match self.members.get(offset) {
                Some(held) if self.accessed(*offset, held) && other.accessed(*offset, member) => {
                    member_agrees(size, *offset, held, &self.read, member, &other.read)
                }
                _ => true,
            })
    }

    /// Join `other` into `self` (after `can_join`): at an offset both have, the
    /// member the body uses wins; otherwise the one that says more, else the
    /// first.
    fn join(&mut self, size: u32, other: Self) {
        let ResolvedComponent {
            keys,
            members,
            read,
        } = other;
        for (offset, member) in members {
            let incoming_used = read.contains(&(offset, member.0.clone()));
            match self.members.get(&offset) {
                None => {
                    self.members.insert(offset, member);
                }
                Some(held) => {
                    let held_used = self.accessed(offset, held);
                    if incoming_used && !held_used {
                        self.members.insert(offset, member);
                    } else if !(held_used && !incoming_used) {
                        merge_member(size, &mut self.members, offset, member);
                    }
                }
            }
        }
        self.keys.extend(keys);
        self.keys.sort();
        self.read.extend(read);
    }
}

/// The name `sanitize_member_name` gives a member nothing named.
pub(super) fn is_placeholder_member_name(name: &str, offset: u32) -> bool {
    name == format!("field_{offset:x}")
}

/// Names the function's body reads members by, as (offset, name).
pub(super) type AccessedNames = BTreeSet<(u32, String)>;

/// Whether two names at one offset are the same member. A placeholder name
/// (`field_<off>`) means nothing was recovered, so it is the same member as a
/// real name, unless the body reads the member by that placeholder: then the
/// placeholder has to stay declared and the layouts are two.
pub(super) fn names_agree(
    offset: u32,
    (a, a_read): (&str, &AccessedNames),
    (b, b_read): (&str, &AccessedNames),
) -> bool {
    if a == b {
        return true;
    }
    let placeholder_unread = |name: &str, read: &AccessedNames| {
        is_placeholder_member_name(name, offset) && !read.contains(&(offset, name.to_string()))
    };
    placeholder_unread(a, a_read) || placeholder_unread(b, b_read)
}

/// Whether two types at one offset are the same member type. The declared type
/// decides what a read means in C (`a->x >> 1`, `a->x + 1.0f`, `a->inner.y`),
/// so only these agree: equal types; a type with nothing recovered
/// (`Unknown`); a size-only aggregate and any other type; pointers whose
/// pointees agree. A size-only member (`undefined16`) is what a store wider
/// than the members it overlaps leaves behind: it says how many bytes were
/// written, not that a member of that extent exists, so it is not evidence
/// against a typed member of any extent. A member that would contain its own
/// struct is never emitted and is not a type to disagree with.
pub(super) fn member_types_agree(size: u32, ty: &NirType, other: &NirType) -> bool {
    if ty == other
        || field_would_be_self_referential(size, ty)
        || field_would_be_self_referential(size, other)
        || *ty == NirType::Unknown
        || *other == NirType::Unknown
    {
        return true;
    }
    match (ty, other) {
        (NirType::Ptr(a), NirType::Ptr(b)) => member_types_agree(size, a, b),
        (NirType::Aggregate { fields, .. }, _) | (_, NirType::Aggregate { fields, .. })
            if fields.is_empty() =>
        {
            true
        }
        _ => false,
    }
}

/// Whether two members at one offset are the same member.
pub(super) fn member_agrees(
    size: u32,
    offset: u32,
    (name, ty): &(String, NirType),
    a_read: &AccessedNames,
    (other_name, other_ty): &(String, NirType),
    b_read: &AccessedNames,
) -> bool {
    names_agree(offset, (name, a_read), (other_name, b_read))
        && member_types_agree(size, ty, other_ty)
        && extent_kept(offset, name, ty, a_read, other_ty)
        && extent_kept(offset, other_name, other_ty, b_read, ty)
}

/// A size-only member (`undefined16`) the body reads or writes by name is a
/// member of that extent: it agrees only with a member of the same extent
/// whose store is a bit copy (an integer, a pointer, or another size-only
/// member), so that a 16-byte store does not become a 4-byte one or a store of
/// 8 bytes a conversion to `double`. One the body never
/// names only records how wide some store was, and gives way.
pub(super) fn extent_kept(
    offset: u32,
    name: &str,
    ty: &NirType,
    read: &AccessedNames,
    other: &NirType,
) -> bool {
    let Some(extent) = size_only_extent_of(ty) else {
        return true;
    };
    if !read.contains(&(offset, name.to_string())) || *other == NirType::Unknown {
        return true;
    }
    // The store has to stay a bit copy: a float member would turn it into a
    // conversion, an aggregate with members into something else again.
    match other {
        NirType::Float { .. } | NirType::Vector(_) => false,
        NirType::Aggregate { fields, .. } if !fields.is_empty() => false,
        _ => size_only_extent_of(other).or_else(|| type_byte_size(other)) == Some(extent),
    }
}

/// The extent of a size-only member type (an aggregate with no members).
pub(super) fn size_only_extent_of(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Aggregate { size, fields } if fields.is_empty() => Some(*size),
        _ => None,
    }
}

/// Whether `ty` says strictly less than `other` about the same member.
pub(super) fn says_less(size: u32, ty: &NirType, other: &NirType) -> bool {
    if ty == other || field_would_be_self_referential(size, other) {
        return false;
    }
    match (ty, other) {
        _ if field_would_be_self_referential(size, ty) => true,
        (NirType::Unknown, _) => true,
        (NirType::Aggregate { fields, .. }, _) if fields.is_empty() => {
            !matches!(other, NirType::Aggregate { fields, .. } if fields.is_empty())
        }
        (NirType::Ptr(a), NirType::Ptr(b)) => says_less(size, a, b),
        _ => false,
    }
}

/// Whether two sets of members can be one definition: wherever both have a
/// member at an offset, it is the same member.
pub(super) fn members_agree(
    size: u32,
    a: &Members,
    a_read: &AccessedNames,
    b: &Members,
    b_read: &AccessedNames,
) -> bool {
    b.iter().all(|(offset, member)| {
        a.get(offset)
            .is_none_or(|held| member_agrees(size, *offset, held, a_read, member, b_read))
    }) && !typed_member_inside_store_extent(a, b)
        && !typed_member_inside_store_extent(b, a)
}

/// Whether a size-only member of `stores` covers a typed member of `typed`
/// that starts strictly inside it. Merging the two would declare the typed
/// member overlapping the store, so they are not one layout.
pub(super) fn typed_member_inside_store_extent(stores: &Members, typed: &Members) -> bool {
    stores.iter().any(|(offset, member)| {
        size_only_extent(member).is_some_and(|extent| {
            typed
                .range(offset + 1..offset.saturating_add(extent))
                .any(|(_, other)| size_only_extent(other).is_none())
        })
    })
}

/// The extent of a size-only member, when `member` is one.
pub(super) fn size_only_extent(member: &(String, NirType)) -> Option<u32> {
    match &member.1 {
        NirType::Aggregate { size, fields } if fields.is_empty() => Some(*size),
        _ => None,
    }
}

/// Add `member` to `members`. Where the offset is taken by an agreeing member,
/// whatever the held one lacks (a name, a type) comes from the new one.
pub(super) fn merge_member(
    size: u32,
    members: &mut Members,
    offset: u32,
    member: (String, NirType),
) {
    let Some(held) = members.get_mut(&offset) else {
        members.insert(offset, member);
        return;
    };
    if is_placeholder_member_name(&held.0, offset) && !is_placeholder_member_name(&member.0, offset)
    {
        held.0 = member.0;
    }
    if says_less(size, &held.1, &member.1) {
        held.1 = member.1;
    }
}

/// Give every field-less aggregate the function's merged layout of its size.
///
/// The declarations below define one type per aggregate size, merging the
/// fields of every reference. A reference that recovered no fields of its own
/// is still that one type, so it has to be spelled the same: `struct s84`,
/// not `undefined84`. Without this, two spellings would name one object and an
/// assignment between them would stop type-checking. Types only: no
/// expression, statement or effect changes.
pub(super) fn adopt_function_aggregate_layouts(
    hir: &mut HirFunction,
    global_decls: &mut BTreeMap<String, NirType>,
    layouts: &AggregateLayouts,
) {
    if !layouts.any_has_members() {
        return;
    }
    adopt_aggregate_layout_in_type(&mut hir.return_type, layouts);
    for binding in hir.params.iter_mut().chain(hir.locals.iter_mut()) {
        adopt_aggregate_layout_in_type(&mut binding.ty, layouts);
        if let Some(initializer) = binding.initializer.as_mut() {
            adopt_aggregate_layout_in_expr(initializer, layouts);
        }
    }
    adopt_global_decl_aggregate_layouts(global_decls, layouts);
    adopt_aggregate_layout_in_stmts(&mut hir.body, layouts);
}

/// What [`adopt_function_aggregate_layouts`] does to the file-scope
/// declarations, on their own: a declaration adopts from `layouts` and reads
/// nothing of the tree, so a reader of the declarations alone need not adopt
/// the tree as well.
pub(super) fn adopt_global_decl_aggregate_layouts(
    global_decls: &mut BTreeMap<String, NirType>,
    layouts: &AggregateLayouts,
) {
    if !layouts.any_has_members() {
        return;
    }
    for ty in global_decls.values_mut() {
        adopt_aggregate_layout_in_type(ty, layouts);
    }
}

pub(super) fn adopt_aggregate_layout_in_type(ty: &mut NirType, layouts: &AggregateLayouts) {
    match ty {
        NirType::Ptr(inner) => adopt_aggregate_layout_in_type(inner, layouts),
        NirType::Aggregate { size, fields } if fields.is_empty() => {
            if let Some(layout) = layouts.field_less_layout(*size) {
                fields.extend(
                    layout
                        .fields
                        .iter()
                        .map(|(offset, (name, field_ty))| StructField {
                            offset: *offset,
                            ty: field_ty.clone(),
                            name: name.clone(),
                        }),
                );
            }
        }
        NirType::Aggregate { .. }
        | NirType::Unknown
        | NirType::Bool
        | NirType::Int { .. }
        | NirType::Float { .. }
        | NirType::Vector(_) => {}
    }
}

pub(super) fn adopt_aggregate_layout_in_stmts(stmts: &mut [HirStmt], layouts: &AggregateLayouts) {
    for stmt in stmts {
        adopt_aggregate_layout_in_stmt(stmt, layouts);
    }
}

pub(super) fn adopt_aggregate_layout_in_stmt(stmt: &mut HirStmt, layouts: &AggregateLayouts) {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            adopt_aggregate_layout_in_lvalue(lhs, layouts);
            adopt_aggregate_layout_in_expr(rhs, layouts);
        }
        HirStmt::Expr(expr, _)
        | HirStmt::VaStart { va_list: expr, .. }
        | HirStmt::Return(Some(expr), _) => adopt_aggregate_layout_in_expr(expr, layouts),
        HirStmt::Block(body) => adopt_aggregate_layout_in_stmts(body, layouts),
        HirStmt::While { cond, body, .. } | HirStmt::DoWhile { cond, body, .. } => {
            adopt_aggregate_layout_in_expr(cond, layouts);
            adopt_aggregate_layout_in_stmts(body, layouts);
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            adopt_aggregate_layout_in_expr(cond, layouts);
            adopt_aggregate_layout_in_stmts(then_body, layouts);
            adopt_aggregate_layout_in_stmts(else_body, layouts);
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                adopt_aggregate_layout_in_stmt(init, layouts);
            }
            if let Some(cond) = cond {
                adopt_aggregate_layout_in_expr(cond, layouts);
            }
            if let Some(update) = update {
                adopt_aggregate_layout_in_stmt(update, layouts);
            }
            adopt_aggregate_layout_in_stmts(body, layouts);
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            adopt_aggregate_layout_in_expr(expr, layouts);
            for case in cases {
                adopt_aggregate_layout_in_stmts(&mut case.body, layouts);
            }
            adopt_aggregate_layout_in_stmts(default, layouts);
        }
        HirStmt::Label(_)
        | HirStmt::Goto(_)
        | HirStmt::Return(None, _)
        | HirStmt::Break
        | HirStmt::Continue => {}
    }
}

pub(super) fn adopt_aggregate_layout_in_lvalue(lhs: &mut HirLValue, layouts: &AggregateLayouts) {
    match lhs {
        HirLValue::Var(_) => {}
        HirLValue::Deref { ptr, ty } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            adopt_aggregate_layout_in_expr(ptr, layouts);
        }
        HirLValue::Index {
            base,
            index,
            elem_ty,
        } => {
            adopt_aggregate_layout_in_type(elem_ty, layouts);
            adopt_aggregate_layout_in_expr(base, layouts);
            adopt_aggregate_layout_in_expr(index, layouts);
        }
        HirLValue::FieldAccess { base, ty, .. } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            adopt_aggregate_layout_in_expr(base, layouts);
        }
    }
}

pub(super) fn adopt_aggregate_layout_in_expr(expr: &mut HirExpr, layouts: &AggregateLayouts) {
    match expr {
        HirExpr::Var(_) | HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) => {}
        HirExpr::Const(_, ty) => adopt_aggregate_layout_in_type(ty, layouts),
        HirExpr::Cast { ty, expr }
        | HirExpr::Unary { ty, expr, .. }
        | HirExpr::Load { ty, ptr: expr } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            adopt_aggregate_layout_in_expr(expr, layouts);
        }
        HirExpr::Binary { lhs, rhs, ty, .. } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            adopt_aggregate_layout_in_expr(lhs, layouts);
            adopt_aggregate_layout_in_expr(rhs, layouts);
        }
        HirExpr::Call { args, ty, .. } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            for arg in args {
                adopt_aggregate_layout_in_expr(arg, layouts);
            }
        }
        HirExpr::PtrOffset { base, .. } => adopt_aggregate_layout_in_expr(base, layouts),
        HirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            adopt_aggregate_layout_in_type(elem_ty, layouts);
            adopt_aggregate_layout_in_expr(base, layouts);
            adopt_aggregate_layout_in_expr(index, layouts);
        }
        HirExpr::AggregateCopy { src, .. } => adopt_aggregate_layout_in_expr(src, layouts),
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ty,
        } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            adopt_aggregate_layout_in_expr(cond, layouts);
            adopt_aggregate_layout_in_expr(then_expr, layouts);
            adopt_aggregate_layout_in_expr(else_expr, layouts);
        }
        HirExpr::FieldAccess { base, ty, .. } => {
            adopt_aggregate_layout_in_type(ty, layouts);
            adopt_aggregate_layout_in_expr(base, layouts);
        }
    }
}
