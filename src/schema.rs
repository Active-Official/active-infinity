//! Schema-class companion modules.
//!
//! A schema is itself an Active Infinity module whose root is a
//! [`Inode::SchemaTable`]. It constrains an instance's root table without
//! changing the open node model and without changing the instance hash: the
//! content address always covers the canonical instance bytes.
//!
//! The current schema class supports top-level fields and the [`TypeSpec`]
//! family already carried by AINF. Nested schema constraints are a later
//! additive extension; the wire kinds already reserve them.

use crate::ir::{InfinityModule, Inode, NodeId, SchemaFieldSpec, TypeSpec};
use crate::{decode, decode_with, encode, DecodeOpts, Error, Result};

/// A validated companion schema module.
#[derive(Clone, Debug)]
pub struct Schema {
    module: InfinityModule,
    closed: bool,
}

impl Schema {
    /// Build a schema from field names and type specs. All fields are required.
    pub fn from_fields(fields: &[(&str, TypeSpec)], closed: bool) -> Result<Self> {
        let mut module = InfinityModule::new();
        let mut encoded = Vec::with_capacity(fields.len());
        let mut names: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for (name, typ) in fields {
            if name.is_empty() {
                return Err(Error::Schema("field name is empty"));
            }
            if !names.insert(name) {
                // Two specs for one name would make acceptance depend on the
                // order of the schema table, and only the first would be checked.
                return Err(Error::Schema("duplicate field name"));
            }
            let node = module.try_push(Inode::SchemaField(SchemaFieldSpec::bare(typ.clone())))?;
            encoded.push(((*name).to_string(), node));
        }
        let root = module.push(Inode::SchemaTable {
            fields: encoded,
            closed,
        });
        module.set_root(Some(root));
        module.bind("schema", root);
        let schema = Self { module, closed };
        schema.check_enforceable()?;
        Ok(schema)
    }

    /// Read a schema from an AINF schema module.
    ///
    /// The input need not be canonical: it is canonicalized on load, so the
    /// stored module is always the canonical form (INF-SCHEMA-05). A stored
    /// schema image may carry slack or a cleared canonical flag (written
    /// before canonical enforcement, or by a lenient writer); decoding it
    /// leniently, re-encoding, and decoding strictly normalizes it, and the
    /// strict decode proves the stored form is canonical. The lenient decode
    /// is the only place this path opts out of the INF-02 default, and it is
    /// immediately followed by canonicalization, so no non-canonical module
    /// is ever stored. The secret/blob refusal below still runs on the
    /// as-decoded module, so an unreachable secret or blob node is refused
    /// exactly as before (canonicalization would otherwise drop it).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        // `decode_with` validates the image; a second `validate` would double
        // the work. Lenient here: canonicalization below is what guarantees
        // the stored form, not the input form.
        let module = decode_with(
            bytes,
            DecodeOpts {
                verify_canonical: false,
                ..DecodeOpts::default()
            },
        )?;
        if module.nodes().iter().any(|node| {
            matches!(
                node,
                Inode::Secret(_) | Inode::SecretRef { .. } | Inode::Blob { .. }
            )
        }) {
            // A schema is a description: secret or blob nodes in it are a covert
            // channel inside the pinned schema hash with no meaning to a reader.
            return Err(Error::Schema("schema carries secret or blob nodes"));
        }
        // Canonicalize: re-encode the decoded module (the encoder always
        // emits canonical bytes) and decode strictly, so the stored module
        // is the canonical form and `module()` never exposes slack, an
        // unflagged image, or dropped unreachable nodes as if canonical.
        let canonical_bytes = encode(&module)?;
        let module = decode(&canonical_bytes)?;
        let root = module
            .root()
            .ok_or(Error::Schema("schema module has no root"))?;
        let closed = match module.get(root) {
            Some(Inode::SchemaTable { closed, .. }) => *closed,
            _ => return Err(Error::Schema("schema root must be a SchemaTable")),
        };
        let schema = Self { module, closed };
        schema.check_enforceable()?;
        Ok(schema)
    }

    /// Encode the schema as a canonical AINF image.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode(&self.module)
    }

    /// The underlying schema module.
    pub fn module(&self) -> &InfinityModule {
        &self.module
    }

    /// Whether an unknown instance field is an error.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Refuse, at load time, the spec shapes this reader cannot enforce.
    ///
    /// A schema carrying a `pattern` constraint or a nested closed-table
    /// type loads but rejects every instance at validate time (INF-SCHEMA-02):
    /// the pattern check refuses any present value and the nested-closed
    /// check runs before the presence check, so one bad field poisons the
    /// whole schema. Refusing here means the useless schema can never be
    /// pinned, and the error names the schema, not the data. The same two
    /// checks stay in `validate_instance` / `check_constraints` as the
    /// fail-closed backstop. Bound kinds are checked here too
    /// (R2-INF-SCH-02): a unit-confused bound -- a quantity in a non-time
    /// unit, a unitful bound on a unitless field, a unitless bound on a
    /// duration field, a quantity as a length bound -- is refused at load
    /// for the same reason, with the same checks kept as the backstop in
    /// `check_constraints`. The broader kind check is checked here as well
    /// (R2-INF-SCH-01): a numeric bound on a field whose values are never
    /// numeric, a length bound on a field whose values are never strings,
    /// a bound node that is not a number (or not a character count), and a
    /// schema no instance can satisfy -- inverted bounds, or an enum with
    /// no values. A default is checked here too (R2-INF-SCH-01): a default
    /// of the wrong type for its field, or one that violates its own
    /// field's bounds, is refused at load -- a bad default would otherwise
    /// load and fail only when the field goes missing. The same checks stay
    /// in `check_constraints` / `validate_instance` as the fail-closed
    /// backstop. Default subtree checks share their proven results across
    /// the fields of this one load (SCH-01-F1), so N fields sharing one
    /// default table cost one walk, not N. Shapes outside these findings
    /// (slot kinds) are deliberately not checked here; a non-`SchemaField`
    /// slot is skipped, not refused, so its behaviour is exactly what it was
    /// before this fix.
    fn check_enforceable(&self) -> Result<()> {
        let root = self
            .module
            .root()
            .ok_or(Error::Schema("schema module has no root"))?;
        let fields = match self.module.get(root) {
            Some(Inode::SchemaTable { fields, .. }) => fields,
            _ => return Err(Error::Schema("schema root must be a SchemaTable")),
        };
        // SCH-01-F1: one proven set for the whole default loop. Every
        // default check that walks a container records the nodes it proves
        // (see `is_value_subtree`); a later field sharing the same default
        // table -- or nesting the same subtable -- reuses the proof instead
        // of re-walking it, so total load work is linear in the schema size
        // instead of quadratic in shared defaults. The set is local to this
        // one load: it never crosses into another schema or a validation (a
        // NodeId is only unique within its own module).
        let mut proven: std::collections::HashSet<NodeId> = std::collections::HashSet::new();
        for (_, node) in fields {
            let Some(Inode::SchemaField(spec)) = self.module.get(*node) else {
                continue;
            };
            if spec.pattern.is_some() {
                return Err(Error::Schema(
                    "pattern constraints are not enforceable by this reader",
                ));
            }
            if let TypeSpec::Table { closed: true } = &spec.typ {
                return Err(Error::Schema(
                    "nested closed tables are not enforceable by this reader",
                ));
            }
            // Bound kinds are checked at load time (R2-INF-SCH-02, extended
            // by R2-INF-SCH-01) so a schema carrying a bound that can never
            // apply to its field can never be pinned; the same checks stay
            // in `check_constraints` as the fail-closed backstop.
            if let Some(min) = spec.min {
                check_numeric_bound_kind(&self.module, &spec.typ, min)?;
            }
            if let Some(max) = spec.max {
                check_numeric_bound_kind(&self.module, &spec.typ, max)?;
            }
            if let Some(min_len) = spec.min_len {
                check_length_bound_kind(&self.module, &spec.typ, min_len)?;
            }
            if let Some(max_len) = spec.max_len {
                check_length_bound_kind(&self.module, &spec.typ, max_len)?;
            }
            // Satisfiability is checked at load time too (R2-INF-SCH-01):
            // a schema no instance can satisfy -- inverted bounds, or an
            // enum with no values -- can never be pinned either.
            check_bounds_satisfiable(&self.module, spec)?;
            // A default is checked at load time too (R2-INF-SCH-01): a
            // default of the wrong type, or one that violates its own
            // field's bounds, can never be read for a missing field, so
            // the schema carrying it can never be pinned. The same check
            // stays in `validate_instance` as the backstop.
            if let Some(default) = spec.default {
                let node = self
                    .module
                    .get(default)
                    .ok_or(Error::Schema("schema default points outside the module"))?;
                if !matches_type(&spec.typ, &self.module, default, node, &mut proven) {
                    return Err(Error::Schema("schema default has the wrong type"));
                }
                self.check_constraints(spec, &self.module, default, node)?;
            }
        }
        Ok(())
    }

    /// Validate an instance module against this schema.
    ///
    /// Fail-closed: a constraint this reader cannot enforce exactly is refused,
    /// a duplicate instance field is refused, and a default is held to the same
    /// type and bounds as a present value.
    pub fn validate_instance(&self, instance: &InfinityModule) -> Result<()> {
        let root = instance
            .root()
            .ok_or(Error::Schema("instance has no root"))?;
        let instance_fields = match instance.get(root) {
            // Only a plain `Table` is an instance. A `SchemaTable` in that
            // position is a schema-shaped program fragment, not a value.
            Some(Inode::Table { fields }) => fields,
            _ => return Err(Error::Schema("instance root must be a table")),
        };
        let mut by_name: std::collections::HashMap<&str, NodeId> =
            std::collections::HashMap::with_capacity(instance_fields.len());
        for (name, id) in instance_fields {
            if by_name.insert(name.as_str(), *id).is_some() {
                // `find` used to take the first of two same-named fields and
                // leave the second unchecked; a duplicate is ambiguous.
                return Err(Error::Schema("instance has duplicate field names"));
            }
        }
        let schema_root = self
            .module
            .root()
            .ok_or(Error::Schema("schema module has no root"))?;
        let schema_fields = match self.module.get(schema_root) {
            Some(Inode::SchemaTable { fields, .. }) => fields,
            _ => return Err(Error::Schema("schema root must be a SchemaTable")),
        };
        let mut declared: std::collections::HashSet<&str> =
            std::collections::HashSet::with_capacity(schema_fields.len());
        // R2-INF-SCH-03: one proven set per module for the whole
        // validation. Every present-value check below addresses the
        // instance module and every default check addresses the schema
        // module, so the two sets never mix proofs across modules
        // (SCH-01-F1) -- but within one module a subtree proven by an
        // earlier field is never re-walked: N fields sharing one subtree
        // cost one walk, not N. The per-call budget stays as the backstop
        // for each individual walk.
        let mut proven_instance: std::collections::HashSet<NodeId> =
            std::collections::HashSet::new();
        let mut proven_defaults: std::collections::HashSet<NodeId> =
            std::collections::HashSet::new();
        for (name, node) in schema_fields {
            declared.insert(name.as_str());
            let spec = match self.module.get(*node) {
                Some(Inode::SchemaField(spec)) => spec,
                _ => return Err(Error::Schema("schema field is not a SchemaField")),
            };
            if let TypeSpec::Table { closed: true } = &spec.typ {
                // The schema class models top-level fields only; a nested closed
                // table cannot be enforced field by field, so accepting the spec
                // would promise more than this reader checks.
                return Err(Error::Schema(
                    "nested closed tables are not enforceable by this reader",
                ));
            }
            match by_name.get(name.as_str()).copied() {
                Some(id) => {
                    let inode = instance
                        .get(id)
                        .ok_or(Error::Schema("instance field points outside the module"))?;
                    // Shared across all present-value checks: every one of
                    // them addresses the instance module (SCH-01-F1), so a
                    // subtree proven by an earlier field is never re-walked
                    // (R2-INF-SCH-03). Proofs from the schema module's
                    // default checks live in `proven_defaults` and never
                    // cross over: a NodeId is only unique within its own
                    // module.
                    if !matches_type(&spec.typ, instance, id, inode, &mut proven_instance) {
                        return Err(Error::Schema("instance field has the wrong type"));
                    }
                    self.check_constraints(spec, instance, id, inode)?;
                }
                None if spec.default.is_some() => {
                    let default = spec.default.expect("checked above");
                    let node = self
                        .module
                        .get(default)
                        .ok_or(Error::Schema("schema default points outside the module"))?;
                    // Shared across all default checks: every one of them
                    // addresses the schema module (SCH-01-F1), so a default
                    // subtree proven by an earlier field is never re-walked
                    // (R2-INF-SCH-03). Proofs from the instance module's
                    // present-value checks live in `proven_instance` and
                    // never cross over.
                    if !matches_type(&spec.typ, &self.module, default, node, &mut proven_defaults) {
                        return Err(Error::Schema("schema default has the wrong type"));
                    }
                    // A default is what a consumer reads for a missing field, so
                    // it must satisfy the same bounds a present value would.
                    self.check_constraints(spec, &self.module, default, node)?;
                }
                None => return Err(Error::Schema("required instance field is missing")),
            }
        }
        if self.closed {
            for (name, _) in instance_fields {
                if !declared.contains(name.as_str()) {
                    return Err(Error::Schema("closed schema rejects an unknown field"));
                }
            }
        }
        Ok(())
    }

    /// Validate bytes by validating, decoding and checking the instance.
    pub fn validate_bytes(&self, bytes: &[u8]) -> Result<()> {
        // `decode` is a full validating decode; validating again would double the
        // cost on untrusted bytes.
        let instance = decode(bytes)?;
        self.validate_instance(&instance)
    }

    /// Enforce the declared bounds on one instance value.
    ///
    /// A constraint this reader cannot enforce is refused rather than ignored: a
    /// schema that looks restrictive must reject what it says it rejects, or the
    /// pinned schema hash means nothing. Comparisons are exact per numeric kind:
    /// an integer bound against an integer value never goes through `f64`, and a
    /// mixed integer/float comparison is refused because rounding would make it
    /// vacuous. Durations compare in nanoseconds (R2-INF-SCH-02): a bound and a
    /// value written in different time units, or as `DurationMs` versus a
    /// quantity, are normalized at resolution before they are compared, and a
    /// bound whose kind does not match the field -- a unitful bound on a
    /// unitless field, a unitless bound on a duration field, a non-time unit
    /// as a duration bound, a quantity as a length bound -- is refused outright.
    /// A bound that cannot apply to the field's type, a bound node that is
    /// not a number (or not a character count), and a schema no instance can
    /// satisfy are refused outright too (R2-INF-SCH-01), as the backstop for
    /// the load-time check in `check_enforceable`.
    fn check_constraints(
        &self,
        spec: &SchemaFieldSpec,
        instance: &InfinityModule,
        id: NodeId,
        node: &Inode,
    ) -> Result<()> {
        if spec.pattern.is_some() {
            return Err(Error::Schema(
                "pattern constraints are not enforceable by this reader",
            ));
        }
        // Backstop for the load-time satisfiability check (R2-INF-SCH-01):
        // a schema no instance can satisfy is refused here too, so a schema
        // that somehow bypassed load can never validate an instance.
        check_bounds_satisfiable(&self.module, spec)?;
        if spec.min.is_some() || spec.max.is_some() {
            // Backstop for the load-time bound-kind check (R2-INF-SCH-02):
            // a unit-confused bound is refused before any comparison.
            if let Some(min) = spec.min {
                check_numeric_bound_kind(&self.module, &spec.typ, min)?;
            }
            if let Some(max) = spec.max {
                check_numeric_bound_kind(&self.module, &spec.typ, max)?;
            }
            let value = numeric(instance, id)
                .ok_or(Error::Schema("a bounded field must hold a numeric value"))?;
            if let Some(min) = spec.min {
                let bound = numeric(&self.module, min)
                    .ok_or(Error::Schema("schema minimum is not a finite number"))?;
                if below(&value, &bound)? {
                    return Err(Error::Schema("instance field is below its minimum"));
                }
            }
            if let Some(max) = spec.max {
                let bound = numeric(&self.module, max)
                    .ok_or(Error::Schema("schema maximum is not a finite number"))?;
                if above(&value, &bound)? {
                    return Err(Error::Schema("instance field is above its maximum"));
                }
            }
        }
        if spec.min_len.is_some() || spec.max_len.is_some() {
            let Inode::Str(text) = node else {
                return Err(Error::Schema("a length-bounded field must hold a string"));
            };
            let length = text.chars().count() as u64;
            if let Some(min) = spec.min_len {
                check_length_bound_kind(&self.module, &spec.typ, min)?;
                let bound = length_bound(&self.module, min)?;
                if length < bound {
                    return Err(Error::Schema("instance field is shorter than its minimum"));
                }
            }
            if let Some(max) = spec.max_len {
                check_length_bound_kind(&self.module, &spec.typ, max)?;
                let bound = length_bound(&self.module, max)?;
                if length > bound {
                    return Err(Error::Schema("instance field is longer than its maximum"));
                }
            }
        }
        Ok(())
    }

    /// Root field names declared by the schema.
    pub fn field_names(&self) -> Result<Vec<String>> {
        let root = self
            .module
            .root()
            .ok_or(Error::Schema("schema module has no root"))?;
        match self.module.get(root) {
            Some(Inode::SchemaTable { fields, .. }) => {
                Ok(fields.iter().map(|(name, _)| name.clone()).collect())
            }
            _ => Err(Error::Schema("schema root must be a SchemaTable")),
        }
    }

    /// Root node id of the schema module (for diagnostics/tools).
    pub fn root(&self) -> Option<NodeId> {
        self.module.root()
    }
}

/// A numeric value of an instance or a schema bound, in a single unit.
///
/// Durations are normalized to nanoseconds at resolution (R2-INF-SCH-02):
/// a `DurationMs` is its millisecond count times 1,000,000 and a quantity
/// in a time unit is its value times the unit's nanosecond factor, so two
/// durations compare in the same unit however they were written. A plain
/// `Int`/`Float` stays a bare number: it has no unit to normalize. A
/// quantity in a non-time unit is not a number here at all -- there is no
/// factor that turns metres into a duration, so it resolves to `None` and
/// the caller refuses the bound instead of comparing a bare number.
///
/// A float keeps the value it was normalized from and the factor it was
/// multiplied by alongside the normalized product (SCH-02-F1, round 2):
/// two distinct floats can round to the same product -- 5.123456789 and
/// 5.1234567890000005 seconds both normalize to exactly 5_123_456_789.0
/// ns -- and comparing the products alone would accept the out-of-range
/// one. `above` / `below` compare the products first and resolve a tie
/// exactly (see `exact_float_product_eq`); a tie that is not proven
/// exactly equal fails closed.
#[derive(Clone, Copy)]
enum Numeric {
    Int(i128),
    Float {
        /// The value times the factor, rounded once to `f64`.
        nanos: f64,
        /// The float before normalization.
        value: f64,
        /// The nanosecond factor it was multiplied by (1 for a plain float).
        factor: i128,
    },
}

/// Resolve a node to a finite number, normalizing durations to nanoseconds.
///
/// A non-finite float is not a number for constraint purposes: every comparison
/// against it is false, which would make a bound vacuous. A quantity in a
/// non-time unit is not a number either: its unit has no nanosecond factor,
/// so it resolves to `None` and the bound is refused rather than compared
/// as the bare inner number. Integer normalization is checked: a product
/// that overflows `i128` is refused the same way. A float keeps its original
/// value and factor (SCH-02-F1): the normalized product alone cannot decide
/// a bound check when two distinct floats round to it.
fn numeric(module: &InfinityModule, id: NodeId) -> Option<Numeric> {
    match module.get(id)? {
        Inode::Int(value) => Some(Numeric::Int(i128::from(*value))),
        Inode::DurationMs(value) => {
            let nanos = i128::from(*value).checked_mul(1_000_000)?;
            Some(Numeric::Int(nanos))
        }
        Inode::Float(value) if value.is_finite() => Some(Numeric::Float {
            nanos: *value,
            value: *value,
            factor: 1,
        }),
        Inode::Quantity { value, unit } => {
            let factor = unit.nanoseconds_per_unit()?;
            match module.get(*value)? {
                Inode::Int(value) => {
                    let nanos = i128::from(*value).checked_mul(factor)?;
                    Some(Numeric::Int(nanos))
                }
                Inode::Float(value) if value.is_finite() => {
                    let nanos = *value * (factor as f64);
                    if nanos.is_finite() {
                        Some(Numeric::Float {
                            nanos,
                            value: *value,
                            factor,
                        })
                    } else {
                        None
                    }
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Whether `a * fa` equals `b * fb` exactly, for finite floats `a` / `b`
/// and positive integer factors `fa` / `fb` (SCH-02-F1, round 2).
///
/// This is the tie-break for `above` / `below` when two normalized
/// products compare equal: the products are each one rounded `f64`
/// multiplication, so their equality proves nothing about the exact
/// products, and no second rounded `f64` division may be used as the
/// proof either. Instead each exact product is decomposed into integer
/// significand/exponent arithmetic (see `exact_product_parts`): a float
/// is an integer significand times a power of two, the factor is an
/// integer, and the product is therefore an odd integer times a power
/// of two. Two products are exactly equal if and only if those two
/// parts agree. Zero is handled before decomposition (a zero product
/// equals only a zero product); a positive factor never flips a sign,
/// so opposite signs are unequal. Callers pass finite floats and
/// positive factors only -- `numeric()` guarantees both.
fn exact_float_product_eq(a: f64, fa: i128, b: f64, fb: i128) -> bool {
    debug_assert!(a.is_finite() && b.is_finite());
    debug_assert!(fa > 0 && fb > 0);
    if a == 0.0 || b == 0.0 {
        return a == 0.0 && b == 0.0;
    }
    if a.is_sign_negative() != b.is_sign_negative() {
        return false;
    }
    let (odd_a, exp_a) = exact_product_parts(a, fa);
    let (odd_b, exp_b) = exact_product_parts(b, fb);
    odd_a == odd_b && exp_a == exp_b
}

/// Decompose the exact product `value * factor` -- finite non-zero
/// `value`, positive `factor` -- into `(odd, exp)` with `odd` odd and
/// `value * factor == odd * 2^exp`.
///
/// A finite non-zero `f64` is an integer significand `m` times a power
/// of two: `m` is the 52-bit fraction with the implicit leading bit for
/// a normal (`value == m * 2^(field - 1075)`), or the bare fraction for
/// a subnormal (`value == m * 2^-1074`). Multiplying by the factor keeps
/// the product an integer (`m < 2^53`, the largest time factor is
/// 604_800_000_000_000 < 2^50, so the product is `< 2^103` and fits in
/// `i128`); stripping its factors of two leaves the odd part and folds
/// the count into the exponent. The decomposition is unique, so equality
/// of both parts is exact equality of the products -- no float rounding
/// is involved anywhere in the comparison.
fn exact_product_parts(value: f64, factor: i128) -> (i128, i32) {
    let bits = value.to_bits();
    let field = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    let (significand, exponent) = if field == 0 {
        (fraction, -1074)
    } else {
        (fraction | (1u64 << 52), field - 1075)
    };
    let product = i128::from(significand) * factor;
    let zeros = product.trailing_zeros();
    (product >> zeros, exponent + zeros as i32)
}

fn below(value: &Numeric, bound: &Numeric) -> Result<bool> {
    match (value, bound) {
        (Numeric::Int(value), Numeric::Int(bound)) => Ok(value < bound),
        (
            Numeric::Float {
                nanos: value_nanos,
                value,
                factor: value_factor,
            },
            Numeric::Float {
                nanos: bound_nanos,
                value: bound,
                factor: bound_factor,
            },
        ) => {
            if value_nanos < bound_nanos {
                Ok(true)
            } else if value_nanos > bound_nanos {
                Ok(false)
            } else {
                // The normalized products tie, which proves nothing: a
                // strict product inequality decides the comparison
                // (correctly-rounded multiplication by a positive factor
                // is monotone), but a tie may hide an exact difference
                // in either direction. Refuse unless the exact products
                // are proven equal -- failing closed on both sides, so
                // no out-of-range value can slip through a tie.
                Ok(!exact_float_product_eq(
                    *value,
                    *value_factor,
                    *bound,
                    *bound_factor,
                ))
            }
        }
        _ => Err(Error::Schema(
            "mixed integer/float bounds are not enforceable",
        )),
    }
}

fn above(value: &Numeric, bound: &Numeric) -> Result<bool> {
    match (value, bound) {
        (Numeric::Int(value), Numeric::Int(bound)) => Ok(value > bound),
        (
            Numeric::Float {
                nanos: value_nanos,
                value,
                factor: value_factor,
            },
            Numeric::Float {
                nanos: bound_nanos,
                value: bound,
                factor: bound_factor,
            },
        ) => {
            if value_nanos > bound_nanos {
                Ok(true)
            } else if value_nanos < bound_nanos {
                Ok(false)
            } else {
                // As in `below`: a product tie is resolved exactly, and
                // fails closed unless exact equality is proven.
                Ok(!exact_float_product_eq(
                    *value,
                    *value_factor,
                    *bound,
                    *bound_factor,
                ))
            }
        }
        _ => Err(Error::Schema(
            "mixed integer/float bounds are not enforceable",
        )),
    }
}

fn length_bound(module: &InfinityModule, id: NodeId) -> Result<u64> {
    // A length is a count of characters: only a plain integer node names
    // one. A quantity or a duration is not a count, however small its
    // inner number is (R2-INF-SCH-02: Quantity(3, Hours) used to pass as
    // a 3-character minimum).
    match module.get(id) {
        Some(Inode::Int(value)) if *value >= 0 => {
            u64::try_from(*value).map_err(|_| Error::Schema("length bound is too large"))
        }
        _ => Err(Error::Schema("length bound must be a non-negative integer")),
    }
}

/// Whether a schema could validate any instance at all (R2-INF-SCH-01).
///
/// A schema that can never validate any instance is refused at load in
/// `check_enforceable`, with this same check kept in `check_constraints`
/// as the fail-closed backstop. Three exact cases are decided here:
///
/// * an `Enum` with no values: no instance string can ever match it.
///   (The backstop for this case is unreachable via `validate_instance`
///   today -- `matches_type` fails for every value and every default
///   before `check_constraints` runs -- but it is kept so the load check
///   and the backstop stay the same function.)
/// * inverted numeric bounds: both bounds resolve to numbers of the same
///   kind and the minimum is above the maximum, so no value can clear
///   both. Duration pairs are decided the same way after normalization
///   to nanoseconds: an inverted Duration pair can never validate any
///   instance, exactly like an inverted Int/Float pair -- for Int
///   quantities the decision is exact integer math (10 h =
///   36,000,000,000,000 ns > 20 s = 20,000,000,000 ns), and for Float
///   pairs the tie corollary below proves exactness. The SCH-02
///   audit-shape fixture that used to pin load-OK for an inverted
///   Duration pair was split into min-only and max-only schemas, so no
///   pinned test needs an inverted Duration schema to load.
///   Integer bounds compare exactly; float bounds compare their
///   normalized products, which is exact in one direction only: a
///   strictly greater product proves the exact minimum is above the
///   exact maximum (correctly-rounded multiplication by a positive
///   factor is monotone), so a strict product inequality refuses, while
///   a product TIE refuses only when the exact products are proven
///   unequal by `exact_float_product_eq` -- a tie with unequal exact
///   products is unsatisfiable too, because a validating value would
///   need a normalized product strictly between two equal products, or
///   exact equality with both bounds at once, and neither exists; a tie
///   with equal exact products (the minimum IS the maximum) still loads.
/// * inverted length bounds: both bounds resolve to character counts
///   and the minimum length is above the maximum length.
///
/// What is deliberately NOT decided here: a bound that does not resolve
/// to a number (a non-finite float -- pinned load-OK by
/// `a_non_finite_bound_is_refused`) leaves the decision to the existing
/// validate-time refusal, and a mixed int/float pair leaves it to the
/// existing mixed refusal (pinned load-OK by the SCH-02 mixed test).
/// A default is not checked by this helper: defaults are checked in
/// `check_enforceable` instead (same load-time refusal, with the
/// validate-time default check in `validate_instance` as the backstop).
fn check_bounds_satisfiable(module: &InfinityModule, spec: &SchemaFieldSpec) -> Result<()> {
    if let TypeSpec::Enum(values) = &spec.typ {
        if values.is_empty() {
            return Err(Error::Schema(
                "an enum with no values can never match an instance",
            ));
        }
    }
    if let (Some(min), Some(max)) = (spec.min, spec.max) {
        match (numeric(module, min), numeric(module, max)) {
            (Some(Numeric::Int(min_value)), Some(Numeric::Int(max_value)))
                if min_value > max_value =>
            {
                return Err(Error::Schema("schema minimum is above its maximum"));
            }
            (
                Some(Numeric::Float {
                    nanos: min_nanos,
                    value: min_value,
                    factor: min_factor,
                }),
                Some(Numeric::Float {
                    nanos: max_nanos,
                    value: max_value,
                    factor: max_factor,
                }),
            ) if min_nanos > max_nanos
                || (min_nanos == max_nanos
                    && !exact_float_product_eq(min_value, min_factor, max_value, max_factor)) =>
            {
                return Err(Error::Schema("schema minimum is above its maximum"));
            }
            // A bound that does not resolve, or a mixed int/float pair, is
            // refused at validate time, not here (SCH-02 mixed test and the
            // non-finite-bound test pin load-OK for both).
            _ => {}
        }
    }
    if let (Some(min_len), Some(max_len)) = (spec.min_len, spec.max_len) {
        if let (Ok(min_value), Ok(max_value)) =
            (length_bound(module, min_len), length_bound(module, max_len))
        {
            if min_value > max_value {
                return Err(Error::Schema(
                    "schema minimum length is above its maximum length",
                ));
            }
        }
    }
    Ok(())
}

/// Whether a min/max bound node may bound a field of the declared type.
///
/// A bound is a safety guarantee, so its kind must match the field
/// (R2-INF-SCH-02): a duration field is bounded only by a duration -- a
/// `DurationMs` or a quantity in a time unit -- and every other field
/// only by a plain number. Anything else is refused rather than compared
/// as a bare number: a unitful bound on a unitless field, a unitless
/// bound on a duration field (its unit would be undefined), or a quantity
/// in a non-time unit as a duration bound. The broader kind check
/// (R2-INF-SCH-01) extends this: a plain number bounds only a field whose
/// values can be numeric -- Int, Float, or Any, whose values may be
/// numeric -- and never a String, Bool, Enum, Table, Bytes, Blob, Secret
/// or Null field, whose values a numeric bound can never apply to. A
/// bound node that is not a number at all -- a Str, a Table, an Ident, a
/// quantity whose inner value is not a number, or a dangling id -- is
/// refused here too, instead of failing at validate time with "schema
/// minimum is not a finite number". A non-finite Float bound is NOT
/// refused here: it loads and is refused at validate time, as the
/// existing `a_non_finite_bound_is_refused` test pins.
fn check_numeric_bound_kind(module: &InfinityModule, typ: &TypeSpec, id: NodeId) -> Result<()> {
    let duration = matches!(typ, TypeSpec::Duration);
    match module.get(id) {
        Some(Inode::Quantity { value, unit }) => {
            // A quantity bound whose inner value is not a number is not a
            // bound at all: `numeric()` resolves it to nothing, so it can
            // never be a finite bound (R2-INF-SCH-01).
            match module.get(*value) {
                Some(Inode::Int(_)) | Some(Inode::Float(_)) => {}
                _ => {
                    return Err(Error::Schema("schema bound quantity must hold a number"));
                }
            }
            if duration {
                if unit.nanoseconds_per_unit().is_some() {
                    Ok(())
                } else {
                    Err(Error::Schema("schema bound unit is not a time unit"))
                }
            } else {
                Err(Error::Schema(
                    "schema bound on a non-duration field must be a plain number",
                ))
            }
        }
        Some(Inode::DurationMs(_)) => {
            if duration {
                Ok(())
            } else {
                Err(Error::Schema(
                    "schema bound on a non-duration field must be a plain number",
                ))
            }
        }
        Some(Inode::Int(_)) | Some(Inode::Float(_)) => {
            if duration {
                Err(Error::Schema(
                    "schema bound on a duration field must be a duration",
                ))
            } else if matches!(typ, TypeSpec::Int | TypeSpec::Float | TypeSpec::Any) {
                Ok(())
            } else {
                // A plain number on a field whose values are never numeric
                // can never apply: the schema would load and fail every
                // instance at validate time instead (R2-INF-SCH-01).
                Err(Error::Schema(
                    "a numeric bound cannot apply to this field type",
                ))
            }
        }
        _ => Err(Error::Schema(
            "schema bound must be a plain number or a duration",
        )),
    }
}

/// Whether a length bound node may bound a field of the declared type.
///
/// Only a plain integer names a character count. A quantity or a
/// duration is refused here (R2-INF-SCH-02); every other non-numeric
/// node kind is refused here too (R2-INF-SCH-01) instead of failing at
/// validate time in `length_bound`. A length bound can only apply where
/// the value is a string -- a String field, an Enum field (its values
/// are strings), or an Any field (its value may be one) -- and is
/// refused on every other field type. An Int or Float node stays
/// loadable on a string field whatever its value: a negative or
/// fractional length bound is refused at validate time, as the existing
/// `length_bounds_must_be_non_negative_integers` test pins.
fn check_length_bound_kind(module: &InfinityModule, typ: &TypeSpec, id: NodeId) -> Result<()> {
    match module.get(id) {
        Some(Inode::Quantity { .. }) | Some(Inode::DurationMs(_)) => Err(Error::Schema(
            "length bound must be a plain non-negative integer",
        )),
        Some(Inode::Int(_)) | Some(Inode::Float(_)) => {
            if matches!(typ, TypeSpec::String | TypeSpec::Enum(_) | TypeSpec::Any) {
                Ok(())
            } else {
                Err(Error::Schema(
                    "a length bound cannot apply to this field type",
                ))
            }
        }
        _ => Err(Error::Schema(
            "length bound must be a plain non-negative integer",
        )),
    }
}

/// Whether a node is a *value* of the declared type.
///
/// Only the value plane matches: an `Ident`, an `Interpolate`, a `SecretRef`, a
/// `SchemaTable`, an `Env` or a `ContentAddressed` node is a program fragment,
/// not a value, and accepting one would let a "typed" instance resolve into
/// something the schema never described.
fn matches_type(
    typ: &TypeSpec,
    module: &InfinityModule,
    id: NodeId,
    node: &Inode,
    proven: &mut std::collections::HashSet<NodeId>,
) -> bool {
    match typ {
        TypeSpec::Null => matches!(node, Inode::Null),
        TypeSpec::Bool => matches!(node, Inode::Bool(_)),
        TypeSpec::Int => matches!(node, Inode::Int(_)),
        TypeSpec::Float => matches!(node, Inode::Float(value) if value.is_finite()),
        TypeSpec::String => matches!(node, Inode::Str(_)),
        // A duration is a millisecond count or a quantity in a time unit; the
        // discriminant range 0..=7 is the closed time table (layout §5.2). The
        // quantity's value must itself be numeric.
        TypeSpec::Duration => match node {
            Inode::DurationMs(_) => true,
            Inode::Quantity { value, unit } => {
                unit.discriminant() <= 7
                    && match module.get(*value) {
                        Some(Inode::Int(_)) => true,
                        Some(Inode::Float(value)) => value.is_finite(),
                        _ => false,
                    }
            }
            _ => false,
        },
        // A tainted blob carries secret-bearing payload identity; it is not a
        // public value of a declared Bytes/Blob field.
        TypeSpec::Bytes | TypeSpec::Blob => {
            matches!(node, Inode::Blob { tainted: false, .. })
        }
        // An open table admits any shape, but its cone is still data: a nested
        // `Ident` or `SecretRef` is program plane and must not pass because its
        // parent is a table (F-05).
        TypeSpec::Table { closed } => {
            !closed && matches!(node, Inode::Table { .. }) && is_value_subtree(module, id, proven)
        }
        TypeSpec::Enum(values) => match node {
            Inode::Str(value) => values.iter().any(|candidate| candidate == value),
            _ => false,
        },
        // A locator is not a secret value; only the secret itself is.
        TypeSpec::Secret => matches!(node, Inode::Secret(_)),
        // `Any` still means a value: it does not open the program plane, and
        // that has to hold for the whole cone, not only this node (F-05).
        TypeSpec::Any => is_value_subtree(module, id, proven),
    }
}

/// Whether this node and every node under it is value plane.
///
/// `Any` and an open table admit a container, but the schema's promise is that
/// the data plane does not smuggle a program node (an `Ident`, a `SecretRef`, an
/// interpolation) in a child. The walk is iterative and budgeted: a hostile
/// graph (a cycle cannot survive validation, but `validate_instance` also
/// accepts a hand-built module) is refused rather than walked forever (F-05).
///
/// A shared child is visited once (INF-SCHEMA-01): without the `visited` set
/// every parent reference re-charged the same node against the budget, so a
/// valid deduplicated value -- a table with 100 fields pointing at one `Str`
/// -- exhausted it and was refused. The set is scoped to this one walk,
/// exactly like `merge.rs` `has_secret`'s `seen` set is scoped to one call.
/// The `proven` set is the cross-check companion (SCH-01-F1): it carries the
/// nodes already proven to be roots of value subtrees by an earlier check in
/// the SAME load (`check_enforceable` threads one set through its whole
/// default loop) or the same validation, so N fields sharing one default
/// table walk it once instead of N times -- total load work is linear in the
/// schema size. A failed walk records nothing, and the set never crosses a
/// load/validation boundary: each `check_enforceable` call starts from its
/// own set, and `validate_instance` keeps one set per module for the whole
/// call (R2-INF-SCH-03) -- one for the present-value checks, which all
/// address the instance module, and one for the default checks, which all
/// address the schema module -- because a NodeId is only unique within its
/// own module. The budget stays: it bounds the walk itself, and
/// the two guards serve different purposes (the set dedupes sharing, the
/// budget caps total work).
fn is_value_subtree(
    module: &InfinityModule,
    root: NodeId,
    proven: &mut std::collections::HashSet<NodeId>,
) -> bool {
    if proven.contains(&root) {
        // This exact subtree was already proven a value subtree by an
        // earlier check sharing this set: its whole cone is value plane,
        // so there is nothing left to walk (SCH-01-F1).
        return true;
    }
    let mut budget = module.node_count().saturating_mul(2).saturating_add(64);
    let mut visited: std::collections::HashSet<NodeId> = std::collections::HashSet::new();
    let mut stack: Vec<NodeId> = vec![root];
    while let Some(id) = stack.pop() {
        if proven.contains(&id) {
            // Already proven by an earlier check sharing this set: the whole
            // cone under this node is value plane, so do not descend into it
            // again and do not charge it against this call's budget.
            continue;
        }
        if !visited.insert(id) {
            continue;
        }
        match budget.checked_sub(1) {
            Some(left) => budget = left,
            None => return false,
        }
        let Some(node) = module.get(id) else {
            return false;
        };
        match node {
            Inode::Array { elements } => {
                stack.extend(elements.iter().copied());
            }
            Inode::Table { fields } => {
                stack.extend(fields.iter().map(|(_, value)| *value));
            }
            other if is_value_node(module, other) => {}
            _ => return false,
        }
    }
    // The walk completed: every node it visited passed the value-plane
    // check, and every container's children were all pushed and visited (or
    // already proven), so every visited node is itself the root of a value
    // subtree. Record them all, so a later check sharing this set never
    // re-walks them (SCH-01-F1). Nothing is recorded when the walk fails:
    // a failed walk proves nothing about the nodes it did visit.
    proven.extend(visited);
    true
}

/// The value plane: literals and the containers a consumer can read directly.
fn is_value_node(module: &InfinityModule, node: &Inode) -> bool {
    match node {
        Inode::Null
        | Inode::Bool(_)
        | Inode::Int(_)
        | Inode::Str(_)
        | Inode::DurationMs(_)
        | Inode::Array { .. }
        | Inode::Table { .. } => true,
        Inode::Float(value) => value.is_finite(),
        Inode::Quantity { value, .. } => match module.get(*value) {
            Some(Inode::Int(_)) => true,
            Some(Inode::Float(value)) => value.is_finite(),
            _ => false,
        },
        Inode::Blob { tainted, .. } => !tainted,
        _ => false,
    }
}
