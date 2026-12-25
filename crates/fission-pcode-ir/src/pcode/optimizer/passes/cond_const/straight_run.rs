//! A straight-line run of p-code, evaluated for one seed value after another.
//!
//! Every operation the analysis evaluates is strict: one unknown input makes the
//! output unknown. So the value asked for is known exactly when every byte it
//! rests on is, and which bytes those are does not depend on the seed values.
//! They are found once, reading the run backwards, and only the ops that write
//! them are evaluated.

use rustc_hash::FxHashMap;

use super::{ByteKey, ByteOrder, TrackedSpaces, byte_position, const_value, eval_pure, mask};
use crate::pcode::{PcodeOp, PcodeOpcode, Varnode};

/// No evaluated operation takes more inputs.
const MAX_INPUTS: usize = 2;

/// What a query rests on in a run whose seeds fix all of it.
#[derive(Debug, Clone)]
pub struct StraightRun {
    seeds: Vec<Storage>,
    steps: Vec<Step>,
    query: Operand,
    /// The value of every byte the run touches.
    bytes: Vec<u8>,
}

/// The byte slots of one varnode, least significant first.
#[derive(Debug, Clone, Copy)]
struct Storage {
    slots: [u32; 8],
    size: u32,
}

#[derive(Debug, Clone, Copy)]
enum Operand {
    Constant(u64, u32),
    Stored(Storage),
}

#[derive(Debug, Clone)]
struct Step {
    opcode: PcodeOpcode,
    inputs: [Operand; MAX_INPUTS],
    input_count: usize,
    output: Storage,
}

/// Numbers the storage bytes a run touches.
struct Slots {
    of: FxHashMap<ByteKey, u32>,
    order: ByteOrder,
}

impl Slots {
    fn storage(&mut self, vn: &Varnode) -> Option<Storage> {
        if !(1..=8).contains(&vn.size) {
            return None;
        }
        vn.offset.checked_add(u64::from(vn.size))?;
        let mut slots = [0; 8];
        for index in 0..vn.size {
            let key = (
                vn.space_id,
                vn.offset + byte_position(index, vn.size, self.order),
            );
            let next = self.of.len() as u32;
            slots[index as usize] = *self.of.entry(key).or_insert(next);
        }
        Some(Storage {
            slots,
            size: vn.size,
        })
    }

    fn operand(&mut self, vn: &Varnode) -> Option<Operand> {
        if vn.is_constant {
            Some(Operand::Constant(const_value(vn)?, vn.size))
        } else {
            self.storage(vn).map(Operand::Stored)
        }
    }
}

/// The bytes still to be explained, by slot.
#[derive(Default)]
struct Needed(Vec<bool>);

impl Needed {
    fn set(&mut self, storage: &Storage, needed: bool) {
        for &slot in storage.slots() {
            let slot = slot as usize;
            if slot >= self.0.len() {
                self.0.resize(slot + 1, false);
            }
            self.0[slot] = needed;
        }
    }

    fn add(&mut self, operand: &Operand) {
        if let Operand::Stored(storage) = operand {
            self.set(storage, true);
        }
    }

    fn any(&self) -> bool {
        self.0.contains(&true)
    }
}

impl StraightRun {
    pub(super) fn new(
        ops: &[PcodeOp],
        seeds: &[Varnode],
        query: &Varnode,
        tracked: &TrackedSpaces,
        order: ByteOrder,
    ) -> Option<Self> {
        if ops.iter().any(|op| {
            matches!(
                op.opcode,
                PcodeOpcode::Branch
                    | PcodeOpcode::CBranch
                    | PcodeOpcode::BranchInd
                    | PcodeOpcode::Return
            )
        }) {
            return None;
        }
        let mut slots = Slots {
            of: FxHashMap::default(),
            order,
        };
        let seeds: Vec<Storage> = seeds
            .iter()
            .map(|vn| {
                (!vn.is_constant && tracked.contains(vn.space_id))
                    .then(|| slots.storage(vn))
                    .flatten()
            })
            .collect::<Option<_>>()?;
        let query = slots.operand(query)?;
        let mut needed = Needed::default();
        needed.add(&query);

        let mut steps = Vec::new();
        for op in ops.iter().rev() {
            if !needed.any() {
                break;
            }
            match op.opcode {
                // What `transfer` drops the whole state for.
                PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther => return None,
                PcodeOpcode::Store => {
                    if op.inputs.len() == 3
                        && op.inputs[0].is_constant
                        && tracked.contains(op.inputs[0].constant_val as u64)
                    {
                        return None;
                    }
                    continue;
                }
                _ => {}
            }
            let Some(out) = &op.output else { continue };
            if out.is_constant || !tracked.contains(out.space_id) {
                continue;
            }
            let writes_needed = (0..u64::from(out.size)).any(|at| {
                out.offset
                    .checked_add(at)
                    .and_then(|offset| slots.of.get(&(out.space_id, offset)))
                    .is_some_and(|&slot| needed.0.get(slot as usize) == Some(&true))
            });
            if !writes_needed {
                continue;
            }
            // From here on, whatever cannot be evaluated leaves a needed byte
            // unknown.
            let output = slots.storage(out)?;
            if op.inputs.is_empty() || op.inputs.len() > MAX_INPUTS {
                return None;
            }
            needed.set(&output, false);
            let mut inputs = [Operand::Constant(0, 1); MAX_INPUTS];
            for (operand, vn) in inputs.iter_mut().zip(&op.inputs) {
                *operand = slots.operand(vn)?;
                needed.add(operand);
            }
            steps.push(Step {
                opcode: op.opcode,
                inputs,
                input_count: op.inputs.len(),
                output,
            });
        }
        for seed in &seeds {
            needed.set(seed, false);
        }
        if needed.any() {
            return None;
        }
        steps.reverse();
        Some(Self {
            seeds,
            steps,
            query,
            bytes: vec![0; slots.of.len()],
        })
    }

    /// The value asked for when the seeds hold `values`, one for each. `None`
    /// when an operation has no result for them.
    ///
    /// # Panics
    ///
    /// When there are not as many values as seeds.
    #[must_use]
    pub fn value(&mut self, values: &[u64]) -> Option<u64> {
        assert_eq!(values.len(), self.seeds.len(), "one value for each seed");
        for (seed, value) in self.seeds.iter().zip(values) {
            seed.write(&mut self.bytes, *value);
        }
        for step in &self.steps {
            let mut inputs = [(0, 0); MAX_INPUTS];
            for (input, operand) in inputs.iter_mut().zip(&step.inputs) {
                *input = operand.read(&self.bytes);
            }
            let value = eval_pure(step.opcode, &inputs[..step.input_count], step.output.size)?;
            step.output.write(&mut self.bytes, value);
        }
        Some(self.query.read(&self.bytes).0)
    }
}

impl Storage {
    fn slots(&self) -> &[u32] {
        &self.slots[..self.size as usize]
    }

    fn write(&self, bytes: &mut [u8], value: u64) {
        for (index, &slot) in self.slots().iter().enumerate() {
            bytes[slot as usize] = (value >> (8 * index)) as u8;
        }
    }
}

impl Operand {
    /// The value held and its width.
    fn read(&self, bytes: &[u8]) -> (u64, u32) {
        match self {
            Self::Constant(value, size) => (*value, *size),
            Self::Stored(storage) => {
                let mut value = 0;
                for (index, &slot) in storage.slots().iter().enumerate() {
                    value |= u64::from(bytes[slot as usize]) << (8 * index);
                }
                (value & mask(storage.size), storage.size)
            }
        }
    }
}
