(component
  (core module $A
    (func (export "add") (param i32 i32) (result i32)
      local.get 0 local.get 1 i32.add))
  (core module $B
    (func (export "twice") (param i32) (result i32)
      local.get 0 i32.const 2 i32.mul))
  (component $Inner
    (core module $C
      (func (export "id") (param i32) (result i32) local.get 0)))
)
