// Arc is allowed here and nowhere else in the core crate's Arrow code: Arrow's ArrayRef,
// FieldRef and SchemaRef are the handle types of the Arrow boundary, so wrapping an owned value
// in one needs an Arc and every such wrap goes through this module.

#![expect(
    clippy::disallowed_types,
    reason = "Arrow ownership: ArrayRef, FieldRef and SchemaRef are Arc handles"
)]

use std::sync::Arc;

use arrow_array::{Array, ArrayRef};
use arrow_schema::{Field, FieldRef, Schema, SchemaRef};

pub(crate) fn array(array: impl Array + 'static) -> ArrayRef {
    Arc::new(array)
}

pub(crate) fn field(field: Field) -> FieldRef {
    Arc::new(field)
}

pub(crate) fn schema(schema: Schema) -> SchemaRef {
    Arc::new(schema)
}

pub(crate) fn share_schema(schema: &SchemaRef) -> SchemaRef {
    Arc::clone(schema)
}
