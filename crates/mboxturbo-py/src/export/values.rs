use std::ops::Range;

use arrow_array::cast::AsArray as _;
use arrow_array::{
    Array, ArrayAccessor, BooleanArray, Int8Array, Int32Array, Int64Array, LargeBinaryArray,
    ListArray, OffsetSizeTrait, RecordBatch, StringArray, StructArray, TimestampMicrosecondArray,
    UInt8Array, UInt32Array, UInt64Array,
};
use mboxturbo::Column;
use pyo3::IntoPyObjectExt as _;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyString, PyTuple};

use crate::convert::utc_datetime;
use crate::entry::{BodySource, PartData, PyEntryAttachment, PyMessageBody};
use crate::errors::MboxTurboError;

#[derive(Debug)]
enum Cells {
    Body(Box<BodyCells>),
    Boolean(BooleanArray),
    Bytes(LargeBinaryArray),
    Date(TimestampMicrosecondArray),
    Int32(Int32Array),
    Int64(Int64Array),
    Int8(Int8Array),
    List(Box<ListCells>),
    Parts(Box<PartCells>),
    Struct(Box<StructCells>),
    Text(StringArray),
    UInt32(UInt32Array),
    UInt64(UInt64Array),
    UInt8(UInt8Array),
}

impl Cells {
    fn number(array: &dyn Array) -> Option<Self> {
        None.or_else(|| array.as_primitive_opt().cloned().map(Self::UInt64))
            .or_else(|| array.as_primitive_opt().cloned().map(Self::UInt32))
            .or_else(|| array.as_primitive_opt().cloned().map(Self::UInt8))
            .or_else(|| array.as_primitive_opt().cloned().map(Self::Int64))
            .or_else(|| array.as_primitive_opt().cloned().map(Self::Int32))
            .or_else(|| array.as_primitive_opt().cloned().map(Self::Int8))
    }

    fn of_column(py: Python<'_>, column: &Column, array: &dyn Array) -> Option<Self> {
        if *column == Column::Body {
            return BodyCells::new(py, array).map(|cells| Self::Body(Box::new(cells)));
        }
        if matches!(column, Column::Attachments | Column::InlineParts) {
            return PartCells::new(array).map(|cells| Self::Parts(Box::new(cells)));
        }
        Self::of_type(py, array)
    }

    fn of_type(py: Python<'_>, array: &dyn Array) -> Option<Self> {
        None.or_else(|| array.as_string_opt().cloned().map(Self::Text))
            .or_else(|| Self::number(array))
            .or_else(|| array.as_boolean_opt().cloned().map(Self::Boolean))
            .or_else(|| array.as_binary_opt().cloned().map(Self::Bytes))
            .or_else(|| utc_dates(array).map(Self::Date))
            .or_else(|| ListCells::new(py, array).map(|cells| Self::List(Box::new(cells))))
            .or_else(|| StructCells::new(py, array).map(|cells| Self::Struct(Box::new(cells))))
    }

    fn read<'py>(&self, py: Python<'py>, row: usize) -> PyResult<Bound<'py, PyAny>> {
        match self {
            Self::Body(cells) => cells.read(py, row),
            Self::Boolean(array) => scalar(py, array, row),
            Self::Bytes(array) => scalar(py, array, row),
            Self::Date(array) => date(py, array, row),
            Self::Int8(array) => scalar(py, array, row),
            Self::Int32(array) => scalar(py, array, row),
            Self::Int64(array) => scalar(py, array, row),
            Self::List(cells) => cells.read(py, row),
            Self::Parts(cells) => cells.read(py, row),
            Self::Struct(cells) => cells.read(py, row),
            Self::Text(array) => scalar(py, array, row),
            Self::UInt8(array) => scalar(py, array, row),
            Self::UInt32(array) => scalar(py, array, row),
            Self::UInt64(array) => scalar(py, array, row),
        }
    }
}

#[derive(Debug)]
struct BodyCells {
    html: ListCells,
    is_parsed: BooleanArray,
    plain_text: ListCells,
}

impl BodyCells {
    fn new(py: Python<'_>, array: &dyn Array) -> Option<Self> {
        let bodies = array.as_struct_opt()?;
        Some(Self {
            html: ListCells::new(py, bodies.column_by_name("html")?)?,
            is_parsed: bodies
                .column_by_name("is_parsed")?
                .as_boolean_opt()?
                .clone(),
            plain_text: ListCells::new(py, bodies.column_by_name("plain_text")?)?,
        })
    }

    fn read<'py>(&self, py: Python<'py>, row: usize) -> PyResult<Bound<'py, PyAny>> {
        PyMessageBody::of(BodySource::Row {
            html: PyTuple::new(py, self.html.items(py, row)?)?.unbind(),
            is_parsed: self.is_parsed.value(row),
            plain_text: PyTuple::new(py, self.plain_text.items(py, row)?)?.unbind(),
        })
        .into_bound_py_any(py)
    }
}

#[derive(Debug)]
struct ListCells {
    list: ListArray,
    values: Cells,
}

impl ListCells {
    fn items<'py>(&self, py: Python<'py>, row: usize) -> PyResult<Vec<Bound<'py, PyAny>>> {
        span(&self.list, row)
            .map(|item| self.values.read(py, item))
            .collect()
    }

    fn new(py: Python<'_>, array: &dyn Array) -> Option<Self> {
        let list: &ListArray = array.as_list_opt()?;
        Some(Self {
            list: list.clone(),
            values: Cells::of_type(py, list.values())?,
        })
    }

    fn read<'py>(&self, py: Python<'py>, row: usize) -> PyResult<Bound<'py, PyAny>> {
        if self.list.is_null(row) {
            return Ok(py.None().into_bound(py));
        }
        self.items(py, row)?.into_bound_py_any(py)
    }
}

#[derive(Debug)]
struct PartCells {
    content_id: StringArray,
    content_type: StringArray,
    data: LargeBinaryArray,
    filename: StringArray,
    is_inline: BooleanArray,
    list: ListArray,
}

impl PartCells {
    fn new(array: &dyn Array) -> Option<Self> {
        let list: &ListArray = array.as_list_opt()?;
        let parts = list.values().as_struct_opt()?;
        let text = |name: &str| parts.column_by_name(name)?.as_string_opt().cloned();
        Some(Self {
            content_id: text("content_id")?,
            content_type: text("content_type")?,
            data: parts.column_by_name("data")?.as_binary_opt()?.clone(),
            filename: text("filename")?,
            is_inline: parts.column_by_name("is_inline")?.as_boolean_opt()?.clone(),
            list: list.clone(),
        })
    }

    fn part(&self, py: Python<'_>, row: usize) -> PyEntryAttachment {
        PyEntryAttachment {
            content_id: owned_text(&self.content_id, row),
            content_type: owned_text(&self.content_type, row),
            data: PartData::Decoded(PyBytes::new(py, self.data.value(row)).unbind()),
            filename: owned_text(&self.filename, row),
            is_inline: self.is_inline.value(row),
        }
    }

    fn read<'py>(&self, py: Python<'py>, row: usize) -> PyResult<Bound<'py, PyAny>> {
        span(&self.list, row)
            .map(|part| self.part(py, part))
            .collect::<Vec<_>>()
            .into_bound_py_any(py)
    }
}

#[derive(Debug)]
struct StructCells {
    fields: Vec<(Py<PyString>, Cells)>,
    structs: StructArray,
}

impl StructCells {
    fn new(py: Python<'_>, array: &dyn Array) -> Option<Self> {
        let structs = array.as_struct_opt()?;
        let fields = structs
            .fields()
            .iter()
            .zip(structs.columns())
            .map(|(field, values)| {
                let name = PyString::intern(py, field.name()).unbind();
                Some((name, Cells::of_type(py, values)?))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            fields,
            structs: structs.clone(),
        })
    }

    fn read<'py>(&self, py: Python<'py>, row: usize) -> PyResult<Bound<'py, PyAny>> {
        if self.structs.is_null(row) {
            return Ok(py.None().into_bound(py));
        }
        let dict = PyDict::new(py);
        for (name, values) in &self.fields {
            dict.set_item(name.bind(py), values.read(py, row)?)?;
        }
        Ok(dict.into_any())
    }
}

#[derive(Debug)]
pub(super) struct RowBatch {
    columns: Vec<Cells>,
    rows: usize,
}

impl RowBatch {
    pub(super) const fn len(&self) -> usize {
        self.rows
    }

    pub(super) fn new(py: Python<'_>, columns: &[Column], batch: &RecordBatch) -> PyResult<Self> {
        let cells = columns
            .iter()
            .zip(batch.columns())
            .map(|(column, array)| {
                Cells::of_column(py, column, array).ok_or_else(|| {
                    MboxTurboError::new_err(format!(
                        "column {:?} has the Arrow type {}, which has no Python value",
                        column.name(),
                        array.data_type()
                    ))
                })
            })
            .collect::<PyResult<Vec<_>>>()?;
        Ok(Self {
            columns: cells,
            rows: batch.num_rows(),
        })
    }

    pub(super) fn row<'py>(&self, py: Python<'py>, row: usize) -> PyResult<Bound<'py, PyTuple>> {
        let values = self
            .columns
            .iter()
            .map(|cells| cells.read(py, row))
            .collect::<PyResult<Vec<_>>>()?;
        PyTuple::new(py, values)
    }
}

fn date<'py>(
    py: Python<'py>,
    array: &TimestampMicrosecondArray,
    row: usize,
) -> PyResult<Bound<'py, PyAny>> {
    if array.is_null(row) {
        return Ok(py.None().into_bound(py));
    }
    utc_datetime(py, array.value(row))?.into_bound_py_any(py)
}

fn owned_text(array: &StringArray, row: usize) -> Option<String> {
    array.is_valid(row).then(|| array.value(row).to_owned())
}

fn scalar<'cells, 'py, Values>(
    py: Python<'py>,
    array: &'cells Values,
    row: usize,
) -> PyResult<Bound<'py, PyAny>>
where
    &'cells Values: ArrayAccessor<Item: IntoPyObject<'py>>,
{
    if array.is_null(row) {
        return Ok(py.None().into_bound(py));
    }
    array.value(row).into_bound_py_any(py)
}

#[expect(
    clippy::indexing_slicing,
    reason = "a list array holds one offset more than it has rows, and every caller reads a row \
              of its own batch, as Array::value requires too"
)]
fn span(list: &ListArray, row: usize) -> Range<usize> {
    let offsets = list.value_offsets();
    widened(offsets[row])..widened(offsets[row.saturating_add(1)])
}

fn utc_dates(array: &dyn Array) -> Option<TimestampMicrosecondArray> {
    let dates: &TimestampMicrosecondArray = array.as_primitive_opt()?;
    (dates.timezone() == Some("UTC")).then(|| dates.clone())
}

fn widened<Offset>(offset: Offset) -> usize
where
    Offset: OffsetSizeTrait,
{
    offset.as_usize()
}

#[cfg(test)]
mod tests {
    use arrow_array::new_empty_array;
    use mboxturbo::{HeaderReading, Pipeline};

    use super::*;

    #[test]
    fn every_column_type_has_a_python_value() {
        let mut columns = Column::catalogue();
        columns.push(Column::Header("X-Probe".to_owned()));
        for reading in [
            HeaderReading::Addresses,
            HeaderReading::Date,
            HeaderReading::MessageId,
            HeaderReading::Text,
            HeaderReading::UtcOffset,
        ] {
            columns.push(Column::HeaderAs {
                name: "X-Probe".to_owned(),
                reading,
            });
        }
        let schema = Pipeline::new(columns.clone(), 1).schema();
        Python::initialize();
        Python::attach(|py| {
            for (column, field) in columns.iter().zip(schema.fields()) {
                let array = new_empty_array(field.data_type());
                assert!(
                    Cells::of_column(py, column, array.as_ref()).is_some(),
                    "column {:?} has the Arrow type {}, which has no Python value",
                    column.name(),
                    field.data_type()
                );
            }
        });
    }
}
