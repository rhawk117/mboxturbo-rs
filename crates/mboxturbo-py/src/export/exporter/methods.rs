#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]

use super::*;

#[pymethods]
impl ArrowSchema {
    /// Arrow C schema capsule of the export's schema.
    fn __arrow_c_schema__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyCapsule>> {
        schema_capsule(py, &self.schema)
    }
}

#[pymethods]
impl ArrowBatch {
    /// Arrow C array capsules of the batch as a struct array, with its schema;
    /// ``requested_schema`` is accepted and ignored.
    #[pyo3(signature = (requested_schema = None))]
    fn __arrow_c_array__<'py>(
        &self,
        py: Python<'py>,
        requested_schema: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyTuple>> {
        drop(requested_schema);
        let data = StructArray::from(self.batch.clone()).into_data();
        let (array, schema) = to_ffi(&data).map_err(|error| arrow_error(&error))?;
        let schema_capsule = PyCapsule::new_with_value(py, schema, c"arrow_schema")?;
        let array_capsule = PyCapsule::new_with_value(py, array, c"arrow_array")?;
        PyTuple::new(py, [schema_capsule.into_any(), array_capsule.into_any()])
    }
}

#[pymethods]
impl ExportWriter {
    /// Appends ``data`` to the export file and returns its length.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "pyo3 extracts the argument by value; a bytes view is not extractable by reference"
    )]
    fn write(&self, data: PyBackedBytes) -> usize {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(&data);
        data.len()
    }
}
