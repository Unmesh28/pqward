//! Python bindings. Every function forwards to `pqward-seal`; nothing cryptographic
//! happens here.
//!
//! Not published to PyPI. Build with `build.sh`; `pyproject.toml` is there for
//! packaging with maturin and has not been exercised.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

fn failed(error: pqward_seal::Error) -> PyErr {
    PyValueError::new_err(error.to_string())
}

type Pair<'py> = (Bound<'py, PyBytes>, Bound<'py, PyBytes>);

fn pair(py: Python<'_>, keys: pqward_seal::KeyPair) -> Pair<'_> {
    (
        PyBytes::new(py, &keys.public),
        PyBytes::new(py, &keys.private),
    )
}

/// Make a key pair for seal and open. Returns (public_key, private_key).
#[pyfunction]
fn generate_seal_key(py: Python<'_>) -> PyResult<Pair<'_>> {
    pqward_seal::generate_seal_key()
        .map(|keys| pair(py, keys))
        .map_err(failed)
}

/// Encrypt plaintext so that only the holder of the matching private key can read it.
///
/// context is not secret and is not stored; open needs the same bytes.
#[pyfunction]
#[pyo3(signature = (public_key, plaintext, context = None))]
fn seal<'py>(
    py: Python<'py>,
    public_key: &[u8],
    plaintext: &[u8],
    context: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    pqward_seal::seal(public_key, plaintext, context.unwrap_or_default())
        .map(|envelope| PyBytes::new(py, &envelope))
        .map_err(failed)
}

/// Decrypt an envelope made by seal. Raises ValueError if the key, the context or
/// the data is wrong.
#[pyfunction]
#[pyo3(signature = (private_key, envelope, context = None))]
fn open<'py>(
    py: Python<'py>,
    private_key: &[u8],
    envelope: &[u8],
    context: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    pqward_seal::open(private_key, envelope, context.unwrap_or_default())
        .map(|plaintext| PyBytes::new(py, &plaintext))
        .map_err(failed)
}

/// Make a key pair for sign and verify. Returns (public_key, private_key).
#[pyfunction]
fn generate_sign_key(py: Python<'_>) -> PyResult<Pair<'_>> {
    pqward_seal::generate_sign_key()
        .map(|keys| pair(py, keys))
        .map_err(failed)
}

/// Sign message with ML-DSA-65. Returns the signature.
#[pyfunction]
fn sign<'py>(py: Python<'py>, private_key: &[u8], message: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    pqward_seal::sign(private_key, message)
        .map(|signature| PyBytes::new(py, &signature))
        .map_err(failed)
}

/// True if signature is valid for message under public_key, False if not.
/// Raises ValueError only when the key or signature is not usable at all.
#[pyfunction]
fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> PyResult<bool> {
    match pqward_seal::verify(public_key, message, signature) {
        Ok(()) => Ok(true),
        Err(pqward_seal::Error::VerifyFailed) => Ok(false),
        Err(other) => Err(failed(other)),
    }
}

/// Post-quantum seal, open, sign and verify.
///
/// PREVIEW. seal and open use HPKE (RFC 9180) with the hybrid key encapsulation
/// from draft-ietf-hpke-pq, which is not yet a final standard. sign and verify
/// use ML-DSA-65, which is.
#[pymodule]
fn pqward(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(generate_seal_key, module)?)?;
    module.add_function(wrap_pyfunction!(seal, module)?)?;
    module.add_function(wrap_pyfunction!(open, module)?)?;
    module.add_function(wrap_pyfunction!(generate_sign_key, module)?)?;
    module.add_function(wrap_pyfunction!(sign, module)?)?;
    module.add_function(wrap_pyfunction!(verify, module)?)?;
    Ok(())
}
