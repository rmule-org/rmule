use super::platform;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{self, Cursor};
use std::path::Path;

const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct StateFile<T> {
    version: u32,
    data: T,
}

pub(crate) fn load<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let mut reader = Cursor::new(bytes.as_slice());
    let file: StateFile<T> = ciborium::from_reader(&mut reader)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if file.version != VERSION || reader.position() != bytes.len() as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unsupported state file version or trailing data",
        ));
    }
    Ok(Some(file.data))
}

pub(crate) fn save<T: Serialize>(path: &Path, data: &T) -> io::Result<()> {
    let mut bytes = Vec::new();
    ciborium::into_writer(
        &StateFile {
            version: VERSION,
            data,
        },
        &mut bytes,
    )
    .map_err(io::Error::other)?;

    if std::fs::read(path).is_ok_and(|existing| existing == bytes) {
        return Ok(());
    }
    platform::write_private_file_atomic(path, &bytes)
}
