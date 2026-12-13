#![allow(async_fn_in_trait)]

mod buffered;
mod cursor;
mod error;
#[cfg(feature = "fs")]
mod fs;
#[cfg(feature = "fs")]
mod metadata;
mod path;
mod slice_cursor;
mod traits;

pub use buffered::{BufReader, BufWriter, Lines};
pub use cursor::Cursor;
pub use dotrs_pal::MAIN_SEPARATOR;
pub use error::{IoError, IoErrorKind, IoResult};
#[cfg(feature = "fs")]
pub use fs::{Directory, File};
#[cfg(feature = "fs")]
pub use metadata::{DirEntry, FileMetadata, FileType, WalkEntry, WalkOptions};
pub use path::{AsPath, Path, PathBuf, PathComponent, PathComponents};
pub use slice_cursor::SliceCursor;
pub use traits::{
    AsyncRead, AsyncWrite, BufRead, Read, Seek, SeekFrom, Take, Write, copy, copy_async,
};
