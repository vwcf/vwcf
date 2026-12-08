// Collections are not ported yet. Only their ID type is, because ciphers refer to it.

use derive_more::{AsRef, Deref, Display, From};

#[derive(Clone, Debug, AsRef, Deref, Display, From, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionId(String);
