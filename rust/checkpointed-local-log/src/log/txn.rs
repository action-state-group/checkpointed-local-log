// SPDX-License-Identifier: Apache-2.0

//! What the SQL backends' transactions share: the thread that holds a handle's
//! transaction, and the state that decides whether it may still be used.

use super::{Error, Result};
use std::sync::{Mutex, PoisonError};
use std::thread::{self, ThreadId};

/// The thread holding a handle's transaction. Every entry point checks it
/// before taking the handle's lock, which that thread already holds.
#[derive(Debug, Default)]
pub(crate) struct Owner(Mutex<Option<ThreadId>>);

impl Owner {
    /// `invalid` on the thread that holds the transaction.
    pub(crate) fn check_free(&self) -> Result<()> {
        if *self.0.lock().unwrap_or_else(PoisonError::into_inner) == Some(thread::current().id()) {
            return Err(Error::invalid(
                "this handle is inside a transaction; use it or another handle",
            ));
        }
        Ok(())
    }

    /// Records the current thread, which holds the handle's lock.
    pub(crate) fn claim(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(thread::current().id());
    }

    /// Clears the record, before the handle's lock is released.
    pub(crate) fn release(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

pub(crate) fn ended() -> Error {
    Error::invalid("the transaction has ended")
}

/// Fails unless a transaction that has not ended can still be used. `active`
/// asks the database, and runs only if no earlier operation failed.
pub(crate) fn check(failed: bool, active: impl FnOnce() -> Result<bool>) -> Result<()> {
    if failed {
        return Err(Error::invalid(
            "an operation failed; the transaction can only roll back",
        ));
    }
    // Writing on after the database ended the transaction would commit each
    // statement by itself.
    if !active()? {
        return Err(Error::contention(
            "the database already ended the transaction",
        ));
    }
    Ok(())
}
